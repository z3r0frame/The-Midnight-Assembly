"""Incident correlation with a kill-chain Bayesian attack graph."""

from __future__ import annotations

import hashlib
from collections import defaultdict
from dataclasses import dataclass

from .bayesian import BayesianAttackGraph, SensorEvidence, SensorModel
from .dependence import noisy_or, union_bounds
from .provenance import ProvenanceGraph
from .types import Alert, Incident, KILL_CHAIN, StateObservation

DEFAULT_SENSOR_MODELS: dict[str, SensorModel] = {
    "edr": SensorModel("edr", 0.92, 0.06),
    "net": SensorModel("net", 0.82, 0.09),
    "auth": SensorModel("auth", 0.80, 0.05),
    "state": SensorModel("state", 0.70, 0.08),
}

STAGE_WEIGHTS: dict[str, float] = {
    "Recon": 0.35,
    "InitialAccess": 0.70,
    "Execution": 0.85,
    "Persistence": 0.70,
    "PrivilegeEscalation": 0.80,
    "LateralMovement": 0.85,
    "Exfiltration": 0.95,
    "Impact": 1.00,
}

STAGE_LEAK: dict[str, float] = {
    "Recon": 0.05,
    "InitialAccess": 0.02,
    "Execution": 0.015,
    "Persistence": 0.01,
    "PrivilegeEscalation": 0.015,
    "LateralMovement": 0.01,
    "Exfiltration": 0.01,
    "Impact": 0.005,
}

STAGE_PARENTS: dict[str, dict[str, float]] = {
    "Recon": {},
    "InitialAccess": {"Recon": 0.35},
    "Execution": {"InitialAccess": 0.80},
    "Persistence": {"Execution": 0.60},
    "PrivilegeEscalation": {"Execution": 0.45},
    "LateralMovement": {"PrivilegeEscalation": 0.55},
    "Exfiltration": {"Persistence": 0.40, "LateralMovement": 0.35},
    "Impact": {"Exfiltration": 0.35, "PrivilegeEscalation": 0.25},
}

MAX_CHAIN_NODES = 100


def build_stage_graph() -> BayesianAttackGraph:
    """Noisy-OR Bayesian attack graph over the kill-chain stages."""
    network = BayesianAttackGraph()
    for stage in KILL_CHAIN:
        network.add_node(stage, STAGE_LEAK[stage], STAGE_PARENTS[stage])
    return network


def hypothesize_missing_steps(
    posterior: dict[str, float],
    observed_stages: set[str],
    threshold: float = 0.5,
) -> list[str]:
    """Flag unobserved stages that sit between two likely observed stages."""
    missing: list[str] = []
    for stage in KILL_CHAIN:
        if stage in observed_stages:
            continue
        if posterior.get(stage, 0.0) < threshold:
            continue
        has_likely_parent = any(posterior.get(parent, 0.0) >= threshold for parent in STAGE_PARENTS[stage])
        has_likely_child = any(
            posterior.get(child, 0.0) >= threshold
            for child in KILL_CHAIN
            if stage in STAGE_PARENTS[child]
        )
        if has_likely_parent and has_likely_child:
            missing.append(f"{stage} (hypothesized, p={posterior[stage]:.2f})")
    return missing


@dataclass
class IncidentCorrelator:
    """Groups alerts by provenance component and scores them with a Bayesian graph."""

    sensor_models: dict[str, SensorModel] | None = None
    max_chain_nodes: int = MAX_CHAIN_NODES
    verification_threshold: float = 0.35
    max_uncertainty_width: float = 0.45
    state_anomaly_threshold: float = 0.75

    def __post_init__(self) -> None:
        if self.sensor_models is None:
            self.sensor_models = dict(DEFAULT_SENSOR_MODELS)
        else:
            self.sensor_models = dict(self.sensor_models)

    def _model_for(self, sensor: str) -> SensorModel:
        assert self.sensor_models is not None
        return self.sensor_models.get(sensor, SensorModel(sensor, 0.75, 0.10))

    def _stage_evidence(self, alerts: list[Alert]) -> dict[str, tuple[float, Alert]]:
        best: dict[str, tuple[float, Alert]] = {}
        for alert in alerts:
            if alert.stage not in STAGE_WEIGHTS:
                continue
            model = self._model_for(alert.sensor)
            # Reliable sensors must win over noisy high-severity alerts.
            quality = alert.severity * model.sensitivity * (1.0 - model.false_positive)
            if alert.stage not in best or quality > best[alert.stage][0]:
                best[alert.stage] = (quality, alert)
        return best

    @staticmethod
    def _time_consistent_evidence(
        best: dict[str, tuple[float, Alert]],
    ) -> tuple[dict[str, tuple[float, Alert]], list[str]]:
        """Keep the strongest stage sequence that moves forward in time.

        Stages follow kill-chain order, so their alerts must have
        non-decreasing timestamps. Out-of-order alerts are removed from the
        evidence so a reverse chain cannot score like a real one.
        """
        stages = [stage for stage in KILL_CHAIN if stage in best]
        if len(stages) <= 1:
            return dict(best), []
        # Dynamic programming: longest time-ordered subsequence of stages,
        # breaking ties by total alert quality.
        dp: list[tuple[int, float, list[int]]] = []
        for i, stage in enumerate(stages):
            chosen = (1, best[stage][0], [i])
            for j in range(i):
                if best[stages[j]][1].ts <= best[stage][1].ts:
                    candidate = (dp[j][0] + 1, dp[j][1] + best[stage][0], dp[j][2] + [i])
                    if candidate[:2] > chosen[:2]:
                        chosen = candidate
            dp.append(chosen)
        winner = max(dp, key=lambda entry: (entry[0], entry[1]))
        kept = {stages[index] for index in winner[2]}
        ignored = [stage for stage in stages if stage not in kept]
        return {stage: best[stage] for stage in stages if stage in kept}, ignored

    @staticmethod
    def _risk_score(posterior: dict[str, float]) -> float:
        total_weight = sum(STAGE_WEIGHTS.values())
        return sum(STAGE_WEIGHTS[stage] * posterior.get(stage, 0.0) for stage in KILL_CHAIN) / total_weight

    def correlate(
        self,
        alerts: list[Alert],
        graph: ProvenanceGraph,
        state_observations: list[StateObservation] | None = None,
    ) -> list[Incident]:
        if not alerts:
            return []

        component_of: dict[str, int] = {}
        for index, component in enumerate(graph.components()):
            for node in component:
                component_of[node] = index

        state_anomaly_by_host: dict[str, float] = {}
        for observation in state_observations or []:
            previous = state_anomaly_by_host.get(observation.host, 0.0)
            if observation.anomaly_score > previous:
                state_anomaly_by_host[observation.host] = observation.anomaly_score

        clusters: dict[object, list[Alert]] = defaultdict(list)
        cluster_nodes: dict[object, set[str]] = defaultdict(set)
        for alert in sorted(alerts, key=lambda a: (a.ts, a.alert_id)):
            src = graph.node_id(alert.host, alert.subject)
            dst = graph.node_id(alert.host, alert.obj)
            key: object = None
            for node in (src, dst):
                if node in component_of:
                    key = ("component", component_of[node])
                    break
            if key is None:
                key = ("host", alert.host)
            clusters[key].append(alert)
            if src in graph.nodes:
                cluster_nodes[key].add(src)
            if dst in graph.nodes:
                cluster_nodes[key].add(dst)

        incidents: list[Incident] = []
        for key, cluster_alerts in clusters.items():
            incidents.append(
                self._build_incident(
                    cluster_alerts=cluster_alerts,
                    seed_nodes=cluster_nodes[key],
                    graph=graph,
                    state_anomaly_by_host=state_anomaly_by_host,
                )
            )
        incidents.sort(key=lambda incident: (-incident.risk_score, incident.incident_id))
        return incidents

    def _build_incident(
        self,
        cluster_alerts: list[Alert],
        seed_nodes: set[str],
        graph: ProvenanceGraph,
        state_anomaly_by_host: dict[str, float],
    ) -> Incident:
        hosts = sorted({alert.host for alert in cluster_alerts})
        raw_best = self._stage_evidence(cluster_alerts)
        best, out_of_order = self._time_consistent_evidence(raw_best)
        evidence: dict[str, SensorEvidence] = {}
        for stage, (_quality, alert) in best.items():
            evidence[stage] = SensorEvidence(observed=True, model=self._model_for(alert.sensor))

        state_note: str | None = None
        host_state_anomaly = max((state_anomaly_by_host.get(host, 0.0) for host in hosts), default=0.0)
        if host_state_anomaly >= self.state_anomaly_threshold and "Execution" not in evidence:
            evidence["Execution"] = SensorEvidence(observed=True, model=self._model_for("state"))
            state_note = f"State model anomaly {host_state_anomaly:.2f} added Execution evidence"
        elif host_state_anomaly > 0.0:
            state_note = f"State model anomaly {host_state_anomaly:.2f}"

        network = build_stage_graph()
        posterior = network.posterior(evidence)
        stage_probs = [posterior[stage] for stage in KILL_CHAIN]
        probability = noisy_or(stage_probs)
        probability_interval = union_bounds(stage_probs)
        risk_score = self._risk_score(posterior)

        observed_stages = set(best)
        chain = [
            f"{stage}: {best[stage][1].rule} ({best[stage][1].sensor})"
            for stage in KILL_CHAIN
            if stage in observed_stages
        ]
        chain.extend(hypothesize_missing_steps(posterior, observed_stages))

        explanation: list[str] = []
        if out_of_order:
            explanation.append(
                "Out-of-order stage evidence ignored (timestamps reverse kill-chain order): "
                + ", ".join(out_of_order)
            )
        marginal: list[tuple[float, str, str]] = []
        for stage, item in best.items():
            reduced = {name: value for name, value in evidence.items() if name != stage}
            delta = risk_score - self._risk_score(network.posterior(reduced))
            marginal.append((delta, stage, item[1].rule))
        marginal.sort(key=lambda entry: (-entry[0], entry[1]))
        for delta, stage, rule in marginal[:3]:
            if delta > 0.001:
                explanation.append(f"Removing {stage} evidence ({rule}) lowers risk by {delta:.3f}")
        if state_note:
            explanation.append(state_note)

        digest = hashlib.sha1("|".join(sorted(alert.alert_id for alert in cluster_alerts)).encode("utf-8")).hexdigest()[:10]
        incident_id = f"INC-{digest.upper()}"

        interval_lo, interval_hi = probability_interval
        needs_verification = (
            probability < self.verification_threshold
            or (interval_hi - interval_lo) > self.max_uncertainty_width
            or bool(out_of_order)
        )

        nodes = graph.compact_chain(sorted(seed_nodes), max_nodes=self.max_chain_nodes)
        if not nodes:
            needs_verification = True
            explanation.append("No provenance support: alerts grouped by host only")
        marginal_evidence = [f"{stage}:{rule}" for _delta, stage, rule in marginal]

        return Incident(
            incident_id=incident_id,
            hosts=hosts,
            alerts=sorted(alert.alert_id for alert in cluster_alerts),
            stages={stage: posterior[stage] for stage in KILL_CHAIN},
            chain=chain,
            nodes=nodes,
            probability=probability,
            probability_interval=probability_interval,
            risk_score=risk_score,
            explanation=explanation,
            needs_verification=needs_verification,
            marginal_evidence=marginal_evidence,
        )
