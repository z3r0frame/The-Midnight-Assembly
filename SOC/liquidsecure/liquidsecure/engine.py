"""Pipeline orchestration for LiquidSecure."""

from __future__ import annotations

from dataclasses import dataclass, field

from .bayesian import SensorModel, SensorReliabilityTracker
from .calibration import min_calibration_samples, threshold_for_fpr
from .correlation import DEFAULT_SENSOR_MODELS, IncidentCorrelator
from .drift import PageHinkleyDetector
from .provenance import ProvenanceGraph
from .state_model import EndpointStateSystem
from .types import Alert, Event, Incident, StateObservation


@dataclass
class EngineConfig:
    sensor_models: dict[str, SensorModel] = field(default_factory=lambda: dict(DEFAULT_SENSOR_MODELS))
    verification_threshold: float = 0.35
    max_uncertainty_width: float = 0.45
    max_chain_nodes: int = 100
    target_fpr: float = 0.05
    state_anomaly_threshold: float = 0.75


@dataclass
class AnalysisResult:
    incidents: list[Incident]
    state_observations: list[StateObservation]
    mean_state_anomaly: float
    drift_detected: bool
    threshold: float | None


class LiquidSecureEngine:
    """Fit endpoint models on benign data, calibrate a threshold, then analyze."""

    def __init__(self, config: EngineConfig | None = None) -> None:
        self.config = config or EngineConfig()
        self.state = EndpointStateSystem()
        self.correlator = IncidentCorrelator(
            sensor_models=self.config.sensor_models,
            max_chain_nodes=self.config.max_chain_nodes,
            verification_threshold=self.config.verification_threshold,
            max_uncertainty_width=self.config.max_uncertainty_width,
            state_anomaly_threshold=self.config.state_anomaly_threshold,
        )
        self.sensor_tracker = SensorReliabilityTracker(self.config.sensor_models)
        self.drift = PageHinkleyDetector()
        self.threshold: float | None = None
        self.calibration_samples: int = 0

    @property
    def calibration_adequate(self) -> bool:
        """True when the benign calibration sample can certify the target FPR."""
        return self.calibration_samples >= min_calibration_samples(self.config.target_fpr)

    def fit(self, events: list[Event]) -> None:
        """Learn endpoint state models from benign events."""
        for event in sorted(events, key=lambda item: item.ts):
            self.state.observe(event)

    def calibrate(self, benign_events: list[Event], benign_alerts: list[Alert]) -> float:
        """Set the detection threshold from benign incident risk scores.

        Calibration scores events without learning, so the fitted state model
        and the drift monitor do not change during threshold selection.
        """
        result = self.analyze(benign_events, benign_alerts, update_models=False)
        scores = [incident.risk_score for incident in result.incidents]
        self.calibration_samples = len(scores)
        self.threshold = threshold_for_fpr(scores, self.config.target_fpr) if scores else 0.0
        self._apply_threshold(result.incidents)
        return self.threshold

    def analyze(
        self,
        events: list[Event],
        alerts: list[Alert],
        update_models: bool = False,
    ) -> AnalysisResult:
        """Score events and correlate alerts.

        Learning during analysis is off by default so an attacker cannot
        train the endpoint model with repeated activity. Pass
        ``update_models=True`` only for a batch verified as benign; events
        that touch alert entities are never learned, even then.
        """
        ordered = sorted(events, key=lambda item: item.ts)
        graph = ProvenanceGraph()
        observations: list[StateObservation] = []
        alert_entities: set[tuple[str, str]] = set()
        for alert in alerts:
            alert_entities.add((alert.host, alert.subject))
            alert_entities.add((alert.host, alert.obj))
        for event in ordered:
            graph.add_event(event)
            touches_alert = (event.host, event.subject) in alert_entities or (
                event.host,
                event.obj,
            ) in alert_entities
            if update_models and not touches_alert:
                observations.append(self.state.observe(event))
            else:
                observations.append(self.state.score(event))
        incidents = self.correlator.correlate(alerts, graph, observations)
        self._apply_threshold(incidents)
        mean_anomaly = (
            sum(observation.anomaly_score for observation in observations) / len(observations)
            if observations
            else 0.0
        )
        drift_detected = self.drift.update(mean_anomaly) if update_models else self.drift.drift_detected
        return AnalysisResult(
            incidents=incidents,
            state_observations=observations,
            mean_state_anomaly=mean_anomaly,
            drift_detected=drift_detected,
            threshold=self.threshold,
        )

    @staticmethod
    def _mark_for_verification(incident: Incident, reason: str) -> None:
        incident.needs_verification = True
        if not any(reason.lower() in line.lower() for line in incident.explanation):
            incident.explanation.append(reason)

    def _apply_threshold(self, incidents: list[Incident]) -> None:
        if self.threshold is None:
            for incident in incidents:
                incident.detected = incident.risk_score > 0.0
                if not incident.detected:
                    self._mark_for_verification(
                        incident, "Below detection threshold; routed to verification queue"
                    )
            return
        for incident in incidents:
            incident.detected = incident.risk_score > self.threshold
            if not incident.detected:
                self._mark_for_verification(
                    incident, "Below detection threshold; routed to verification queue"
                )

    def record_feedback(self, sensor: str, alert_fired: bool, state_was_true: bool) -> SensorModel:
        """Blend analyst feedback into a sensor reliability model."""
        self.sensor_tracker.record(sensor, alert_fired, state_was_true)
        model = self.sensor_tracker.model(sensor)
        if self.correlator.sensor_models is not None:
            self.correlator.sensor_models[sensor] = model
        return model
