"""Endpoint state models.

Two views of an endpoint are combined:

* ``MarkovStateModel`` learns the transition probability of event tokens per
  entity. A rare or unseen transition gives a high surprise score.
* ``HostStateFilter`` is a forward-filtered hidden Markov model over five
  host security states (Normal, Recon, Exploit, Persist, Exfil).

``EndpointStateSystem`` wires both together and exposes ``observe``.
"""

from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass, field

from .types import Event, StateObservation, event_token

HMM_STATES: tuple[str, ...] = (
    "Normal",
    "Recon",
    "Exploit",
    "Persist",
    "Exfil",
)

HOST_OBSERVATIONS: tuple[str, ...] = (
    "quiet",
    "scan",
    "exploit",
    "exec",
    "persist",
    "priv",
    "lateral",
    "exfil",
    "net",
    "auth",
    "read",
)

ACTION_OBSERVATION: dict[str, str] = {
    "scan": "scan",
    "exploit": "exploit",
    "exec": "exec",
    "spawn": "exec",
    "write_key": "persist",
    "persist": "persist",
    "priv": "priv",
    "lateral": "lateral",
    "exfil": "exfil",
    "connect": "net",
    "auth": "auth",
    "read": "read",
}


def _normalize(values: dict[str, float]) -> dict[str, float]:
    total = sum(values.values())
    if total <= 0.0:
        n = len(values)
        return {k: 1.0 / n for k in values}
    return {k: v / total for k, v in values.items()}


def default_transition_matrix() -> dict[str, dict[str, float]]:
    """Baseline host state transitions. Rows sum to one."""
    return {
        "Normal": {"Normal": 0.94, "Recon": 0.04, "Exploit": 0.015, "Persist": 0.003, "Exfil": 0.002},
        "Recon": {"Normal": 0.55, "Recon": 0.30, "Exploit": 0.12, "Persist": 0.02, "Exfil": 0.01},
        "Exploit": {"Normal": 0.35, "Recon": 0.05, "Exploit": 0.25, "Persist": 0.25, "Exfil": 0.10},
        "Persist": {"Normal": 0.25, "Recon": 0.02, "Exploit": 0.08, "Persist": 0.45, "Exfil": 0.20},
        "Exfil": {"Normal": 0.30, "Recon": 0.02, "Exploit": 0.08, "Persist": 0.20, "Exfil": 0.40},
    }


def default_emissions() -> dict[str, dict[str, float]]:
    """Emission probabilities P(observation | host state)."""
    eps = 1e-4
    raw = {
        "Normal": {"quiet": 0.35, "read": 0.25, "auth": 0.15, "net": 0.15, "exec": 0.08, "scan": 0.01, "exploit": 0.005, "persist": 0.003, "priv": 0.002, "lateral": 0.001, "exfil": 0.001},
        "Recon": {"quiet": 0.20, "read": 0.10, "auth": 0.05, "net": 0.15, "exec": 0.05, "scan": 0.35, "exploit": 0.05, "persist": 0.01, "priv": 0.02, "lateral": 0.015, "exfil": 0.005},
        "Exploit": {"quiet": 0.10, "read": 0.05, "auth": 0.05, "net": 0.10, "exec": 0.20, "scan": 0.10, "exploit": 0.25, "persist": 0.05, "priv": 0.05, "lateral": 0.04, "exfil": 0.01},
        "Persist": {"quiet": 0.15, "read": 0.08, "auth": 0.06, "net": 0.12, "exec": 0.15, "scan": 0.02, "exploit": 0.02, "persist": 0.32, "priv": 0.04, "lateral": 0.02, "exfil": 0.02},
        "Exfil": {"quiet": 0.10, "read": 0.05, "auth": 0.05, "net": 0.15, "exec": 0.10, "scan": 0.01, "exploit": 0.01, "persist": 0.02, "priv": 0.02, "lateral": 0.04, "exfil": 0.45},
    }
    out: dict[str, dict[str, float]] = {}
    for state, dist in raw.items():
        full = {obs: dist.get(obs, eps) for obs in HOST_OBSERVATIONS}
        out[state] = _normalize(full)
    return out


def observation_for_action(action: str) -> str:
    return ACTION_OBSERVATION.get(action, "quiet")


class MarkovStateModel:
    """Per-entity first-order Markov chain over event tokens.

    Surprise is ``-log2 P(token | previous token)`` with Laplace smoothing,
    plus a small penalty when the token was never seen for that entity.
    """

    def __init__(
        self,
        smoothing: float = 0.05,
        forgetting: float = 1.0,
        novelty_bits: float = 3.0,
        max_entities: int = 4096,
        max_rows_per_entity: int = 128,
        max_tokens_per_entity: int = 512,
        max_vocab: int = 65536,
    ) -> None:
        if not 0.0 < smoothing <= 1.0:
            raise ValueError("smoothing must be in (0, 1]")
        if not 0.0 < forgetting <= 1.0:
            raise ValueError("forgetting must be in (0, 1]")
        for name, value in (
            ("max_entities", max_entities),
            ("max_rows_per_entity", max_rows_per_entity),
            ("max_tokens_per_entity", max_tokens_per_entity),
            ("max_vocab", max_vocab),
        ):
            if value < 1:
                raise ValueError(f"{name} must be positive")
        self.smoothing = smoothing
        self.forgetting = forgetting
        self.novelty_bits = novelty_bits
        self.max_entities = max_entities
        self.max_rows_per_entity = max_rows_per_entity
        self.max_tokens_per_entity = max_tokens_per_entity
        self.max_vocab = max_vocab
        self._counts: dict[str, dict[str, dict[str, float]]] = defaultdict(lambda: defaultdict(dict))
        self._totals: dict[str, dict[str, float]] = defaultdict(lambda: defaultdict(float))
        self._last: dict[str, str] = {}
        self._seen_tokens: dict[str, set[str]] = defaultdict(set)
        self._vocab: set[str] = set()

    @staticmethod
    def _key(event: Event) -> str:
        return f"{event.host}|{event.subject}"

    def transition_probability(self, event: Event) -> float:
        key = self._key(event)
        token = event_token(event)
        prev = self._last.get(key, "<START>")
        rows = self._counts.get(key)
        row = rows.get(prev, {}) if rows else {}
        totals = self._totals.get(key)
        total = totals.get(prev, 0.0) if totals else 0.0
        vocab_size = max(len(self._vocab), 2)
        count = float(row.get(token, 0.0))
        return (count + self.smoothing) / (total + self.smoothing * vocab_size)

    def surprise_bits(self, event: Event) -> float:
        key = self._key(event)
        token = event_token(event)
        prob = self.transition_probability(event)
        bits = -math.log2(max(prob, 1e-12))
        seen = self._seen_tokens.get(key)
        if seen is None or token not in seen:
            bits += self.novelty_bits
        return min(bits, 16.0)

    def anomaly_score(self, event: Event) -> float:
        """Map surprise bits to a bounded score in [0, 1)."""
        return 1.0 - math.exp(-self.surprise_bits(event) / 4.0)

    def _evict_entity(self, key: str) -> None:
        self._counts.pop(key, None)
        self._totals.pop(key, None)
        self._last.pop(key, None)
        self._seen_tokens.pop(key, None)

    def update(self, event: Event) -> None:
        key = self._key(event)
        token = event_token(event)
        prev = self._last.get(key, "<START>")
        if key not in self._counts and len(self._counts) >= self.max_entities:
            self._evict_entity(next(iter(self._counts)))
        if self.forgetting < 1.0:
            rows = self._counts[key]
            for prev_token, row in rows.items():
                for tok in list(row):
                    row[tok] *= self.forgetting
                self._totals[key][prev_token] *= self.forgetting
        rows = self._counts[key]
        if prev not in rows:
            if len(rows) >= self.max_rows_per_entity:
                oldest_prev = next(iter(rows))
                del rows[oldest_prev]
                self._totals[key].pop(oldest_prev, None)
            rows[prev] = {}
        row = rows[prev]
        if token not in row and len(row) >= self.max_tokens_per_entity:
            del row[next(iter(row))]
        row[token] = row.get(token, 0.0) + 1.0
        self._totals[key][prev] += 1.0
        self._last[key] = token
        seen = self._seen_tokens[key]
        if token not in seen and len(seen) >= self.max_tokens_per_entity:
            seen.remove(min(seen))
        seen.add(token)
        if token not in self._vocab:
            if len(self._vocab) >= self.max_vocab:
                self._vocab.remove(min(self._vocab))
            self._vocab.add(token)

    def observe(self, event: Event) -> float:
        """Score the event with the current model, then learn from it."""
        score = self.anomaly_score(event)
        self.update(event)
        return score


class HostStateFilter:
    """Forward-filtered hidden Markov model for one host."""

    def __init__(
        self,
        transitions: dict[str, dict[str, float]] | None = None,
        emissions: dict[str, dict[str, float]] | None = None,
    ) -> None:
        self.transitions = transitions or default_transition_matrix()
        self.emissions = emissions or default_emissions()
        self.posterior: dict[str, float] = {s: (0.95 if s == "Normal" else 0.0125) for s in HMM_STATES}
        self.posterior = _normalize(self.posterior)

    def filtered(self, observation: str) -> dict[str, float]:
        """Forward step from the current posterior without mutating state."""
        if observation not in HOST_OBSERVATIONS:
            observation = "quiet"
        predicted = {s: 0.0 for s in HMM_STATES}
        for prev in HMM_STATES:
            mass = self.posterior[prev]
            row = self.transitions[prev]
            for nxt in HMM_STATES:
                predicted[nxt] += mass * row.get(nxt, 0.0)
        weighted = {
            s: predicted[s] * self.emissions[s].get(observation, 1e-4)
            for s in HMM_STATES
        }
        return _normalize(weighted)

    def peek(self, observation: str) -> dict[str, float]:
        """Score an observation without changing the filter state."""
        return self.filtered(observation)

    def update(self, observation: str) -> dict[str, float]:
        self.posterior = self.filtered(observation)
        return dict(self.posterior)

    @staticmethod
    def anomaly_from_posterior(posterior: dict[str, float]) -> float:
        return max(0.0, min(1.0, 1.0 - posterior.get("Normal", 1.0)))

    def anomaly_score(self) -> float:
        """Probability mass outside the Normal state."""
        return self.anomaly_from_posterior(self.posterior)

    def blend_transitions(self, observed: dict[str, dict[str, float]], learning_rate: float = 0.1) -> None:
        """Move transitions toward empirical counts to follow drift."""
        if not 0.0 <= learning_rate <= 1.0:
            raise ValueError("learning_rate must be in [0, 1]")
        for src in HMM_STATES:
            old_row = self.transitions[src]
            obs_row = observed.get(src, {})
            blended = {}
            for dst in HMM_STATES:
                obs = obs_row.get(dst, 0.0)
                blended[dst] = (1.0 - learning_rate) * old_row.get(dst, 0.0) + learning_rate * obs
            self.transitions[src] = _normalize(blended)


@dataclass
class EndpointStateSystem:
    """Combines entity Markov surprise and host HMM filtering."""

    markov: MarkovStateModel = field(default_factory=MarkovStateModel)
    filters: dict[str, HostStateFilter] = field(default_factory=dict)
    markov_weight: float = 0.5
    max_host_filters: int = 4096

    def _filter(self, host: str) -> HostStateFilter:
        if host not in self.filters:
            if len(self.filters) >= self.max_host_filters:
                self.filters.pop(next(iter(self.filters)))
            self.filters[host] = HostStateFilter()
        return self.filters[host]

    def _compose(self, event: Event, posterior: dict[str, float], surprise: float, markov_anomaly: float) -> StateObservation:
        hmm_anomaly = HostStateFilter.anomaly_from_posterior(posterior)
        anomaly = self.markov_weight * markov_anomaly + (1.0 - self.markov_weight) * hmm_anomaly
        return StateObservation(
            event_id=event.event_id,
            ts=event.ts,
            host=event.host,
            surprise_bits=surprise,
            anomaly_score=max(0.0, min(1.0, anomaly)),
            host_posterior=posterior,
            token=event_token(event),
        )

    def score(self, event: Event) -> StateObservation:
        """Score an event without learning, for held-out and calibration runs."""
        surprise = self.markov.surprise_bits(event)
        markov_anomaly = self.markov.anomaly_score(event)
        host_filter = self._filter(event.host)
        posterior = host_filter.peek(observation_for_action(event.action))
        return self._compose(event, posterior, surprise, markov_anomaly)

    def observe(self, event: Event) -> StateObservation:
        surprise = self.markov.surprise_bits(event)
        markov_anomaly = self.markov.anomaly_score(event)
        host_filter = self._filter(event.host)
        posterior = host_filter.update(observation_for_action(event.action))
        observation = self._compose(event, posterior, surprise, markov_anomaly)
        self.markov.update(event)
        return observation
