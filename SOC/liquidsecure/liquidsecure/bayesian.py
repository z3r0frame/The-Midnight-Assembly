"""Bayesian attack graph with local observation models.

The graph has binary nodes. Each non-root node uses a noisy-OR:
``P(node=True | parents) = 1 - (1 - leak) * prod(1 - weight_p)`` over active
parents. A sensor alert is separate evidence on a hidden node, with its own
sensitivity and false-positive rate, so a noisy sensor does not set state
directly (Xie et al., DSN 2010).
"""

from __future__ import annotations

import itertools
import random
from collections import Counter
from dataclasses import dataclass, field

from .dependence import clamp_probability

MAX_EXACT_NODES = 14
DEFAULT_SAMPLES = 6000
# Bounds limit damage from wrong or poisoned analyst feedback.
MIN_SENSITIVITY = 0.05
MAX_FALSE_POSITIVE = 0.5


@dataclass(frozen=True)
class SensorModel:
    name: str
    sensitivity: float = 0.9
    false_positive: float = 0.05

    def __post_init__(self) -> None:
        if not 0.0 < self.sensitivity <= 1.0:
            raise ValueError("sensitivity must be in (0, 1]")
        if not 0.0 <= self.false_positive < 1.0:
            raise ValueError("false_positive must be in [0, 1)")


@dataclass(frozen=True)
class SensorEvidence:
    """Observation of a hidden node through one sensor."""

    observed: bool
    model: SensorModel


def observation_likelihood(state_true: bool, evidence: SensorEvidence) -> float:
    """P(observation | hidden state) for one sensor."""
    model = evidence.model
    if evidence.observed:
        return model.sensitivity if state_true else model.false_positive
    return (1.0 - model.sensitivity) if state_true else (1.0 - model.false_positive)


def posterior_with_sensor(prior: float, evidence: SensorEvidence) -> float:
    """Single-node posterior P(state=True | observation)."""
    prior = clamp_probability(prior)
    like_true = observation_likelihood(True, evidence)
    like_false = observation_likelihood(False, evidence)
    num = like_true * prior
    den = num + like_false * (1.0 - prior)
    if den <= 0.0:
        return prior
    return clamp_probability(num / den)


@dataclass
class NoisyOrNode:
    name: str
    leak: float
    parents: dict[str, float] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not 0.0 <= self.leak <= 1.0:
            raise ValueError("leak must be in [0, 1]")
        for parent, weight in self.parents.items():
            if not 0.0 <= weight <= 1.0:
                raise ValueError(f"weight for parent {parent} must be in [0, 1]")


class BayesianAttackGraph:
    """Binary noisy-OR Bayesian network with exact or sampling inference."""

    def __init__(self, sampling_seed: int = 7, samples: int = DEFAULT_SAMPLES) -> None:
        self.nodes: dict[str, NoisyOrNode] = {}
        self.sampling_seed = sampling_seed
        self.samples = samples

    def add_node(self, name: str, leak: float, parents: dict[str, float] | None = None) -> None:
        if name in self.nodes:
            raise ValueError(f"node {name!r} already exists")
        parents = dict(parents or {})
        for parent in parents:
            if parent not in self.nodes:
                raise ValueError(f"unknown parent {parent!r} for node {name!r}")
        self.nodes[name] = NoisyOrNode(name=name, leak=leak, parents=parents)

    def topological_order(self) -> list[str]:
        indegree = {name: 0 for name in self.nodes}
        children: dict[str, list[str]] = {name: [] for name in self.nodes}
        for name, node in self.nodes.items():
            for parent in node.parents:
                if parent not in self.nodes:
                    raise ValueError(f"unknown parent {parent!r}")
                indegree[name] += 1
                children[parent].append(name)
        queue = [name for name, deg in indegree.items() if deg == 0]
        order: list[str] = []
        while queue:
            name = queue.pop(0)
            order.append(name)
            for child in children[name]:
                indegree[child] -= 1
                if indegree[child] == 0:
                    queue.append(child)
        if len(order) != len(self.nodes):
            raise ValueError("graph has a cycle")
        return order

    def p_true_given_parents(self, name: str, assignment: dict[str, bool]) -> float:
        node = self.nodes[name]
        value = 1.0 - node.leak
        for parent, weight in node.parents.items():
            if assignment.get(parent, False):
                value *= 1.0 - weight
        return clamp_probability(1.0 - value)

    def posterior(self, evidence: dict[str, SensorEvidence] | None = None) -> dict[str, float]:
        """Posterior marginal P(node=True | evidence) for every node."""
        evidence = evidence or {}
        for name in evidence:
            if name not in self.nodes:
                raise ValueError(f"evidence for unknown node {name!r}")
        if not self.nodes:
            return {}
        order = self.topological_order()
        if len(order) <= MAX_EXACT_NODES:
            return self._posterior_exact(order, evidence)
        return self._posterior_sampling(order, evidence)

    def _posterior_exact(
        self, order: list[str], evidence: dict[str, SensorEvidence]
    ) -> dict[str, float]:
        totals = {name: 0.0 for name in order}
        normalizer = 0.0
        for bits in itertools.product((False, True), repeat=len(order)):
            assignment = dict(zip(order, bits))
            weight = 1.0
            for name in order:
                p = self.p_true_given_parents(name, assignment)
                weight *= p if assignment[name] else (1.0 - p)
                if weight == 0.0:
                    break
            if weight == 0.0:
                continue
            for name, obs in evidence.items():
                weight *= observation_likelihood(assignment[name], obs)
                if weight == 0.0:
                    break
            if weight == 0.0:
                continue
            normalizer += weight
            for name in order:
                if assignment[name]:
                    totals[name] += weight
        if normalizer <= 0.0:
            return {name: 0.5 for name in order}
        return {name: clamp_probability(totals[name] / normalizer) for name in order}

    def _posterior_sampling(
        self, order: list[str], evidence: dict[str, SensorEvidence]
    ) -> dict[str, float]:
        rng = random.Random(self.sampling_seed)
        totals = {name: 0.0 for name in order}
        weight_sum = 0.0
        for _ in range(self.samples):
            assignment: dict[str, bool] = {}
            for name in order:
                p = self.p_true_given_parents(name, assignment)
                assignment[name] = rng.random() < p
            weight = 1.0
            for name, obs in evidence.items():
                weight *= observation_likelihood(assignment[name], obs)
                if weight == 0.0:
                    break
            if weight == 0.0:
                continue
            weight_sum += weight
            for name in order:
                if assignment[name]:
                    totals[name] += weight
        if weight_sum <= 0.0:
            return {name: 0.5 for name in order}
        return {name: clamp_probability(totals[name] / weight_sum) for name in order}


class SensorReliabilityTracker:
    """Blend sensor sensitivity and false-positive rate with analyst feedback."""

    def __init__(self, priors: dict[str, SensorModel], prior_strength: float = 20.0) -> None:
        self.priors = dict(priors)
        self.prior_strength = prior_strength
        self._stats: dict[str, Counter] = {}

    def _bucket(self, sensor: str) -> Counter:
        if sensor not in self._stats:
            self._stats[sensor] = Counter()
        return self._stats[sensor]

    def record(self, sensor: str, alert_fired: bool, state_was_true: bool) -> None:
        if sensor not in self.priors:
            raise ValueError(f"unknown sensor {sensor!r}")
        bucket = self._bucket(sensor)
        if state_was_true:
            bucket["true_state"] += 1
            if alert_fired:
                bucket["true_state_alerts"] += 1
        else:
            bucket["false_state"] += 1
            if alert_fired:
                bucket["false_state_alerts"] += 1

    def model(self, sensor: str) -> SensorModel:
        if sensor not in self.priors:
            raise ValueError(f"unknown sensor {sensor!r}")
        prior = self.priors[sensor]
        bucket = self._bucket(sensor)
        n_true = float(bucket["true_state"])
        n_false = float(bucket["false_state"])
        s = self.prior_strength
        sensitivity = (prior.sensitivity * s + bucket["true_state_alerts"]) / (s + n_true)
        false_positive = (prior.false_positive * s + bucket["false_state_alerts"]) / (s + n_false)
        return SensorModel(
            name=prior.name,
            sensitivity=min(1.0, max(MIN_SENSITIVITY, sensitivity)),
            false_positive=min(MAX_FALSE_POSITIVE, max(0.0, false_positive)),
        )

    def models(self) -> dict[str, SensorModel]:
        return {name: self.model(name) for name in self.priors}

