"""Shared data types for LiquidSecure."""

from __future__ import annotations

from dataclasses import dataclass, field

KILL_CHAIN: tuple[str, ...] = (
    "Recon",
    "InitialAccess",
    "Execution",
    "Persistence",
    "PrivilegeEscalation",
    "LateralMovement",
    "Exfiltration",
    "Impact",
)


def entity_kind(entity_id: str) -> str:
    """Return the prefix of an entity id such as ``proc:1234`` -> ``proc``."""
    if ":" in entity_id:
        return entity_id.split(":", 1)[0]
    return "entity"


def event_token(event: "Event") -> str:
    """Token used by the Markov state model: action plus target entity kind."""
    return f"{event.action}:{entity_kind(event.obj)}"


@dataclass(frozen=True)
class Event:
    """A single endpoint or sensor event."""

    event_id: str
    ts: float
    host: str
    subject: str
    action: str
    obj: str
    sensor: str = "edr"
    stage: str | None = None
    # Ground truth for evaluation only. Detectors never read these fields.
    label: str = "benign"
    attack_id: str | None = None


@dataclass(frozen=True)
class Alert:
    """A detector alert with a kill-chain stage supplied by the rule."""

    alert_id: str
    ts: float
    host: str
    sensor: str
    rule: str
    subject: str
    obj: str
    stage: str
    severity: float = 0.5
    # Ground truth for evaluation only. Detectors never read these fields.
    label: str = "benign"
    attack_id: str | None = None


@dataclass
class StateObservation:
    """Endpoint state score for one event."""

    event_id: str
    ts: float
    host: str
    surprise_bits: float
    anomaly_score: float
    host_posterior: dict[str, float]
    token: str


@dataclass
class Incident:
    """A correlated incident built from alerts and a causal chain."""

    incident_id: str
    hosts: list[str]
    alerts: list[str]
    stages: dict[str, float]
    chain: list[str]
    nodes: list[str]
    probability: float
    probability_interval: tuple[float, float]
    risk_score: float
    explanation: list[str] = field(default_factory=list)
    needs_verification: bool = False
    detected: bool = False
    marginal_evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "incident_id": self.incident_id,
            "hosts": self.hosts,
            "alerts": self.alerts,
            "stages": self.stages,
            "chain": self.chain,
            "nodes": self.nodes,
            "probability": self.probability,
            "probability_interval": list(self.probability_interval),
            "risk_score": self.risk_score,
            "explanation": self.explanation,
            "needs_verification": self.needs_verification,
            "detected": self.detected,
            "marginal_evidence": self.marginal_evidence,
        }
