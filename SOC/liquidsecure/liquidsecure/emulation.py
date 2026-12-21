"""Lab-only ATT&CK-mapped adversarial event emulation harness.

Nothing here executes on a host. It builds synthetic endpoint events and
alerts that represent an adversary technique chain, plus evasion variants
(stage delay, noise alerts, renamed entities, missing telemetry). Scoring is
behavior-level: one technique counts as covered when its alert is inside a
detected incident.
"""

from __future__ import annotations

import dataclasses

from .engine import LiquidSecureEngine
from .synthetic import generate_scenario
from .types import Alert, Event

TECHNIQUES: tuple[tuple[str, str, str], ...] = (
    ("T1595", "Active Scanning", "Recon"),
    ("T1566", "Phishing", "InitialAccess"),
    ("T1059", "Command and Scripting Interpreter", "Execution"),
    ("T1547", "Boot or Logon Autostart Execution", "Persistence"),
    ("T1078", "Valid Accounts for Privilege Escalation", "PrivilegeEscalation"),
    ("T1021", "Remote Services", "LateralMovement"),
    ("T1041", "Exfiltration Over C2 Channel", "Exfiltration"),
    ("T1486", "Data Encrypted for Impact", "Impact"),
)

HOST = "emu-01"


def _build(techniques: tuple[tuple[str, str, str], ...], host: str = HOST, subject_prefix: str = "shell"):
    events: list[Event] = []
    alerts: list[Alert] = []
    alert_by_technique: dict[str, str] = {}
    base_ts = 1_760_000_000.0
    shell = f"proc:{subject_prefix}"
    mail = "proc:mail"
    for index, (technique_id, name, stage) in enumerate(techniques):
        ts = base_ts + index * 10.0
        if stage == "InitialAccess":
            event = Event(f"EMU-E{index}", ts, host, mail, "exploit", "file:invoice.doc", "edr")
        elif stage == "Execution":
            event = Event(f"EMU-E{index}", ts, host, mail, "exec", shell, "edr")
        elif stage == "Recon":
            event = Event(f"EMU-E{index}", ts, host, shell, "scan", "net:10.0.0.0/24", "net")
        elif stage == "Persistence":
            event = Event(f"EMU-E{index}", ts, host, shell, "write", "file:run_key", "edr")
        elif stage == "PrivilegeEscalation":
            event = Event(f"EMU-E{index}", ts, host, shell, "priv", "user:root", "auth")
        elif stage == "LateralMovement":
            event = Event(f"EMU-E{index}", ts, host, shell, "connect", "net:10.0.0.20:22", "net")
        elif stage == "Exfiltration":
            event = Event(f"EMU-E{index}", ts, host, shell, "exfil", "net:203.0.113.9:443", "net")
        else:  # Impact
            event = Event(f"EMU-E{index}", ts, host, shell, "encrypt", "file:/data", "edr")
        events.append(event)
        alert_id = f"EMU-A{index + 1}"
        alerts.append(
            Alert(
                alert_id,
                ts + 0.2,
                host,
                event.sensor,
                f"{technique_id} {name}",
                event.subject,
                event.obj,
                stage,
                severity=0.8,
                label="malicious",
                attack_id="EMU",
            )
        )
        alert_by_technique[technique_id] = alert_id
    return events, alerts, alert_by_technique


def _delay(events: list[Event], alerts: list[Alert]) -> tuple[list[Event], list[Alert]]:
    shifted_events = [
        dataclasses.replace(event, ts=event.ts + index * 86400.0)
        for index, event in enumerate(events)
    ]
    shifted_alerts = []
    for alert in alerts:
        index = int(alert.alert_id.replace("EMU-A", "")) - 1
        shifted_alerts.append(dataclasses.replace(alert, ts=alert.ts + index * 86400.0))
    return shifted_events, shifted_alerts


def _noise(alerts: list[Alert]) -> list[Alert]:
    noise: list[Alert] = []
    for index in range(20):
        noise.append(
            Alert(
                f"EMU-N{index + 1}",
                1_760_000_000.0 + index * 60.0,
                f"emu-noise-{index % 4:02d}",
                "net",
                "Benign-Scanner-Low-Severity",
                f"proc:scanner-{index}",
                "net:10.0.0.0/24",
                "Recon" if index % 2 == 0 else "Execution",
                severity=0.2,
                label="benign",
            )
        )
    return noise


def _rename(events: list[Event], alerts: list[Alert]) -> tuple[list[Event], list[Alert]]:
    replacements = [
        ("emu-01", "node-q"),
        ("proc:shell", "proc:agent"),
        ("proc:mail", "proc:post"),
        ("file:invoice.doc", "file:report.doc"),
        ("file:run_key", "file:profile_cfg"),
        ("net:203.0.113.9:443", "net:198.51.100.9:8443"),
    ]

    def rename(value: str) -> str:
        for old, new in replacements:
            value = value.replace(old, new)
        return value

    renamed_events = [
        dataclasses.replace(
            event, host=rename(event.host), subject=rename(event.subject), obj=rename(event.obj)
        )
        for event in events
    ]
    renamed_alerts = [
        dataclasses.replace(
            alert, host=rename(alert.host), subject=rename(alert.subject), obj=rename(alert.obj)
        )
        for alert in alerts
    ]
    return renamed_events, renamed_alerts


def build_variants() -> dict[str, dict]:
    """Return emulation variants with events, alerts and technique mapping."""
    events, alerts, mapping = _build(TECHNIQUES)
    variants: dict[str, dict] = {
        "baseline": {"events": events, "alerts": alerts, "mapping": mapping, "expected_gap": None}
    }
    delayed_events, delayed_alerts = _delay(events, alerts)
    variants["delayed_stages"] = {
        "events": delayed_events,
        "alerts": delayed_alerts,
        "mapping": mapping,
        "expected_gap": None,
    }
    variants["noise_flood"] = {
        "events": events,
        "alerts": alerts + _noise(alerts),
        "mapping": mapping,
        "expected_gap": None,
    }
    renamed_events, renamed_alerts = _rename(events, alerts)
    variants["renamed_entities"] = {
        "events": renamed_events,
        "alerts": renamed_alerts,
        "mapping": mapping,
        "expected_gap": None,
    }
    execution_tid = next(tid for tid, _name, stage in TECHNIQUES if stage == "Execution")
    missing_alert_id = mapping[execution_tid]
    variants["missing_stage_alert"] = {
        "events": events,
        "alerts": [alert for alert in alerts if alert.alert_id != missing_alert_id],
        "mapping": mapping,
        "expected_gap": execution_tid,
    }
    return variants


def _fresh_engine(seed: int) -> LiquidSecureEngine:
    scenario = generate_scenario(seed=seed)
    engine = LiquidSecureEngine()
    engine.fit(scenario.benign_events)
    engine.calibrate(scenario.benign_events, scenario.benign_alerts)
    return engine


def run_emulation(seed: int = 1) -> dict:
    """Run every emulation variant and return behavior-level coverage per variant."""
    variants = build_variants()
    report: dict[str, dict] = {}
    for name, variant in variants.items():
        engine = _fresh_engine(seed)
        result = engine.analyze(variant["events"], variant["alerts"])
        mapping = variant["mapping"]
        coverage: dict[str, bool] = {}
        for technique_id, alert_id in mapping.items():
            coverage[technique_id] = any(
                incident.detected and alert_id in incident.alerts for incident in result.incidents
            )
        emulation_alert_ids = set(mapping.values())
        detected_false = sum(
            1
            for incident in result.incidents
            if incident.detected and not (set(incident.alerts) & emulation_alert_ids)
        )
        report[name] = {
            "techniques_total": len(mapping),
            "techniques_covered": sum(1 for covered in coverage.values() if covered),
            "coverage": sum(1 for covered in coverage.values() if covered) / len(mapping),
            "per_technique": coverage,
            "expected_gap": variant["expected_gap"],
            "expected_gap_found": (
                not coverage.get(variant["expected_gap"], True)
                if variant["expected_gap"]
                else None
            ),
            "false_positive_incidents": detected_false,
            "detected_incidents": sum(1 for incident in result.incidents if incident.detected),
            "incidents": len(result.incidents),
        }
    return report


def technique_names() -> dict[str, str]:
    return {tid: name for tid, name, _stage in TECHNIQUES}
