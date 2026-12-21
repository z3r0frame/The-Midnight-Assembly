"""Synthetic lab data generator for LiquidSecure.

No real data is used. The generator builds benign host activity, two
multi-stage campaigns, benign triggers, and one failed attempt. All ground
truth lives in ``label`` and ``attack_id`` fields plus ``campaigns`` metadata.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

from .types import Alert, Event


@dataclass
class Scenario:
    seed: int
    events: list[Event]
    alerts: list[Alert]
    campaigns: dict[str, dict]
    benign_alert_ids: set[str]

    @property
    def benign_events(self) -> list[Event]:
        return [event for event in self.events if event.label == "benign"]

    @property
    def benign_alerts(self) -> list[Alert]:
        return [alert for alert in self.alerts if alert.label == "benign"]


BENIGN_TEMPLATES: dict[str, list[list[tuple[str, str, str]]]] = {
    "web-01": [
        [
            ("proc:sshd", "auth", "user:web"),
            ("proc:sshd", "exec", "proc:bash"),
            ("proc:bash", "read", "file:/etc/nginx/nginx.conf"),
            ("proc:nginx", "read", "file:/var/www/html/index.html"),
            ("proc:nginx", "connect", "net:10.0.0.20:5432"),
        ],
        [
            ("proc:nginx", "read", "file:/var/www/html/index.html"),
            ("proc:nginx", "connect", "net:10.0.0.20:5432"),
            ("proc:nginx", "write", "file:/var/log/nginx/access.log"),
        ],
        [
            ("proc:cron", "exec", "proc:certbot"),
            ("proc:certbot", "connect", "net:10.0.0.30:443"),
            ("proc:certbot", "write", "file:/var/log/certbot.log"),
        ],
    ],
    "db-01": [
        [
            ("proc:sshd", "auth", "user:db"),
            ("proc:sshd", "exec", "proc:bash"),
            ("proc:postgres", "read", "file:/var/lib/pg/data"),
            ("proc:postgres", "write", "file:/var/log/postgres.log"),
        ],
        [
            ("proc:cron", "exec", "proc:backup.sh"),
            ("proc:backup.sh", "read", "file:/var/lib/pg/data"),
            ("proc:backup.sh", "write", "file:/backup/db.dump"),
            ("proc:backup.sh", "connect", "net:10.0.0.30:443"),
        ],
        [
            ("proc:postgres", "connect", "net:10.0.0.10:5432"),
            ("proc:postgres", "read", "file:/var/lib/pg/data"),
        ],
    ],
    "ws-07": [
        [
            ("proc:explorer", "exec", "proc:chrome"),
            ("proc:chrome", "read", "file:/home/user/doc.pdf"),
            ("proc:chrome", "connect", "net:10.0.0.10:443"),
            ("proc:chrome", "write", "file:/home/user/cache.db"),
        ],
        [
            ("proc:svc-agent", "read", "file:/app/config.json"),
            ("proc:svc-agent", "connect", "net:10.0.0.40:8443"),
            ("proc:svc-agent", "write", "file:/var/log/agent.log"),
        ],
        [
            ("proc:svc-agent", "exec", "file:/usr/local/bin/agent"),
            ("proc:svc-agent", "read", "file:/app/config.json"),
            ("proc:svc-agent", "connect", "net:10.0.0.40:8443"),
        ],
    ],
    "ws-12": [
        [
            ("proc:explorer", "exec", "proc:chrome"),
            ("proc:chrome", "read", "file:/home/user/notes.txt"),
            ("proc:chrome", "connect", "net:10.0.0.10:443"),
        ],
        [
            ("proc:svc-agent", "exec", "file:/scripts/backup.ps1"),
            ("proc:svc-agent", "read", "file:/app/config.json"),
            ("proc:svc-agent", "write", "file:/var/log/agent.log"),
        ],
        [
            ("proc:svc-agent", "write", "file:/home/user/backup.zip"),
            ("proc:svc-agent", "connect", "net:10.0.0.40:8443"),
        ],
    ],
}


class _Builder:
    def __init__(self, seed: int) -> None:
        self.rng = random.Random(seed)
        self.events: list[Event] = []
        self.alerts: list[Alert] = []
        self._event_counter = 0
        self._alert_counter = 0

    def event(
        self,
        ts: float,
        host: str,
        subject: str,
        action: str,
        obj: str,
        sensor: str = "edr",
        stage: str | None = None,
        label: str = "benign",
        attack_id: str | None = None,
    ) -> Event:
        self._event_counter += 1
        event = Event(
            event_id=f"E{self._event_counter:06d}",
            ts=round(ts, 3),
            host=host,
            subject=subject,
            action=action,
            obj=obj,
            sensor=sensor,
            stage=stage,
            label=label,
            attack_id=attack_id,
        )
        self.events.append(event)
        return event

    def alert(
        self,
        ts: float,
        host: str,
        sensor: str,
        rule: str,
        subject: str,
        obj: str,
        stage: str,
        severity: float = 0.7,
        label: str = "benign",
        attack_id: str | None = None,
    ) -> Alert:
        self._alert_counter += 1
        alert = Alert(
            alert_id=f"A{self._alert_counter:04d}",
            ts=round(ts, 3),
            host=host,
            sensor=sensor,
            rule=rule,
            subject=subject,
            obj=obj,
            stage=stage,
            severity=severity,
            label=label,
            attack_id=attack_id,
        )
        self.alerts.append(alert)
        return alert


def generate_scenario(seed: int = 1) -> Scenario:
    """Generate a deterministic synthetic scenario for a given seed."""
    builder = _Builder(seed)
    rng = builder.rng

    # Benign background sessions.
    ts = 1000.0
    for host, templates in BENIGN_TEMPLATES.items():
        for _ in range(36):
            template = templates[rng.randrange(len(templates))]
            ts += rng.uniform(0.5, 4.0)
            for subject, action, obj in template:
                ts += rng.uniform(0.1, 1.5)
                sensor = "net" if action == "connect" else ("auth" if action == "auth" else "edr")
                builder.event(ts, host, subject, action, obj, sensor=sensor)
    benign_end = ts + 50.0

    # Benign triggers and failed attempt (all labelled benign).
    t = benign_end + rng.uniform(5.0, 20.0)
    builder.event(t, "ws-12", "proc:svc-agent", "exec", "file:/scripts/backup.ps1")
    builder.alert(t + 0.4, "ws-12", "edr", "Suspicious-PowerShell", "proc:svc-agent", "file:/scripts/backup.ps1", "Execution", severity=0.6)

    t += rng.uniform(20.0, 40.0)
    builder.event(t, "ws-12", "proc:scanner", "scan", "net:10.0.0.0/24", sensor="net")
    builder.alert(t + 0.3, "ws-12", "net", "Port-Scan", "proc:scanner", "net:10.0.0.0/24", "Recon", severity=0.5)

    t += rng.uniform(5.0, 15.0)
    builder.event(t, "ws-12", "proc:httpd", "exploit", "file:/cgi-bin/test.sh")
    builder.event(t + 0.2, "ws-12", "proc:httpd", "read", "file:/var/log/access.log")
    builder.alert(t + 0.5, "ws-12", "edr", "Web-Exploit-Blocked", "proc:httpd", "file:/cgi-bin/test.sh", "InitialAccess", severity=0.55)

    t += rng.uniform(15.0, 30.0)
    builder.event(t, "db-01", "proc:scanner", "scan", "net:10.0.0.0/24", sensor="net")
    builder.alert(t + 0.3, "db-01", "net", "Port-Scan", "proc:scanner", "net:10.0.0.0/24", "Recon", severity=0.45)

    campaigns: dict[str, dict] = {}

    # Campaign C1 on ws-07: recon, initial access, execution, persistence, exfiltration.
    t0 = benign_end + rng.uniform(100.0, 140.0)
    c1_alert_ids: set[str] = set()
    events_c1 = [
        (0.0, "proc:outlook", "exploit", "file:invoice.doc", "edr", "InitialAccess", 0.75, "Phishing-Doc-Macro", "InitialAccess"),
        (3.0, "proc:outlook", "exec", "proc:powershell", "edr", "InitialAccess", 0.80, "Office-Spawned-PowerShell", "Execution"),
        (6.0, "proc:powershell", "scan", "net:10.0.0.0/24", "net", "Recon", 0.65, "Port-Scan", "Recon"),
        (12.0, "proc:powershell", "write", "file:run_key", "edr", "Persistence", 0.78, "RunKey-Persistence", "Persistence"),
        (20.0, "proc:powershell", "exfil", "net:203.0.113.9:443", "net", "Exfiltration", 0.88, "Large-Upload", "Exfiltration"),
    ]
    for offset, subject, action, obj, sensor, event_stage, severity, rule, alert_stage in events_c1:
        event_ts = t0 + offset
        builder.event(event_ts, "ws-07", subject, action, obj, sensor=sensor, stage=event_stage, label="malicious", attack_id="C1")
        alert = builder.alert(event_ts + 0.2, "ws-07", sensor, rule, subject, obj, alert_stage, severity=severity, label="malicious", attack_id="C1")
        c1_alert_ids.add(alert.alert_id)
    campaigns["C1"] = {
        "host": "ws-07",
        "alert_ids": c1_alert_ids,
        "stages": ["Recon", "InitialAccess", "Execution", "Persistence", "Exfiltration"],
    }

    # Campaign C2 on web-01: initial access to exfiltration through one process chain.
    t0 = benign_end + rng.uniform(200.0, 240.0)
    c2_alert_ids: set[str] = set()
    events_c2 = [
        (0.0, "proc:nginx", "exploit", "file:/var/www/html/upload.php", "edr", "InitialAccess", 0.80, "Web-Exploit", "InitialAccess"),
        (4.0, "proc:nginx", "exec", "proc:sh", "edr", "Execution", 0.82, "Webshell-Exec", "Execution"),
        (9.0, "proc:sh", "priv", "user:root", "auth", "PrivilegeEscalation", 0.80, "Sudo-Escalation", "PrivilegeEscalation"),
        (15.0, "proc:sh", "connect", "net:10.0.0.20:22", "net", "LateralMovement", 0.75, "Suspicious-SSH-Lateral", "LateralMovement"),
        (25.0, "proc:sh", "exfil", "file:/backup/db.dump", "net", "Exfiltration", 0.86, "Data-Exfil", "Exfiltration"),
    ]
    for offset, subject, action, obj, sensor, event_stage, severity, rule, alert_stage in events_c2:
        event_ts = t0 + offset
        builder.event(event_ts, "web-01", subject, action, obj, sensor=sensor, stage=event_stage, label="malicious", attack_id="C2")
        alert = builder.alert(event_ts + 0.2, "web-01", sensor, rule, subject, obj, alert_stage, severity=severity, label="malicious", attack_id="C2")
        c2_alert_ids.add(alert.alert_id)
    campaigns["C2"] = {
        "host": "web-01",
        "alert_ids": c2_alert_ids,
        "stages": ["InitialAccess", "Execution", "PrivilegeEscalation", "LateralMovement", "Exfiltration"],
    }

    builder.events.sort(key=lambda event: (event.ts, event.event_id))
    builder.alerts.sort(key=lambda alert: (alert.ts, alert.alert_id))
    benign_alert_ids = {alert.alert_id for alert in builder.alerts if alert.label == "benign"}
    return Scenario(
        seed=seed,
        events=builder.events,
        alerts=builder.alerts,
        campaigns=campaigns,
        benign_alert_ids=benign_alert_ids,
    )
