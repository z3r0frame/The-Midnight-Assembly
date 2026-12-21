"""Parsers that turn common log formats into LiquidSecure events and alerts.

Supported inputs:

* Linux auditd lines (``type=... msg=audit(...)``)
* Linux auth.log / secure lines (sshd and sudo)
* Windows Sysmon XML export
* Windows Security EVTX XML export
* Snort fast alert lines
* LANL labelled authentication rows (PIDSMaker ``lanl/event_table`` export)
* DARPA TC CDM JSON records (``datum`` with ``CDMVersion``)

The parsers are defensive: a malformed line is skipped, not raised.
"""

from __future__ import annotations

import math
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Iterable

from .types import Alert, Event, entity_kind

AUDIT_FIELD = re.compile(
    r"(?<![\w-])([\w-]+)=(\"[^\"]*\"|'[^']*'|\([^)]*\)|\S+)"
)
AUDIT_MSG_FIELD = re.compile(r"(?<![\w-])(\w+)=(\"[^\"]*\"|\S+)")


def _finite_float(value: object, fallback: float = 0.0) -> float:
    """Convert to a finite float, or return the fallback on bad input."""
    try:
        number = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError, OverflowError):
        return fallback
    if not math.isfinite(number):
        return fallback
    return number

MONTHS = {m: i for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), start=1
)}

SUSPICIOUS_COMMAND = re.compile(
    r"(?i)(-enc(?:odedcommand)?\b|mimikatz|lsass|invoke-expression|downloadstring|"
    r"\bcertutil\b|\bwmic\b|\bvssadmin\b|\bnet\s+user\b|\breg\s+add\b|"
    r"wget\s+http|curl\s+http|chmod\s+755|/payload|bash\s+-c)"
)


def _base(value: str) -> str:
    value = (value or "").strip().strip('"').strip("'")
    return value.replace("\\", "/").rsplit("/", 1)[-1].lower()


def _decode_arg(value: str) -> str:
    """Auditd EXECVE encodes some arguments as hex strings."""
    raw = (value or "").strip('"').strip("'")
    if len(raw) >= 4 and len(raw) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", raw):
        try:
            return bytes.fromhex(raw).decode("utf-8", errors="replace")
        except ValueError:
            return raw
    return raw


def _iso_epoch(value: str, fallback: float) -> float:
    if not value:
        return fallback
    try:
        cleaned = value.strip().replace("Z", "+00:00")
        if "." in cleaned:
            head, tail = cleaned.split(".", 1)
            frac = tail[:6].ljust(6, "0") if tail else "000000"
            rest = ""
            if "+" in tail:
                frac, rest = tail.split("+", 1)
                frac = frac[:6].ljust(6, "0")
                rest = "+" + rest
            cleaned = f"{head}.{frac}{rest}"
        parsed = datetime.fromisoformat(cleaned)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        stamp = parsed.timestamp()
        if not math.isfinite(stamp):
            return fallback
        return stamp
    except (ValueError, OverflowError, OSError):
        return fallback


DTD_PATTERN = re.compile(r"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


def _xml_events(text: str) -> list[tuple[dict[str, str], dict[str, str]]]:
    text = text.strip()
    if not text:
        return []
    # Event log XML has no DTD. Reject DTD and entity declarations so entity
    # expansion or external entity tricks never reach the XML parser.
    if DTD_PATTERN.search(text):
        return []
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return []
    if root.tag == "Event":
        nodes = [root]
    else:
        nodes = [node for node in root.iter() if node.tag.endswith("Event")]
    result = []
    for event in nodes:
        system: dict[str, str] = {}
        data: dict[str, str] = {}
        for child in event:
            tag = child.tag.split("}")[-1]
            if tag == "System":
                for item in child:
                    name = item.tag.split("}")[-1]
                    if name == "TimeCreated":
                        system["TimeCreated"] = item.attrib.get("SystemTime", "")
                    elif name == "Provider":
                        system["Provider"] = item.attrib.get("Name", "")
                    elif item.text is not None:
                        system[name] = item.text.strip()
            elif tag == "EventData":
                for item in child:
                    if item.tag.split("}")[-1] == "Data" and "Name" in item.attrib:
                        data[item.attrib["Name"]] = (item.text or "").strip()
        result.append((system, data))
    return result


class _Counter:
    def __init__(self) -> None:
        self.n = 0

    def next(self, prefix: str) -> str:
        self.n += 1
        return f"{prefix}-{self.n:06d}"


def parse_sysmon_xml(text: str, default_host: str = "sysmon-host") -> list[Event]:
    """Parse Sysmon XML (EventIDs 1, 3, 8, 10, 22) into events."""
    events: list[Event] = []
    counter = _Counter()
    for system, data in _xml_events(text):
        host = (system.get("Computer") or default_host).split(".")[0].lower()
        ts = _iso_epoch(system.get("TimeCreated", ""), float(counter.n))
        event_id = system.get("EventID", "")
        image = data.get("Image", "") or data.get("SourceImage", "")
        parent = data.get("ParentImage", "")
        image_name = _base(image)
        if event_id == "1":
            cmd = data.get("CommandLine", "")
            action = "exec_suspicious" if SUSPICIOUS_COMMAND.search(cmd) else "exec"
            subject = f"proc:{_base(parent) or image_name or 'unknown'}"
            obj = f"proc:{image_name or 'unknown'}"
            sensor = "edr"
        elif event_id == "3":
            ip = data.get("DestinationIp", "0.0.0.0")
            port = data.get("DestinationPort", "0")
            action = "connect"
            subject = f"proc:{image_name or 'unknown'}"
            obj = f"net:{ip}:{port}"
            sensor = "net"
        elif event_id == "8":
            target = _base(data.get("TargetImage", "")) or "unknown"
            action = "inject_thread"
            subject = f"proc:{image_name or 'unknown'}"
            obj = f"proc:{target}"
            sensor = "edr"
        elif event_id == "10":
            target = _base(data.get("TargetImage", "")) or "unknown"
            access = data.get("GrantedAccess", "")
            action = "access_process"
            subject = f"proc:{image_name or 'unknown'}"
            obj = f"proc:{target}"
            sensor = "edr"
            if target == "lsass.exe" or access.lower() in {"0x1fffff", "0x1010", "0x1410"}:
                action = "access_process_sensitive"
        elif event_id == "22":
            query = data.get("QueryName", "unknown").lower()
            action = "dns_query"
            user = data.get("User", "unknown").split("\\")[-1].lower()
            subject = f"proc:{image_name}" if image_name else f"user:{user}"
            obj = f"domain:{query}"
            sensor = "net"
        else:
            continue
        events.append(
            Event(
                event_id=counter.next("SYSMON"),
                ts=ts,
                host=host,
                subject=subject,
                action=action,
                obj=obj,
                sensor=sensor,
            )
        )
    return events


def parse_evtx_xml(text: str, default_host: str = "win-host") -> list[Event]:
    """Parse Windows Security EVTX XML (4624, 4625, 4768, 4769) into events."""
    events: list[Event] = []
    counter = _Counter()
    for system, data in _xml_events(text):
        host = (system.get("Computer") or default_host).split(".")[0].lower()
        ts = _iso_epoch(system.get("TimeCreated", ""), float(counter.n))
        event_id = system.get("EventID", "")
        user = data.get("TargetUserName", "") or data.get("SubjectUserName", "") or "unknown"
        if event_id == "4624":
            action = "auth_success"
            ip = data.get("IpAddress") or host
            obj = f"host:{ip}"
            sensor = "auth"
        elif event_id == "4625":
            action = "auth_failed"
            ip = data.get("IpAddress") or host
            obj = f"host:{ip}"
            sensor = "auth"
        elif event_id == "4768":
            action = "kerberos_auth"
            obj = f"domain:{data.get('TargetDomainName', 'unknown').lower()}"
            sensor = "auth"
        elif event_id == "4769":
            weak = data.get("TicketEncryptionType", "").lower() == "0x17"
            action = "kerberos_weak_ticket" if weak else "kerberos_service_ticket"
            obj = f"service:{data.get('ServiceName', 'unknown').lower()}"
            sensor = "auth"
        else:
            continue
        events.append(
            Event(
                event_id=counter.next("EVTX"),
                ts=ts,
                host=host,
                subject=f"user:{user.lower()}",
                action=action,
                obj=obj,
                sensor=sensor,
            )
        )
    return events


def _audit_fields(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    # The lookbehind makes the scan linear: a long token without '=' is
    # tried once, not from every position (which was quadratic).
    for match in AUDIT_FIELD.finditer(text):
        key = match.group(1)
        value = match.group(2).strip("\"'")
        fields.setdefault(key, value)
    inner = re.search(r"msg='(.*)'", text)
    if inner:
        for match in AUDIT_MSG_FIELD.finditer(inner.group(1)):
            fields.setdefault(match.group(1), match.group(2).strip("\"'"))
    return fields


def parse_auditd(text: str, default_host: str = "audit-host") -> list[Event]:
    """Parse Linux auditd records into events."""
    events: list[Event] = []
    counter = _Counter()
    last_actor: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("type="):
            continue
        record = re.match(r"type=(\w+)\s+msg=audit\((\d+(?:\.\d+)?):(\d+)\):\s*(.*)", line)
        if not record:
            continue
        record_type, ts_text, serial, rest = record.groups()
        ts = _finite_float(ts_text, float("nan"))
        if math.isnan(ts):
            continue
        fields = _audit_fields(rest)
        host = default_host
        if record_type in {
            "USER_LOGIN", "USER_AUTH", "USER_ERR", "USER_ACCT", "CRED_ACQ",
            "USER_START", "USER_END", "LOGIN", "LOGOUT", "CRED_REFR",
        }:
            user = (fields.get("acct") or "unknown").lower()
            failed = fields.get("res", "success").lower() != "success" or record_type == "USER_ERR"
            action = "auth_failed" if failed else "auth_success"
            addr = fields.get("addr") or fields.get("hostname") or host
            events.append(
                Event(
                    event_id=counter.next("AUDIT"),
                    ts=ts,
                    host=host,
                    subject=f"user:{user}",
                    action=action,
                    obj=f"host:{addr}",
                    sensor="auth",
                )
            )
        elif record_type == "ADD_USER":
            user = (fields.get("acct") or fields.get("id") or "unknown").lower()
            events.append(
                Event(counter.next("AUDIT"), ts, host, "proc:useradd", "create_user", f"user:{user}", "edr")
            )
        elif record_type == "EXECVE":
            args = [_decode_arg(fields[f"a{i}"]) for i in range(4) if f"a{i}" in fields]
            command = " ".join(args) or fields.get("proctitle", "unknown")
            action = "exec_suspicious" if SUSPICIOUS_COMMAND.search(command) else "exec"
            actor = _base(fields.get("exe", "")) or last_actor.get(serial, "unknown")
            target = _base(args[0]) if args else "unknown"
            events.append(
                Event(counter.next("AUDIT"), ts, host, f"proc:{actor}", action, f"proc:{target}", "edr")
            )
        elif record_type == "SYSCALL":
            syscall = fields.get("syscall", "")
            actor = _base(fields.get("exe", "") or fields.get("comm", "")) or "unknown"
            last_actor[serial] = actor
            if syscall == "59":
                action, obj = "exec", f"file:{fields.get('a0', 'unknown')}"
            elif syscall == "42":
                action, obj = "connect", f"net:{fields.get('a0', 'unknown')}"
            elif syscall in {"2", "257"}:
                action, obj = "open", f"file:{fields.get('name') or fields.get('a1', 'unknown')}"
            elif syscall in {"1", "44"}:
                action, obj = "write", f"file:{fields.get('name') or fields.get('a0', 'unknown')}"
            else:
                continue
            events.append(
                Event(counter.next("AUDIT"), ts, host, f"proc:{actor}", action, obj, "edr")
            )
        elif record_type in {"SERVICE_START", "SERVICE_STOP", "CONFIG_CHANGE"}:
            action = {"SERVICE_START": "service_start", "SERVICE_STOP": "service_stop"}.get(
                record_type, "config_change"
            )
            unit = _base(fields.get("unit") or fields.get("comm") or "service")
            events.append(
                Event(counter.next("AUDIT"), ts, host, "proc:systemd", action, f"service:{unit}", "edr")
            )
    return events


AUTH_LINE = re.compile(
    r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\S+)\s+([^\s:\[]+)(?:\[\d+\])?:\s+(.*)$"
)


def parse_auth_log(text: str, default_host: str = "linux-host", year: int = 2024) -> list[Event]:
    """Parse Linux auth.log / secure sshd and sudo lines into events."""
    events: list[Event] = []
    counter = _Counter()
    for line in text.splitlines():
        match = AUTH_LINE.match(line.strip())
        if not match:
            continue
        mon, day, hour, minute, second, host_field, process, message = match.groups()
        month = MONTHS.get(mon)
        if month is None:
            continue
        try:
            ts = datetime(year, month, int(day), int(hour), int(minute), int(second), tzinfo=timezone.utc).timestamp()
        except (ValueError, OverflowError, OSError):
            continue
        host = host_field.split(".")[0].lower() or default_host
        failed = re.search(r"Failed password for (?:invalid user )?(\S+) from (\S+)", message)
        invalid = re.search(r"Invalid user (\S+) from (\S+)", message)
        accepted = re.search(r"Accepted (\S+) for (\S+) from (\S+)", message)
        sudo = re.search(r"^\s*(\S+)\s*:.*USER=(\S+).*COMMAND=(.+)$", message)
        if failed:
            events.append(
                Event(counter.next("AUTH"), ts, host, f"user:{failed.group(1).lower()}", "auth_failed", f"host:{failed.group(2)}", "auth")
            )
        elif invalid:
            events.append(
                Event(counter.next("AUTH"), ts, host, f"user:{invalid.group(1).lower()}", "auth_invalid", f"host:{invalid.group(2)}", "auth")
            )
        elif accepted:
            events.append(
                Event(counter.next("AUTH"), ts, host, f"user:{accepted.group(2).lower()}", "auth_success", f"host:{accepted.group(3)}", "auth")
            )
        elif sudo:
            actor, _target, command = sudo.groups()
            action = "sudo_exec_suspicious" if SUSPICIOUS_COMMAND.search(command) else "sudo_exec"
            token = command.strip().split()[0] if command.strip() else "unknown"
            events.append(
                Event(counter.next("AUTH"), ts, host, f"user:{actor.lower()}", action, f"file:{_base(token)}", "edr")
            )
    return events


SNORT_LINE = re.compile(
    r"^(\d{2})/(\d{2})-(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?\s+\[\*\*\]\s+\[\d+:(\d+):\d+\]\s+(.*?)\s+\[\*\*\]"
    r".*?\{TCP\}\s+([\d.]+):(\d+)\s+->\s+([\d.]+):(\d+)"
)


def parse_snort_alerts(text: str, year: int = 2024) -> list[Alert]:
    """Parse Snort fast alert lines into alerts with a stage guess."""
    alerts: list[Alert] = []
    counter = _Counter()
    for line in text.splitlines():
        match = SNORT_LINE.match(line.strip())
        if not match:
            continue
        mon, day, hour, minute, second, sid, rule, src_ip, src_port, dst_ip, dst_port = match.groups()
        try:
            ts = datetime(year, int(mon), int(day), int(hour), int(minute), int(second), tzinfo=timezone.utc).timestamp()
        except (ValueError, OverflowError, OSError):
            continue
        priority = re.search(r"\[Priority:\s*(\d+)\]", line)
        prio = 3
        if priority and len(priority.group(1)) <= 4:
            prio = int(priority.group(1))
        severity = {1: 0.9, 2: 0.7, 3: 0.5}.get(prio, 0.3)
        lower_rule = rule.lower()
        if "scan" in lower_rule or "nmap" in lower_rule:
            stage = "Recon"
        elif "sql injection" in lower_rule or "web" in lower_rule or "exploit" in lower_rule:
            stage = "InitialAccess"
        else:
            stage = "Execution"
        alerts.append(
            Alert(
                alert_id=counter.next(f"SNORT-{sid}"),
                ts=ts,
                host=dst_ip,
                sensor="net",
                rule=rule.strip(),
                subject=f"net:{src_ip}:{src_port}",
                obj=f"net:{dst_ip}:{dst_port}",
                stage=stage,
                severity=severity,
            )
        )
    return alerts


def parse_lanl_rows(rows: Iterable[dict]) -> list[Event]:
    """Convert LANL auth rows (PIDSMaker LANL event table) to events."""
    events: list[Event] = []
    counter = _Counter()
    for row in rows:
        src = str(row.get("src_node", "unknown"))
        dst = str(row.get("dst_node", "unknown"))
        logon = str(row.get("logon_type", "network")).lower()
        auth = str(row.get("auth_type", "unknown")).lower()
        success = str(row.get("success", "Success")).lower()
        operation = str(row.get("operation", "LogOn")).lower()
        ts_raw = _finite_float(row.get("timestamp_rec", counter.n) or counter.n, float("nan"))
        if math.isnan(ts_raw):
            continue
        ts = ts_raw / 1e9 if ts_raw > 1e17 else ts_raw
        try:
            label_value = int(row.get("label", 0) or 0)
        except (TypeError, ValueError, OverflowError):
            continue
        action = f"{operation}_{logon}_{auth}_{success}"
        events.append(
            Event(
                event_id=str(row.get("event_uuid") or counter.next("LANL")),
                ts=ts,
                host=src,
                subject="proc:logon",
                action=action,
                obj=f"host:{dst}",
                sensor="auth",
                label="malicious" if label_value else "benign",
                attack_id="LANL-RED" if label_value else None,
            )
        )
    return events


CDM_MAX_DEPTH = 64


def _cdm_value(field, _depth: int = 0) -> str:
    """Return the first non-empty string inside a CDM field (often a one-key map)."""
    if _depth > CDM_MAX_DEPTH:
        return ""
    if isinstance(field, dict):
        for value in field.values():
            found = _cdm_value(value, _depth + 1)
            if found:
                return found
        return ""
    if field is None:
        return ""
    return str(field)


def _cdm_prop(props, *names: str, _depth: int = 0) -> str:
    """Find the first matching property name in a nested CDM property map."""
    if _depth > CDM_MAX_DEPTH:
        return ""
    if isinstance(props, dict):
        for name in names:
            if name in props:
                found = _cdm_value(props[name])
                if found:
                    return found
        for value in props.values():
            found = _cdm_prop(value, *names, _depth=_depth + 1)
            if found:
                return found
    return ""


def parse_cdm_json_lines(text: str) -> list[Event]:
    """Parse DARPA TC CDM JSON records (CDM18/19 style) into events."""
    import json

    subjects: dict[str, str] = {}
    files: dict[str, str] = {}
    netflows: dict[str, str] = {}
    records: list[dict] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if not isinstance(record, dict):
            continue
        datum = record.get("datum", record)
        if not isinstance(datum, dict) or not datum:
            continue
        raw_type = next(iter(datum.keys()))
        type_name = raw_type.rsplit(".", 1)[-1]
        body = datum[raw_type]
        if not isinstance(body, dict):
            continue
        records.append({"type": type_name, "body": body, "source": record.get("source", "")})
        try:
            uuid = _cdm_value(body.get("uuid"))
            props = body.get("properties") or (body.get("baseObject") or {}).get("properties") or body
            if type_name == "Subject" and uuid:
                path = _cdm_prop(props, "path", "cmd") or _cdm_prop(body, "properties", "path")
                subjects[uuid] = path
            elif type_name == "FileObject" and uuid:
                files[uuid] = _cdm_prop(props, "path", "filename")
            elif type_name == "NetFlowObject" and uuid:
                address = _cdm_prop(props, "remoteAddress")
                port = _cdm_prop(props, "remotePort")
                netflows[uuid] = f"{address}:{port}"
        except (RecursionError, AttributeError):
            continue

    events: list[Event] = []
    counter = _Counter()
    for record in records:
        type_name = record["type"]
        body = record["body"]
        if type_name not in {"Event", "Event2"}:
            continue
        try:
            uuid = _cdm_value(body.get("uuid"))
            event_type = str(body.get("type") or body.get("operation") or "").upper()
            if not event_type:
                continue
            action = event_type.replace("EVENT_", "").lower()
            subject_id = _cdm_value(body.get("subject"))
            object_id = _cdm_value(body.get("predicateObject"))
            object2_id = _cdm_value(body.get("predicateObject2"))
            subject_path = subjects.get(subject_id, "")
            subject_name = _base(subject_path) if subject_path else subject_id[:10] or "unknown"
            if object_id in files:
                obj = f"file:{_base(files[object_id]) or 'unknown'}"
            elif object_id in netflows:
                obj = f"net:{netflows[object_id]}"
            elif object2_id in files:
                obj = f"file:{_base(files[object2_id]) or 'unknown'}"
            else:
                obj = f"entity:{object_id[:10] or 'unknown'}"
            if action in {"CONNECT", "SENDTO", "RECVFROM", "ACCEPT", "BIND"}:
                sensor = "net"
            elif action in {"CHANGE_PRINCIPAL", "MODIFY_PROCESS"}:
                sensor = "auth"
            else:
                sensor = "edr"
            ts_raw = _finite_float(body.get("timestampNanos", 0) or 0, 0.0)
            ts = ts_raw / 1e9 if ts_raw > 1e15 else ts_raw
            host = (body.get("hostId") or record.get("source") or "cdm-host")
            host = str(host).split(":")[-1].lower() if ":" in str(host) else str(host).lower()
            events.append(
                Event(
                    event_id=uuid or counter.next("CDM"),
                    ts=ts,
                    host=host,
                    subject=f"proc:{subject_name}",
                    action=action,
                    obj=obj,
                    sensor=sensor,
                )
            )
        except (RecursionError, AttributeError, TypeError):
            continue
    return events


def parse_provenance_rows(rows: Iterable[dict]) -> list[Event]:
    """Convert PIDSMaker provenance event rows (src_node/operation/dst_node)."""
    events: list[Event] = []
    counter = _Counter()
    for row in rows:
        src = str(row.get("src_node", "unknown"))
        dst = str(row.get("dst_node", "unknown"))
        action = str(row.get("operation", "unknown")).lower().replace("event_", "")
        ts_raw = _finite_float(row.get("timestamp_rec", 0) or 0, 0.0)
        ts = ts_raw / 1e9 if ts_raw > 1e15 else ts_raw
        if action in {"connect", "sendto", "recvfrom", "accept", "bind"}:
            sensor = "net"
        else:
            sensor = "edr"
        events.append(
            Event(
                event_id=str(row.get("event_uuid") or counter.next("PROV")),
                ts=ts,
                host="darpa-host",
                subject=f"node:{src[:16]}",
                action=action,
                obj=f"node:{dst[:16]}",
                sensor=sensor,
            )
        )
    return events


def event_kind_preview(event: Event) -> str:
    """Small helper for tests and reports."""
    return f"{event.host}|{event.subject}|{event.action}|{entity_kind(event.obj)}"
