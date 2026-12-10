"""Multi-source log parsers (RFC 3164/5424 Syslog & Windows Security Events) and rule loader."""

from __future__ import annotations

import csv
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from .models import DetectionRule, IngestionStats, NormalizedEvent

# RFC 3164: "Dec 10 08:05:11 srv-web-01 sshd[4102]: Accepted publickey for jsmith from 10.10.20.15 port 51234 ssh2"
RFC3164_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<service>[a-zA-Z0-9_.\-/]+)(?:\[\d+\])?:\s+(?P<msg>.+)$"
)

# RFC 5424: "<34>1 2026-12-10T02:14:33Z srv-db-01 sshd 3891 - - Accepted password for root from 198.51.100.99 ..."
RFC5424_RE = re.compile(
    r"^<\d+>\d+\s+(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+"
    r"(?P<host>\S+)\s+(?P<service>\S+)\s+\S+\s+\S+\s+\S+\s+(?P<msg>.+)$"
)

SSH_FAILED_RE = re.compile(
    r"Failed\s+\S+\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)"
)
SSH_ACCEPTED_RE = re.compile(
    r"Accepted\s+\S+\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)"
)
SUDO_RE = re.compile(
    r"^\s*(?P<user>[a-zA-Z0-9_.-]+)\s*:\s*.*USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<cmd>.+)$"
)
USERMOD_GROUP_RE = re.compile(
    r"add\s+'(?P<target>[^']+)'\s+to\s+group\s+'(?P<group>[^']+)'"
)

WINDOWS_EVENT_META: dict[str, tuple[str, str, str]] = {
    # event_id -> (category, action, outcome)
    "4624": ("authentication", "windows_logon", "success"),
    "4625": ("authentication", "windows_logon", "failure"),
    "4648": ("authentication", "explicit_credential_logon", "success"),
    "4672": ("privilege", "privileged_logon", "success"),
    "4720": ("account_management", "account_created", "success"),
    "4728": ("account_management", "privileged_group_add", "success"),
    "4732": ("account_management", "privileged_group_add", "success"),
    "4740": ("authentication", "account_lockout", "failure"),
    "1102": ("audit_defense", "audit_log_cleared", "success"),
}

PRIVILEGED_LINUX_GROUPS = {"sudo", "wheel", "admin", "root", "docker"}


def _parse_iso_utc(ts_str: str) -> datetime:
    cleaned = ts_str.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _normalize_syslog_message(
    event_uid: str,
    timestamp: datetime,
    host: str,
    service: str,
    msg: str,
    raw: str,
) -> NormalizedEvent:
    svc = service.lower()
    category = "system"
    action = f"{svc}_event"
    outcome = "unknown"
    user = ""
    target_user = ""
    src_ip = ""
    command = ""
    event_id = svc.upper()

    if svc == "sshd":
        m_fail = SSH_FAILED_RE.search(msg)
        m_ok = SSH_ACCEPTED_RE.search(msg)
        if m_fail:
            category = "authentication"
            action = "ssh_login"
            outcome = "failure"
            user = m_fail.group("user")
            target_user = user
            src_ip = m_fail.group("ip")
            event_id = "SSH_AUTH_FAIL"
        elif m_ok:
            category = "authentication"
            action = "ssh_login"
            outcome = "success"
            user = m_ok.group("user")
            target_user = user
            src_ip = m_ok.group("ip")
            event_id = "SSH_AUTH_OK"
    elif svc == "sudo":
        m_sudo = SUDO_RE.search(msg)
        if m_sudo:
            category = "privilege"
            action = "sudo_exec"
            outcome = "success"
            user = m_sudo.group("user")
            target_user = m_sudo.group("target")
            command = m_sudo.group("cmd").strip()
            event_id = "SUDO_CMD"
    elif svc == "usermod":
        m_grp = USERMOD_GROUP_RE.search(msg)
        if m_grp:
            target_user = m_grp.group("target")
            group_name = m_grp.group("group").lower()
            category = "account_management"
            action = (
                "privileged_group_add"
                if group_name in PRIVILEGED_LINUX_GROUPS
                else "group_member_add"
            )
            outcome = "success"
            user = "root"
            event_id = "USERMOD_GRP"

    return NormalizedEvent(
        event_uid=event_uid,
        timestamp=timestamp,
        source_type="syslog",
        host=host,
        service=svc,
        event_id=event_id,
        category=category,
        action=action,
        outcome=outcome,
        user=user,
        target_user=target_user,
        src_ip=src_ip,
        command=command,
        message=msg,
        raw=raw,
    )


def parse_syslog_file(
    path: Path, default_year: int = 2026
) -> tuple[list[NormalizedEvent], IngestionStats]:
    """Parse RFC 3164 and RFC 5424 Syslog lines into NormalizedEvent records."""
    events: list[NormalizedEvent] = []
    total = 0
    errors = 0

    for line_no, line in enumerate(
        path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        total += 1
        uid = f"SYS-{line_no:04d}"

        m5424 = RFC5424_RE.match(stripped)
        if m5424:
            try:
                ts = _parse_iso_utc(m5424.group("ts"))
                events.append(
                    _normalize_syslog_message(
                        event_uid=uid,
                        timestamp=ts,
                        host=m5424.group("host"),
                        service=m5424.group("service"),
                        msg=m5424.group("msg"),
                        raw=stripped,
                    )
                )
            except ValueError:
                errors += 1
            continue

        m3164 = RFC3164_RE.match(stripped)
        if m3164:
            try:
                ts = datetime.strptime(
                    f"{default_year} {m3164.group('month')} {m3164.group('day')} {m3164.group('time')}",
                    "%Y %b %d %H:%M:%S",
                ).replace(tzinfo=timezone.utc)
                events.append(
                    _normalize_syslog_message(
                        event_uid=uid,
                        timestamp=ts,
                        host=m3164.group("host"),
                        service=m3164.group("service"),
                        msg=m3164.group("msg"),
                        raw=stripped,
                    )
                )
            except ValueError:
                errors += 1
            continue

        errors += 1

    stats = IngestionStats(
        source_name=path.name,
        total_records=total,
        parsed_records=len(events),
        parse_errors=errors,
    )
    return events, stats


def parse_windows_events_file(
    path: Path,
) -> tuple[list[NormalizedEvent], IngestionStats]:
    """Parse Windows Security Event exports (JSON list or CSV) into NormalizedEvent records."""
    suffix = path.suffix.lower()
    if suffix == ".json":
        raw_rows = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw_rows, list):
            raise ValueError(f"Windows event JSON at {path} must be a list of objects.")
    elif suffix == ".csv":
        with path.open("r", encoding="utf-8", newline="") as handle:
            raw_rows = list(csv.DictReader(handle))
    else:
        raise ValueError(f"Unsupported Windows event file format: {path.suffix}")

    events: list[NormalizedEvent] = []
    errors = 0

    for idx, row in enumerate(raw_rows, start=1):
        try:
            ts = _parse_iso_utc(str(row["timestamp"]))
            event_id = str(row["event_id"]).strip()
            host = str(row["host"]).strip()
            category, action, outcome = WINDOWS_EVENT_META.get(
                event_id, ("system", f"windows_event_{event_id}", "unknown")
            )
            events.append(
                NormalizedEvent(
                    event_uid=f"WIN-{idx:04d}",
                    timestamp=ts,
                    source_type="windows_security",
                    host=host,
                    service="windows_security",
                    event_id=event_id,
                    category=category,
                    action=action,
                    outcome=outcome,
                    user=str(row.get("user") or "").strip(),
                    target_user=str(row.get("target_user") or "").strip(),
                    src_ip=str(row.get("src_ip") or "").strip(),
                    logon_type=str(row.get("logon_type") or "").strip(),
                    command=str(row.get("command") or "").strip(),
                    message=str(row.get("message") or "").strip(),
                    raw=json.dumps(row, sort_keys=True),
                )
            )
        except (KeyError, ValueError):
            errors += 1

    stats = IngestionStats(
        source_name=path.name,
        total_records=len(raw_rows),
        parsed_records=len(events),
        parse_errors=errors,
    )
    return events, stats


def load_detection_rules(path: Path) -> list[DetectionRule]:
    """Load and validate JSON detection rules."""
    raw_rules = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw_rules, list) or not raw_rules:
        raise ValueError(f"Detection rules file at {path} must be a non-empty JSON list.")

    rules: list[DetectionRule] = []
    seen: set[str] = set()
    valid_types = {"threshold", "sequence", "match", "off_hours"}

    for item in raw_rules:
        rid = str(item["rule_id"]).strip()
        if rid in seen:
            raise ValueError(f"Duplicate rule_id '{rid}' in {path}.")
        seen.add(rid)

        rtype = str(item["rule_type"]).strip().lower()
        if rtype not in valid_types:
            raise ValueError(
                f"Rule '{rid}' has unsupported rule_type '{rtype}'. Expected {valid_types}."
            )

        rules.append(
            DetectionRule(
                rule_id=rid,
                name=str(item["name"]).strip(),
                description=str(item["description"]).strip(),
                rule_type=rtype,
                severity=str(item["severity"]).strip(),
                mitre_attack=[str(x).strip() for x in item.get("mitre_attack", [])],
                framework_refs=[str(x).strip() for x in item.get("framework_refs", [])],
                filters={
                    str(k): str(v) for k, v in (item.get("filters") or {}).items()
                },
                recommended_action=str(item["recommended_action"]).strip(),
                group_by=[str(x).strip() for x in item.get("group_by", [])],
                distinct_field=str(item.get("distinct_field") or "").strip(),
                threshold=int(item.get("threshold") or 0),
                min_failures=int(item.get("min_failures") or 0),
                window_minutes=int(item.get("window_minutes") or 0),
                command_regex=str(item.get("command_regex") or "").strip(),
                privileged_actions=[
                    str(x).strip() for x in item.get("privileged_actions", [])
                ],
                privileged_users=[
                    str(x).strip().lower() for x in item.get("privileged_users", [])
                ],
                business_hours_start_utc=int(
                    item.get("business_hours_start_utc", 6)
                ),
                business_hours_end_utc=int(item.get("business_hours_end_utc", 20)),
            )
        )

    return rules
