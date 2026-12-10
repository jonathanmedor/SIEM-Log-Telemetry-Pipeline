"""Typed data models for the SIEM Log Telemetry Pipeline."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime


SEVERITY_ORDER: dict[str, int] = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
}


@dataclass(frozen=True)
class NormalizedEvent:
    """ECS-inspired normalized telemetry event from Syslog or Windows Security Logs."""

    event_uid: str
    timestamp: datetime
    source_type: str  # "syslog" | "windows_security"
    host: str
    service: str
    event_id: str
    category: str  # "authentication" | "privilege" | "account_management" | "audit_defense" | "system"
    action: str
    outcome: str  # "success" | "failure" | "unknown"
    user: str = ""
    target_user: str = ""
    src_ip: str = ""
    logon_type: str = ""
    command: str = ""
    message: str = ""
    raw: str = ""

    def to_dict(self) -> dict:
        return {
            "event_uid": self.event_uid,
            "timestamp": self.timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source_type": self.source_type,
            "host": self.host,
            "service": self.service,
            "event_id": self.event_id,
            "category": self.category,
            "action": self.action,
            "outcome": self.outcome,
            "user": self.user,
            "target_user": self.target_user,
            "src_ip": self.src_ip,
            "logon_type": self.logon_type,
            "command": self.command,
            "message": self.message,
        }


@dataclass(frozen=True)
class DetectionRule:
    """Configurable JSON detection or correlation rule."""

    rule_id: str
    name: str
    description: str
    rule_type: str  # "threshold" | "sequence" | "match" | "off_hours"
    severity: str
    mitre_attack: list[str]
    framework_refs: list[str]
    filters: dict[str, str]
    recommended_action: str
    group_by: list[str] = field(default_factory=list)
    distinct_field: str = ""
    threshold: int = 0
    min_failures: int = 0
    window_minutes: int = 0
    command_regex: str = ""
    privileged_actions: list[str] = field(default_factory=list)
    privileged_users: list[str] = field(default_factory=list)
    business_hours_start_utc: int = 6
    business_hours_end_utc: int = 20

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Alert:
    """Triggered security alert produced by the detection engine."""

    alert_id: str
    rule_id: str
    rule_name: str
    severity: str
    first_seen: str
    last_seen: str
    event_count: int
    hosts: list[str]
    users: list[str]
    src_ips: list[str]
    mitre_attack: list[str]
    framework_refs: list[str]
    summary: str
    evidence_event_uids: list[str]
    recommended_action: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class IngestionStats:
    """Telemetry ingestion health metrics per source."""

    source_name: str
    total_records: int
    parsed_records: int
    parse_errors: int

    @property
    def ingestion_rate_pct(self) -> float:
        if self.total_records == 0:
            return 100.0
        return round((self.parsed_records / self.total_records) * 100.0, 1)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["ingestion_rate_pct"] = self.ingestion_rate_pct
        return data


@dataclass(frozen=True)
class PipelineSummary:
    """Top-level telemetry and detection metrics for a pipeline run."""

    run_timestamp: str
    total_raw_records: int
    total_parsed_events: int
    total_parse_errors: int
    ingestion_rate_pct: float
    rules_loaded: int
    total_alerts: int
    by_severity: dict[str, int]
    by_source: dict[str, int]
    by_category: dict[str, int]
    mitre_techniques: list[str]
    ingestion_stats: list[IngestionStats]

    def to_dict(self) -> dict:
        return {
            "run_timestamp": self.run_timestamp,
            "total_raw_records": self.total_raw_records,
            "total_parsed_events": self.total_parsed_events,
            "total_parse_errors": self.total_parse_errors,
            "ingestion_rate_pct": self.ingestion_rate_pct,
            "rules_loaded": self.rules_loaded,
            "total_alerts": self.total_alerts,
            "by_severity": self.by_severity,
            "by_source": self.by_source,
            "by_category": self.by_category,
            "mitre_techniques": self.mitre_techniques,
            "ingestion_stats": [s.to_dict() for s in self.ingestion_stats],
        }
