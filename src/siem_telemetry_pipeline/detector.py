"""Rule-based SIEM detection and correlation engine."""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from .models import (
    Alert,
    DetectionRule,
    IngestionStats,
    NormalizedEvent,
    PipelineSummary,
    SEVERITY_ORDER,
)


def _matches_filters(event: NormalizedEvent, filters: dict[str, str]) -> bool:
    for field_name, expected in filters.items():
        actual = str(getattr(event, field_name, "")).strip()
        if actual.lower() != expected.lower():
            return False
    return True


def _group_key(event: NormalizedEvent, group_by: list[str]) -> tuple[str, ...]:
    return tuple(str(getattr(event, field, "")).strip() for field in group_by)


def _unique_nonempty(values: list[str]) -> list[str]:
    seen: list[str] = []
    for val in values:
        if val and val not in seen:
            seen.append(val)
    return seen


def _build_alert(
    rule: DetectionRule,
    matched_events: list[NormalizedEvent],
    summary_text: str,
) -> Alert:
    ordered = sorted(matched_events, key=lambda e: (e.timestamp, e.event_uid))
    hosts = _unique_nonempty([e.host for e in ordered])
    users = _unique_nonempty(
        [u for e in ordered for u in (e.user, e.target_user) if u]
    )
    src_ips = _unique_nonempty([e.src_ip for e in ordered])
    return Alert(
        alert_id="",  # assigned after final sort
        rule_id=rule.rule_id,
        rule_name=rule.name,
        severity=rule.severity,
        first_seen=ordered[0].timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
        last_seen=ordered[-1].timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
        event_count=len(ordered),
        hosts=hosts,
        users=users,
        src_ips=src_ips,
        mitre_attack=list(rule.mitre_attack),
        framework_refs=list(rule.framework_refs),
        summary=summary_text,
        evidence_event_uids=[e.event_uid for e in ordered],
        recommended_action=rule.recommended_action,
    )


def _eval_threshold_rule(
    rule: DetectionRule, events: list[NormalizedEvent]
) -> list[Alert]:
    alerts: list[Alert] = []
    groups: dict[tuple[str, ...], list[NormalizedEvent]] = defaultdict(list)

    for ev in events:
        if not _matches_filters(ev, rule.filters):
            continue
        key = _group_key(ev, rule.group_by)
        if not any(key):
            continue
        groups[key].append(ev)

    window = timedelta(minutes=max(rule.window_minutes, 1))
    for key, group_events in groups.items():
        group_events.sort(key=lambda e: (e.timestamp, e.event_uid))
        i = 0
        while i < len(group_events):
            start_ts = group_events[i].timestamp
            end_ts = start_ts + window
            burst = [e for e in group_events[i:] if e.timestamp <= end_ts]

            if rule.distinct_field:
                distinct_vals = {
                    str(getattr(e, rule.distinct_field, "")).strip()
                    for e in burst
                    if str(getattr(e, rule.distinct_field, "")).strip()
                }
                metric = len(distinct_vals)
                metric_desc = f"{metric} distinct {rule.distinct_field} values"
            else:
                metric = len(burst)
                metric_desc = f"{metric} events"

            if metric >= rule.threshold:
                key_desc = ", ".join(
                    f"{f}={v}" for f, v in zip(rule.group_by, key) if v
                )
                summary = (
                    f"{rule.name}: {metric_desc} observed within {rule.window_minutes}m "
                    f"for {key_desc}."
                )
                alerts.append(_build_alert(rule, burst, summary))
                i += len(burst)
            else:
                i += 1

    return alerts


def _eval_sequence_rule(
    rule: DetectionRule, events: list[NormalizedEvent]
) -> list[Alert]:
    alerts: list[Alert] = []
    groups: dict[tuple[str, ...], list[NormalizedEvent]] = defaultdict(list)

    for ev in events:
        if not _matches_filters(ev, rule.filters):
            continue
        key = _group_key(ev, rule.group_by)
        if not all(key):
            continue
        groups[key].append(ev)

    window = timedelta(minutes=max(rule.window_minutes, 1))
    for key, group_events in groups.items():
        group_events.sort(key=lambda e: (e.timestamp, e.event_uid))
        recent_failures: list[NormalizedEvent] = []
        for ev in group_events:
            if ev.outcome == "failure":
                recent_failures.append(ev)
            elif ev.outcome == "success":
                cutoff = ev.timestamp - window
                qualifying = [f for f in recent_failures if f.timestamp >= cutoff]
                if len(qualifying) >= rule.min_failures:
                    key_desc = ", ".join(
                        f"{f}={v}" for f, v in zip(rule.group_by, key)
                    )
                    summary = (
                        f"{len(qualifying)} failed authentication attempts followed by "
                        f"successful login for {key_desc} within {rule.window_minutes}m."
                    )
                    alerts.append(_build_alert(rule, qualifying + [ev], summary))
                    recent_failures = []

    return alerts


def _eval_match_rule(
    rule: DetectionRule, events: list[NormalizedEvent]
) -> list[Alert]:
    alerts: list[Alert] = []
    cmd_pattern = re.compile(rule.command_regex, re.IGNORECASE) if rule.command_regex else None

    for ev in events:
        if not _matches_filters(ev, rule.filters):
            continue
        if cmd_pattern is not None:
            if not ev.command or not cmd_pattern.search(ev.command):
                continue

        detail = ev.command or ev.message or f"Event {ev.event_id}"
        summary = (
            f"{rule.name} on {ev.host} (user={ev.user or ev.target_user or 'unknown'}): "
            f"{detail}"
        )
        alerts.append(_build_alert(rule, [ev], summary))

    return alerts


def _eval_off_hours_rule(
    rule: DetectionRule, events: list[NormalizedEvent]
) -> list[Alert]:
    alerts: list[Alert] = []
    priv_users = set(rule.privileged_users)
    priv_actions = set(rule.privileged_actions)

    for ev in events:
        if not _matches_filters(ev, rule.filters):
            continue
        if priv_actions and ev.action not in priv_actions:
            continue

        is_priv_event = ev.action == "privileged_logon" or (
            ev.user.lower() in priv_users or ev.target_user.lower() in priv_users
        )
        if not is_priv_event:
            continue

        hour = ev.timestamp.hour
        in_business_hours = (
            rule.business_hours_start_utc <= hour < rule.business_hours_end_utc
        )
        if not in_business_hours:
            summary = (
                f"Off-hours privileged logon at {ev.timestamp.strftime('%H:%M UTC')} "
                f"on {ev.host} by {ev.user or ev.target_user} from {ev.src_ip or 'local'} "
                f"(policy window {rule.business_hours_start_utc:02d}:00-"
                f"{rule.business_hours_end_utc:02d}:00 UTC)."
            )
            alerts.append(_build_alert(rule, [ev], summary))

    return alerts


def run_detection_pipeline(
    events: list[NormalizedEvent],
    rules: list[DetectionRule],
    ingestion_stats: list[IngestionStats],
    run_timestamp: str | None = None,
) -> tuple[PipelineSummary, list[NormalizedEvent], list[Alert]]:
    """Run all configured detection rules against normalized events and summarize telemetry."""
    ordered_events = sorted(events, key=lambda e: (e.timestamp, e.event_uid))
    raw_alerts: list[Alert] = []

    for rule in rules:
        if rule.rule_type == "threshold":
            raw_alerts.extend(_eval_threshold_rule(rule, ordered_events))
        elif rule.rule_type == "sequence":
            raw_alerts.extend(_eval_sequence_rule(rule, ordered_events))
        elif rule.rule_type == "match":
            raw_alerts.extend(_eval_match_rule(rule, ordered_events))
        elif rule.rule_type == "off_hours":
            raw_alerts.extend(_eval_off_hours_rule(rule, ordered_events))

    raw_alerts.sort(
        key=lambda a: (
            SEVERITY_ORDER.get(a.severity, 99),
            a.first_seen,
            a.rule_id,
        )
    )

    alerts = [
        Alert(
            alert_id=f"ALT-{idx:03d}",
            rule_id=a.rule_id,
            rule_name=a.rule_name,
            severity=a.severity,
            first_seen=a.first_seen,
            last_seen=a.last_seen,
            event_count=a.event_count,
            hosts=a.hosts,
            users=a.users,
            src_ips=a.src_ips,
            mitre_attack=a.mitre_attack,
            framework_refs=a.framework_refs,
            summary=a.summary,
            evidence_event_uids=a.evidence_event_uids,
            recommended_action=a.recommended_action,
        )
        for idx, a in enumerate(raw_alerts, start=1)
    ]

    total_raw = sum(s.total_records for s in ingestion_stats)
    total_parsed = len(ordered_events)
    total_errors = sum(s.parse_errors for s in ingestion_stats)
    ingestion_rate = (
        round((total_parsed / total_raw) * 100.0, 1) if total_raw > 0 else 100.0
    )

    by_severity: dict[str, int] = {
        sev: 0 for sev in ("Critical", "High", "Medium", "Low")
    }
    mitre_set: set[str] = set()
    for a in alerts:
        by_severity[a.severity] = by_severity.get(a.severity, 0) + 1
        mitre_set.update(a.mitre_attack)

    by_source: dict[str, int] = {}
    by_category: dict[str, int] = {}
    for ev in ordered_events:
        by_source[ev.source_type] = by_source.get(ev.source_type, 0) + 1
        by_category[ev.category] = by_category.get(ev.category, 0) + 1

    ts = run_timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    summary = PipelineSummary(
        run_timestamp=ts,
        total_raw_records=total_raw,
        total_parsed_events=total_parsed,
        total_parse_errors=total_errors,
        ingestion_rate_pct=ingestion_rate,
        rules_loaded=len(rules),
        total_alerts=len(alerts),
        by_severity=by_severity,
        by_source=by_source,
        by_category=by_category,
        mitre_techniques=sorted(mitre_set),
        ingestion_stats=ingestion_stats,
    )

    return summary, ordered_events, alerts
