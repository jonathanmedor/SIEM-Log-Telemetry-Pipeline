# Detection Engineering & Telemetry Normalization Guide

This document describes the normalized event schema, supported log sources, and rule architecture powering **SIEM-Log-Telemetry-Pipeline**.

---

## 1. Ingestion & Normalization Pipeline

```text
[RFC 3164/5424 Syslog] ──┐
                         ├──► parsers.py (Regex & JSON/CSV) ──► NormalizedEvent (ECS-inspired)
[Windows Security Logs] ─┘                                              │
                                                                        ▼
                                                             detector.py (rules/*.json)
                                                                        │
                                    ┌───────────────┬──────────────┬────┴──────────┬───────────────┐
                                    ▼               ▼              ▼               ▼               ▼
                             siem_dashboard.html  siem_report.md  alerts.csv  siem_results.json  normalized_events.jsonl
```

### Normalized Event Schema (`NormalizedEvent`)

Every parsed record is converted to a uniform UTC-normalized event written to `output/normalized_events.jsonl`:

| Field | Description | Example |
| --- | --- | --- |
| `event_uid` | Unique deterministic event ID | `SYS-0016`, `WIN-0013` |
| `timestamp` | UTC ISO-8601 timestamp | `2026-12-10T11:03:18Z` |
| `source_type` | Telemetry source | `syslog`, `windows_security` |
| `host` | Originating hostname | `srv-bastion-01`, `DC-CORP-01` |
| `event_id` | Native or normalized event ID | `SSH_AUTH_FAIL`, `4625`, `1102` |
| `category` | High-level security domain | `authentication`, `privilege`, `account_management`, `audit_defense` |
| `action` | Normalized action verb | `ssh_login`, `sudo_exec`, `privileged_group_add`, `audit_log_cleared` |
| `outcome` | Execution result | `success`, `failure`, `unknown` |
| `user` / `target_user` | Actor and target identity | `adm_backup`, `svc_helpdesk` |
| `src_ip` | Source IP address (RFC 5737 / RFC 1918) | `198.51.100.42`, `10.10.99.44` |
| `command` | Executed command (if applicable) | `/bin/cat /etc/shadow` |

Malformed lines are isolated cleanly and surfaced in `IngestionStats` (`parse_errors` and `ingestion_rate_pct`) rather than crashing the pipeline.

---

## 2. Detection Rule Types (`rules/detection_rules.json`)

New detections can be added in JSON without modifying Python code:

1. **`threshold`** — Sliding time-window count (or distinct-value count via `distinct_field`) grouped by `group_by` fields (e.g., SSH brute force `DET-001`, password spraying `DET-002`).
2. **`sequence`** — Ordered multi-event correlation requiring `>= min_failures` followed by a `success` for the same `group_by` key within `window_minutes` (e.g., brute-force compromise `DET-003`).
3. **`match`** — Single-event high-signal signature matching exact fields and optional `command_regex` (e.g., Event `1102` audit log clear `DET-004`, privileged group add `DET-005`, suspicious `sudo` commands `DET-006`, account lockout `DET-007`).
4. **`off_hours`** — Policy-violation detection flagging privileged logons outside configured UTC business hours (`business_hours_start_utc`..`business_hours_end_utc`, e.g., `DET-008`).
