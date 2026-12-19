# SIEM Log Telemetry Pipeline

<img width="1347" height="964" alt="SIEM Log Telemetry   Security Detection Dashboard" src="https://github.com/user-attachments/assets/92a99532-e120-4f9b-8dcb-439bcfce9cc4" />

---

A zero-dependency Python CLI telemetry ingestion, normalization, and rule-based detection pipeline designed to parse **Linux Syslog (RFC 3164 & RFC 5424)** and **Windows Security Event Log** exports, detect multi-stage attacks and policy violations, and generate SOC-ready deliverables.

---

## Key Capabilities

- **Multi-Source Normalization:** Ingests RFC 3164/5424 Syslog (`sshd`, `sudo`, `usermod`) and Windows Security Event exports (JSON/CSV: Event IDs `4624`, `4625`, `4648`, `4672`, `4720`, `4728`, `4732`, `4740`, `1102`) into an **ECS-inspired UTC JSONL schema**, while safely isolating malformed lines and tracking ingestion health.
- **Configurable JSON Detection Engine (`rules/detection_rules.json`):** Supports four detection paradigms with zero code changes:
  - **Sliding-Window Thresholds:** SSH brute-force (`DET-001`) and multi-user password spraying (`DET-002`).
  - **Ordered Correlation Sequences:** Brute-force bursts followed by successful authentication (`DET-003`).
  - **High-Signal Signature & Regex Matches:** Windows Security Audit Log cleared (`DET-004`), privileged group escalation (`DET-005`), suspicious `sudo` commands (`DET-006`), and account lockouts (`DET-007`).
  - **Policy / Time-Window Violations:** Off-hours privileged logons (`DET-008`).
- **Framework Traceability:** Every detection rule maps explicitly to **MITRE ATT&CK**, **NIST SP 800-53 Rev. 5**, and **CIS Controls v8**.
- **SOC-Ready Outputs:** Generates a standalone interactive **HTML dashboard**, executive **Markdown report**, **CSV alert triage table**, structured **JSON summary**, and **NDJSON/JSONL normalized event stream**.

---

## Built-In Detection Rules

| Rule ID | Detection | Type | Severity | MITRE ATT&CK | Framework Alignment |
| --- | --- | --- | --- | --- | --- |
| `DET-001` | SSH Brute-Force Attempt | `threshold` | High | `T1110.001` | NIST 800-53 AC-7, SI-4; CIS 8.11 |
| `DET-002` | Password Spraying Campaign | `threshold` (distinct) | Critical | `T1110.003` | NIST 800-53 AC-7, IA-2; CIS 8.11 |
| `DET-003` | Brute-Force Followed by Successful Logon | `sequence` | Critical | `T1110`, `T1078` | NIST 800-53 SI-4, IR-4; CIS 8.11 |
| `DET-004` | Windows Security Audit Log Cleared (`1102`) | `match` | Critical | `T1070.001` | NIST 800-53 AU-9, SI-4; CIS 8.2 |
| `DET-005` | Privileged Group Membership Escalation | `match` | High | `T1098` | NIST 800-53 AC-2, AC-6; CIS 5.4 |
| `DET-006` | Suspicious Privileged Command Execution | `match` (regex) | High | `T1548.003`, `T1003.008` | NIST 800-53 AC-6, AU-6; CIS 5.4 |
| `DET-007` | Account Lockout Detected (`4740`) | `match` | Medium | `T1110` | NIST 800-53 AC-7; CIS 8.5 |
| `DET-008` | Off-Hours Privileged Logon | `off_hours` | Medium | `T1078.002` | NIST 800-53 AC-2(7), AU-6; CIS 6.8 |

---

## Project Structure

```text
SIEM-Log-Telemetry-Pipeline/
├── data/
│   ├── syslog_auth.log              # Synthetic RFC 3164/5424 Linux auth & sudo logs
│   └── windows_security_events.json # Synthetic Windows Security Event export
├── rules/
│   └── detection_rules.json         # Configurable JSON detection & correlation rules
├── docs/
│   └── DETECTION_ENGINEERING.md     # Normalization schema and rule engine guide
├── src/siem_telemetry_pipeline/
│   ├── models.py                    # Typed dataclasses for events, rules, alerts, and metrics
│   ├── parsers.py                   # Syslog (RFC 3164/5424), Windows JSON/CSV, and rule loaders
│   ├── detector.py                  # Threshold, sequence, signature, and off-hours detection engine
│   ├── reporters.py                 # HTML dashboard, Markdown, CSV, JSON, and JSONL writers
│   └── cli.py                       # Command-line interface
├── tests/
│   └── test_pipeline.py             # Unit tests covering parsing, correlation, and CLI outputs
├── output/                          # Generated sample SOC deliverables
├── run_pipeline.py                  # Convenience root entry point
└── pyproject.toml                   # Package metadata (Python 3.10+, zero dependencies)
```

---

## Quick Start

Requires **Python 3.10+** (standard library only — no third-party packages required).

### 1. Run the sample telemetry pipeline

```bash
python run_pipeline.py --run-timestamp 2026-12-10T16:30:00Z
```

### 2. Run with custom log sources or rules

```bash
python run_pipeline.py \
  --syslog path/to/auth.log \
  --windows path/to/security_events.json \
  --rules path/to/custom_rules.json \
  --output-dir soc_triage_output \
  --formats html md csv json jsonl
```

### 3. Run the unit test suite

```bash
python -m unittest discover -s tests -v
```

---

## Generated Deliverables

- **`output/siem_dashboard.html`** — Standalone interactive SOC dashboard with KPI cards, ingestion health per source, MITRE ATT&CK badges, and live-filterable Security Alerts & Normalized Telemetry tabs.
- **`output/siem_report.md`** — Executive Markdown incident & telemetry summary.
- **`output/alerts.csv`** — Flat alert triage table ready for SOAR, Jira, or Excel.
- **`output/siem_results.json`** — Machine-readable summary and alerts payload.
- **`output/normalized_events.jsonl`** — ECS-inspired NDJSON/JSONL normalized event stream.

---

## Disclaimer

All log streams, hostnames, usernames, and IP addresses (RFC 5737 documentation blocks `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` and RFC 1918 lab subnets `10.10.x.x`) in `data/` are 100% synthetic sample telemetry created for demonstration and testing purposes.

---

## Author & Portfolio

Built by **Jonathan Médor** — explore more cybersecurity and GRC projects on [my GitHub profile](https://github.com/jonathanmedor) or connect on [LinkedIn](https://www.linkedin.com/in/jonathan-medor).
