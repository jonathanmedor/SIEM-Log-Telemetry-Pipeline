# SIEM Log Telemetry Pipeline

> **Status:** Scaffolded / In Planning

A zero-dependency Python automation pipeline designed to ingest, normalize, and parse **Syslog** and **Windows Event Log** telemetry to detect policy violations, brute-force attempts, privilege escalations, and anomalous authentication events.

---

## Planned Capabilities

- **Multi-Source Log Ingestion:** Parse RFC 3164/5424 Syslog streams and Windows Security Event exports (JSON/CSV/EVTX-exported XML).
- **Schema Normalization:** Normalize heterogeneous log entries into a consistent ECS-inspired JSON event schema (`timestamp`, `source`, `host`, `user`, `event_id`, `action`, `outcome`, `src_ip`).
- **Rule-Based Detection Engine:** Apply regex and threshold/correlation rules (e.g., failed login bursts, off-hours privileged access, account lockouts, impossible/anomalous source transitions) mapped to **MITRE ATT&CK** and **NIST SP 800-53 AU/SI** controls.
- **Alert & Telemetry Reporting:** Export normalized events and prioritized security alerts in **JSON, CSV, Markdown, and HTML** formats.

---

## Planned Project Structure

```text
SIEM-Log-Telemetry-Pipeline/
├── data/                            # Synthetic Syslog & Windows Event sample logs
├── rules/                           # Configurable JSON detection & correlation rules
├── src/siem_telemetry_pipeline/     # Core Python package (parsers, normalizer, detector, reporters, cli)
├── tests/                           # Unit tests (unittest)
├── output/                          # Normalized telemetry and alert reports
├── pyproject.toml                   # Package metadata (Python 3.10+, zero-dependency stdlib)
└── LICENSE                          # MIT License
```

---

## Disclaimer

All log streams, usernames, hostnames, and IP addresses in `data/` are 100% synthetic sample telemetry created for demonstration and testing purposes.

---

## Author & Portfolio

Built by **Jonathan Médor** — [GitHub](https://github.com/jonathanmedor) | [LinkedIn](https://www.linkedin.com/in/jonathan-medor)
