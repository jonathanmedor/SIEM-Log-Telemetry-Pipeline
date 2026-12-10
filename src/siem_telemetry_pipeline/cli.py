"""Command-line interface for the SIEM Log Telemetry Pipeline."""

from __future__ import annotations

import argparse
from pathlib import Path

from .detector import run_detection_pipeline
from .models import IngestionStats, NormalizedEvent
from .parsers import (
    load_detection_rules,
    parse_syslog_file,
    parse_windows_events_file,
)
from .reporters import (
    write_alerts_csv,
    write_html_dashboard,
    write_json_report,
    write_markdown_report,
    write_normalized_jsonl,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="siem-pipeline",
        description=(
            "Ingest and normalize Syslog and Windows Security Event telemetry, "
            "run configurable detection & correlation rules, and generate SOC reports."
        ),
    )
    parser.add_argument(
        "--syslog",
        type=Path,
        default=Path("data/syslog_auth.log"),
        help="Path to RFC 3164/5424 Syslog file (default: data/syslog_auth.log)",
    )
    parser.add_argument(
        "--windows",
        type=Path,
        default=Path("data/windows_security_events.json"),
        help="Path to Windows Security Event JSON/CSV export (default: data/windows_security_events.json)",
    )
    parser.add_argument(
        "--rules",
        type=Path,
        default=Path("rules/detection_rules.json"),
        help="Path to JSON detection rules file (default: rules/detection_rules.json)",
    )
    parser.add_argument(
        "--year",
        type=int,
        default=2026,
        help="Default calendar year for RFC 3164 Syslog timestamps (default: 2026)",
    )
    parser.add_argument(
        "--run-timestamp",
        type=str,
        default=None,
        help="Optional fixed UTC ISO timestamp for deterministic reports (e.g. 2026-12-10T16:30:00Z)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("output"),
        help="Directory where pipeline artifacts will be written (default: output)",
    )
    parser.add_argument(
        "--formats",
        nargs="+",
        choices=["html", "md", "csv", "json", "jsonl"],
        default=["html", "md", "csv", "json", "jsonl"],
        help="Output formats to generate (default: html md csv json jsonl)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    events: list[NormalizedEvent] = []
    stats: list[IngestionStats] = []

    if args.syslog and args.syslog.exists():
        sys_events, sys_stats = parse_syslog_file(args.syslog, default_year=args.year)
        events.extend(sys_events)
        stats.append(sys_stats)

    if args.windows and args.windows.exists():
        win_events, win_stats = parse_windows_events_file(args.windows)
        events.extend(win_events)
        stats.append(win_stats)

    rules = load_detection_rules(args.rules)

    summary, ordered_events, alerts = run_detection_pipeline(
        events=events,
        rules=rules,
        ingestion_stats=stats,
        run_timestamp=args.run_timestamp,
    )

    args.output_dir.mkdir(parents=True, exist_ok=True)
    generated: list[Path] = []

    if "html" in args.formats:
        generated.append(
            write_html_dashboard(
                summary, ordered_events, alerts, args.output_dir / "siem_dashboard.html"
            )
        )
    if "md" in args.formats:
        generated.append(
            write_markdown_report(
                summary, alerts, args.output_dir / "siem_report.md"
            )
        )
    if "csv" in args.formats:
        generated.append(
            write_alerts_csv(alerts, args.output_dir / "alerts.csv")
        )
    if "json" in args.formats:
        generated.append(
            write_json_report(summary, alerts, args.output_dir / "siem_results.json")
        )
    if "jsonl" in args.formats:
        generated.append(
            write_normalized_jsonl(
                ordered_events, args.output_dir / "normalized_events.jsonl"
            )
        )

    print("=== SIEM Log Telemetry Pipeline Complete ===")
    print(f"Run Timestamp      : {summary.run_timestamp}")
    print(
        f"Events Normalized  : {summary.total_parsed_events}/{summary.total_raw_records} "
        f"({summary.ingestion_rate_pct:.1f}%, {summary.total_parse_errors} parse errors)"
    )
    print(f"Rules Evaluated    : {summary.rules_loaded}")
    print(f"Total Alerts       : {summary.total_alerts}")
    print(
        "Severity Breakdown : "
        + ", ".join(f"{k}={v}" for k, v in summary.by_severity.items())
    )
    print(
        "MITRE ATT&CK       : "
        + (", ".join(summary.mitre_techniques) if summary.mitre_techniques else "None")
    )
    print("Generated Deliverables:")
    for path in generated:
        print(f"  - {path.as_posix()}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
