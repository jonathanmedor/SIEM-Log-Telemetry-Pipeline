"""Unit tests for the SIEM Log Telemetry Pipeline."""

from __future__ import annotations

import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from siem_telemetry_pipeline.cli import main  # noqa: E402
from siem_telemetry_pipeline.detector import run_detection_pipeline  # noqa: E402
from siem_telemetry_pipeline.parsers import (  # noqa: E402
    load_detection_rules,
    parse_syslog_file,
    parse_windows_events_file,
)


class TestSiemTelemetryPipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.syslog_path = ROOT_DIR / "data" / "syslog_auth.log"
        cls.windows_path = ROOT_DIR / "data" / "windows_security_events.json"
        cls.rules_path = ROOT_DIR / "rules" / "detection_rules.json"

        cls.sys_events, cls.sys_stats = parse_syslog_file(cls.syslog_path, default_year=2026)
        cls.win_events, cls.win_stats = parse_windows_events_file(cls.windows_path)
        cls.rules = load_detection_rules(cls.rules_path)
        cls.summary, cls.events, cls.alerts = run_detection_pipeline(
            events=cls.sys_events + cls.win_events,
            rules=cls.rules,
            ingestion_stats=[cls.sys_stats, cls.win_stats],
            run_timestamp="2026-12-10T16:30:00Z",
        )

    def test_syslog_parses_rfc3164_and_rfc5424_and_isolates_malformed_line(self) -> None:
        self.assertEqual(self.sys_stats.total_records, 26)
        self.assertEqual(self.sys_stats.parsed_records, 25)
        self.assertEqual(self.sys_stats.parse_errors, 1)
        # Verify RFC 5424 root login parsed properly
        root_events = [e for e in self.sys_events if e.user == "root" and e.host == "srv-db-01"]
        self.assertEqual(len(root_events), 1)
        self.assertEqual(root_events[0].src_ip, "198.51.100.99")

    def test_windows_events_parsed_cleanly(self) -> None:
        self.assertEqual(self.win_stats.total_records, 15)
        self.assertEqual(self.win_stats.parsed_records, 15)
        self.assertEqual(self.win_stats.parse_errors, 0)

    def test_ssh_brute_force_and_password_spray_detected(self) -> None:
        det001 = [a for a in self.alerts if a.rule_id == "DET-001"]
        self.assertEqual(len(det001), 1)
        self.assertIn("198.51.100.42", det001[0].src_ips)

        det002 = [a for a in self.alerts if a.rule_id == "DET-002"]
        spray_ips = {ip for a in det002 for ip in a.src_ips}
        self.assertEqual(spray_ips, {"192.0.2.88", "198.51.100.42"})

    def test_bruteforce_followed_by_compromise_without_false_positive(self) -> None:
        det003 = [a for a in self.alerts if a.rule_id == "DET-003"]
        self.assertEqual(len(det003), 1)
        self.assertIn("svc_deploy", det003[0].users)
        self.assertIn("203.0.113.77", det003[0].src_ips)
        self.assertEqual(det003[0].event_count, 5)  # 4 failures + 1 success

    def test_audit_log_cleared_and_privileged_group_escalations_detected(self) -> None:
        det004 = [a for a in self.alerts if a.rule_id == "DET-004"]
        self.assertEqual(len(det004), 1)
        self.assertEqual(det004[0].severity, "Critical")
        self.assertIn("DC-CORP-01", det004[0].hosts)

        det005 = [a for a in self.alerts if a.rule_id == "DET-005"]
        self.assertEqual(len(det005), 2)
        escalated_targets = {u for a in det005 for u in a.users}
        self.assertIn("svc_deploy", escalated_targets)
        self.assertIn("svc_helpdesk", escalated_targets)

    def test_suspicious_sudo_command_only_flags_malicious_command(self) -> None:
        det006 = [a for a in self.alerts if a.rule_id == "DET-006"]
        self.assertEqual(len(det006), 1)
        self.assertIn("/etc/shadow", det006[0].summary)

    def test_off_hours_privileged_logon_excludes_business_hours_admin(self) -> None:
        det008 = [a for a in self.alerts if a.rule_id == "DET-008"]
        self.assertEqual(len(det008), 2)
        flagged_users = {u for a in det008 for u in a.users}
        self.assertEqual(flagged_users, {"root", "adm_backup"})
        self.assertNotIn("adm_kwhite", flagged_users)

    def test_cli_generates_all_five_deliverables(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            rc = main(
                [
                    "--syslog",
                    str(self.syslog_path),
                    "--windows",
                    str(self.windows_path),
                    "--rules",
                    str(self.rules_path),
                    "--run-timestamp",
                    "2026-12-10T16:30:00Z",
                    "--output-dir",
                    str(out_dir),
                ]
            )
            self.assertEqual(rc, 0)

            expected = [
                out_dir / "siem_dashboard.html",
                out_dir / "siem_report.md",
                out_dir / "alerts.csv",
                out_dir / "siem_results.json",
                out_dir / "normalized_events.jsonl",
            ]
            for p in expected:
                self.assertTrue(p.exists(), f"Missing output file: {p}")

            jsonl_lines = (out_dir / "normalized_events.jsonl").read_text(
                encoding="utf-8"
            ).splitlines()
            self.assertEqual(len(jsonl_lines), 40)

            payload = json.loads(
                (out_dir / "siem_results.json").read_text(encoding="utf-8")
            )
            self.assertEqual(payload["summary"]["total_alerts"], len(payload["alerts"]))

            with (out_dir / "alerts.csv").open("r", encoding="utf-8", newline="") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(len(rows), payload["summary"]["total_alerts"])

            html_text = (out_dir / "siem_dashboard.html").read_text(encoding="utf-8")
            self.assertIn("SIEM Log Telemetry &amp; Security Detection Dashboard", html_text)
            self.assertIn("DET-004", html_text)


if __name__ == "__main__":
    unittest.main()
