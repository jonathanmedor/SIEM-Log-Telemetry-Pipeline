"""Multi-format SOC report generators (HTML dashboard, Markdown, CSV, JSONL, JSON)."""

from __future__ import annotations

import csv
import html
import json
from pathlib import Path

from .models import Alert, NormalizedEvent, PipelineSummary


def write_normalized_jsonl(events: list[NormalizedEvent], output_path: Path) -> Path:
    """Write normalized ECS-inspired events as newline-delimited JSON (JSONL)."""
    lines = [json.dumps(ev.to_dict(), sort_keys=False) for ev in events]
    output_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return output_path


def write_json_report(
    summary: PipelineSummary, alerts: list[Alert], output_path: Path
) -> Path:
    """Write structured pipeline summary and triggered alerts to JSON."""
    payload = {
        "summary": summary.to_dict(),
        "alerts": [a.to_dict() for a in alerts],
    }
    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return output_path


def write_alerts_csv(alerts: list[Alert], output_path: Path) -> Path:
    """Write flat security alert table to CSV for SOAR/ticketing triage."""
    fieldnames = [
        "alert_id",
        "rule_id",
        "rule_name",
        "severity",
        "first_seen",
        "last_seen",
        "event_count",
        "hosts",
        "users",
        "src_ips",
        "mitre_attack",
        "framework_refs",
        "summary",
        "evidence_event_uids",
        "recommended_action",
    ]
    with output_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for a in alerts:
            writer.writerow(
                {
                    "alert_id": a.alert_id,
                    "rule_id": a.rule_id,
                    "rule_name": a.rule_name,
                    "severity": a.severity,
                    "first_seen": a.first_seen,
                    "last_seen": a.last_seen,
                    "event_count": a.event_count,
                    "hosts": "; ".join(a.hosts),
                    "users": "; ".join(a.users),
                    "src_ips": "; ".join(a.src_ips),
                    "mitre_attack": "; ".join(a.mitre_attack),
                    "framework_refs": "; ".join(a.framework_refs),
                    "summary": a.summary,
                    "evidence_event_uids": "; ".join(a.evidence_event_uids),
                    "recommended_action": a.recommended_action,
                }
            )
    return output_path


def write_markdown_report(
    summary: PipelineSummary, alerts: list[Alert], output_path: Path
) -> Path:
    """Write an executive SOC telemetry and alert report in Markdown."""
    lines: list[str] = [
        "# SIEM Log Telemetry & Security Detection Report",
        "",
        f"- **Run Timestamp:** `{summary.run_timestamp}`",
        f"- **Raw Records Ingested:** `{summary.total_raw_records}`",
        f"- **Normalized Events:** `{summary.total_parsed_events}` (`{summary.ingestion_rate_pct}%` ingestion success, `{summary.total_parse_errors}` parse errors)",
        f"- **Detection Rules Evaluated:** `{summary.rules_loaded}`",
        f"- **Total Security Alerts:** `{summary.total_alerts}`",
        f"- **MITRE ATT&CK Techniques Observed:** `{', '.join(summary.mitre_techniques) if summary.mitre_techniques else 'None'}`",
        "",
        "## Ingestion Health by Source",
        "",
        "| Source File | Raw Records | Parsed | Parse Errors | Ingestion Rate |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for st in summary.ingestion_stats:
        lines.append(
            f"| `{st.source_name}` | {st.total_records} | {st.parsed_records} | "
            f"{st.parse_errors} | {st.ingestion_rate_pct:.1f}% |"
        )

    lines.extend(
        [
            "",
            "## Alert Severity Breakdown",
            "",
            "| Severity | Count |",
            "| --- | ---: |",
        ]
    )
    for sev, count in summary.by_severity.items():
        lines.append(f"| **{sev}** | {count} |")

    lines.extend(
        [
            "",
            "## Triggered Security Alerts",
            "",
            "| Alert ID | Severity | Rule | Hosts | Users | Source IPs | MITRE ATT&CK | Summary | Recommended Action |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for a in alerts:
        lines.append(
            f"| `{a.alert_id}` | **{a.severity}** | `{a.rule_id}` {a.rule_name} | "
            f"{', '.join(a.hosts) or '—'} | {', '.join(a.users) or '—'} | "
            f"{', '.join(a.src_ips) or '—'} | {', '.join(a.mitre_attack)} | "
            f"{a.summary} | {a.recommended_action} |"
        )

    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return output_path


def _sev_badge(severity: str) -> str:
    return {
        "Critical": "badge-critical",
        "High": "badge-high",
        "Medium": "badge-medium",
        "Low": "badge-low",
    }.get(severity, "badge-low")


def write_html_dashboard(
    summary: PipelineSummary,
    events: list[NormalizedEvent],
    alerts: list[Alert],
    output_path: Path,
) -> Path:
    """Write a standalone, interactive HTML SOC telemetry & alert dashboard."""
    source_rows: list[str] = []
    for st in summary.ingestion_stats:
        source_rows.append(
            f"""
            <div class="stat-pill">
              <div><strong>{html.escape(st.source_name)}</strong><div class="subtext">{st.parsed_records}/{st.total_records} parsed ({st.parse_errors} errors)</div></div>
              <div class="stat-rate">{st.ingestion_rate_pct:.1f}%</div>
            </div>
            """
        )

    mitre_chips = (
        "".join(
            f'<span class="mitre-chip">{html.escape(t)}</span>'
            for t in summary.mitre_techniques
        )
        if summary.mitre_techniques
        else '<span class="muted">None</span>'
    )

    alert_rows: list[str] = []
    for a in alerts:
        search_blob = html.escape(
            f"{a.alert_id} {a.rule_id} {a.rule_name} {a.severity} "
            f"{' '.join(a.hosts)} {' '.join(a.users)} {' '.join(a.src_ips)} "
            f"{' '.join(a.mitre_attack)} {' '.join(a.framework_refs)} {a.summary}".lower()
        )
        alert_rows.append(
            f"""
            <tr data-sev="{html.escape(a.severity)}" data-search="{search_blob}">
              <td><code>{html.escape(a.alert_id)}</code><div class="subtext">{html.escape(a.rule_id)}</div></td>
              <td><span class="badge {_sev_badge(a.severity)}">{html.escape(a.severity)}</span><div class="subtext">{a.event_count} event(s)</div></td>
              <td><strong>{html.escape(a.rule_name)}</strong><div class="subtext">{html.escape(a.summary)}</div></td>
              <td><code>{html.escape(a.first_seen)}</code><div class="subtext">to {html.escape(a.last_seen)}</div></td>
              <td>{html.escape(', '.join(a.hosts) or '—')}<div class="subtext">IPs: {html.escape(', '.join(a.src_ips) or '—')}</div></td>
              <td>{html.escape(', '.join(a.users) or '—')}</td>
              <td>{''.join(f'<span class="mitre-chip">{html.escape(m)}</span>' for m in a.mitre_attack)}<div class="subtext">{html.escape(', '.join(a.framework_refs))}</div></td>
              <td>{html.escape(a.recommended_action)}</td>
            </tr>
            """
        )

    event_rows: list[str] = []
    for ev in events:
        ts = ev.timestamp.strftime("%Y-%m-%dT%H:%M:%SZ")
        search_blob = html.escape(
            f"{ev.event_uid} {ts} {ev.source_type} {ev.host} {ev.event_id} "
            f"{ev.category} {ev.action} {ev.outcome} {ev.user} {ev.target_user} "
            f"{ev.src_ip} {ev.command} {ev.message}".lower()
        )
        outcome_cls = (
            "badge-low"
            if ev.outcome == "success"
            else "badge-high"
            if ev.outcome == "failure"
            else "badge-medium"
        )
        event_rows.append(
            f"""
            <tr data-src="{html.escape(ev.source_type)}" data-cat="{html.escape(ev.category)}" data-search="{search_blob}">
              <td><code>{html.escape(ev.event_uid)}</code></td>
              <td><code>{html.escape(ts)}</code></td>
              <td>{html.escape(ev.source_type)}<div class="subtext">{html.escape(ev.host)}</div></td>
              <td><code>{html.escape(ev.event_id)}</code><div class="subtext">{html.escape(ev.category)} / {html.escape(ev.action)}</div></td>
              <td><span class="badge {outcome_cls}">{html.escape(ev.outcome)}</span></td>
              <td>{html.escape(ev.user or '—')}<div class="subtext">Target: {html.escape(ev.target_user or '—')}</div></td>
              <td><code>{html.escape(ev.src_ip or '—')}</code></td>
              <td>{html.escape(ev.command or ev.message)}</td>
            </tr>
            """
        )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>SIEM Log Telemetry &amp; Detection Dashboard</title>
<style>
  :root {{
    --bg: #0f172a; --surface: #1e293b; --surface-2: #0b1220; --border: #334155;
    --text: #f8fafc; --muted: #94a3b8; --accent: #38bdf8;
    --crit: #ef4444; --high: #f97316; --med: #eab308; --low: #3b82f6; --ok: #10b981;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }}
  .container {{ max-width: 1380px; margin: 0 auto; padding: 28px 24px 48px; }}
  header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-end; gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 18px; margin-bottom: 24px; }}
  h1 {{ margin: 0; font-size: 1.65rem; letter-spacing: -0.02em; }}
  .meta-line {{ color: var(--muted); font-size: 0.9rem; margin-top: 4px; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 14px; margin-bottom: 24px; }}
  .kpi {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 16px 18px; }}
  .kpi-label {{ font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }}
  .kpi-value {{ font-size: 1.7rem; font-weight: 700; margin-top: 4px; }}
  .kpi-sub {{ font-size: 0.8rem; color: var(--muted); margin-top: 2px; }}
  .panel-grid {{ display: grid; grid-template-columns: 1.3fr 1fr; gap: 18px; margin-bottom: 24px; }}
  @media (max-width: 960px) {{ .panel-grid {{ grid-template-columns: 1fr; }} }}
  .panel {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 18px 20px; }}
  .panel h2 {{ margin: 0 0 12px; font-size: 1.02rem; }}
  .stat-pill {{ display: flex; justify-content: space-between; align-items: center; background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; padding: 10px 14px; margin-bottom: 8px; }}
  .stat-rate {{ font-size: 1.15rem; font-weight: 700; color: var(--ok); }}
  .mitre-chip {{ display: inline-block; margin: 0 4px 4px 0; padding: 2px 7px; border-radius: 4px; font-size: 0.74rem; background: rgba(56,189,248,0.16); color: #7dd3fc; border: 1px solid rgba(56,189,248,0.45); }}
  .tabs {{ display: flex; gap: 8px; margin-bottom: 14px; }}
  .tab-btn {{ background: var(--surface); color: var(--muted); border: 1px solid var(--border); padding: 9px 16px; border-radius: 8px; cursor: pointer; font-weight: 600; }}
  .tab-btn.active {{ background: var(--accent); color: #0f172a; border-color: var(--accent); }}
  .controls-bar {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; }}
  .controls-bar input, .controls-bar select {{ background: var(--surface); color: var(--text); border: 1px solid var(--border); border-radius: 7px; padding: 8px 12px; font-size: 0.88rem; }}
  .controls-bar input {{ flex: 1; min-width: 240px; }}
  .table-wrap {{ overflow-x: auto; background: var(--surface); border: 1px solid var(--border); border-radius: 10px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.85rem; }}
  th, td {{ padding: 10px 12px; text-align: left; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ background: var(--surface-2); color: var(--muted); font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.05em; position: sticky; top: 0; }}
  tr:hover td {{ background: rgba(56, 189, 248, 0.05); }}
  code {{ background: var(--surface-2); padding: 2px 5px; border-radius: 4px; font-size: 0.8rem; color: #e2e8f0; }}
  .subtext {{ color: var(--muted); font-size: 0.77rem; margin-top: 2px; }}
  .muted {{ color: var(--muted); }}
  .badge {{ display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 0.75rem; font-weight: 700; }}
  .badge-critical {{ background: rgba(239,68,68,0.18); color: #fca5a5; border: 1px solid var(--crit); }}
  .badge-high {{ background: rgba(249,115,22,0.18); color: #fdba74; border: 1px solid var(--high); }}
  .badge-medium {{ background: rgba(234,179,8,0.18); color: #fde047; border: 1px solid var(--med); }}
  .badge-low {{ background: rgba(59,130,246,0.18); color: #93c5fd; border: 1px solid var(--low); }}
  .hidden {{ display: none; }}
  footer {{ margin-top: 24px; color: var(--muted); font-size: 0.8rem; text-align: center; }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>SIEM Log Telemetry &amp; Security Detection Dashboard</h1>
      <div class="meta-line">Run Timestamp: <code>{html.escape(summary.run_timestamp)}</code> &middot; Rules Evaluated: <code>{summary.rules_loaded}</code></div>
    </div>
    <div class="meta-line">SIEM-Log-Telemetry-Pipeline</div>
  </header>

  <section class="kpi-grid">
    <div class="kpi">
      <div class="kpi-label">Normalized Events</div>
      <div class="kpi-value" style="color: var(--accent);">{summary.total_parsed_events}</div>
      <div class="kpi-sub">{summary.total_raw_records} raw records ({summary.ingestion_rate_pct:.1f}% parsed)</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Total Alerts</div>
      <div class="kpi-value" style="color: var(--crit);">{summary.total_alerts}</div>
      <div class="kpi-sub">Crit: {summary.by_severity.get('Critical', 0)} &middot; High: {summary.by_severity.get('High', 0)} &middot; Med: {summary.by_severity.get('Medium', 0)} &middot; Low: {summary.by_severity.get('Low', 0)}</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Parse Errors</div>
      <div class="kpi-value">{summary.total_parse_errors}</div>
      <div class="kpi-sub">Malformed lines isolated safely</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">MITRE Techniques</div>
      <div class="kpi-value">{len(summary.mitre_techniques)}</div>
      <div class="kpi-sub">Unique ATT&amp;CK IDs triggered</div>
    </div>
  </section>

  <section class="panel-grid">
    <div class="panel">
      <h2>Telemetry Ingestion Health</h2>
      {''.join(source_rows)}
    </div>
    <div class="panel">
      <h2>Observed MITRE ATT&amp;CK Techniques</h2>
      <div>{mitre_chips}</div>
    </div>
  </section>

  <div class="tabs">
    <button class="tab-btn active" onclick="switchTab('alerts', this)">Security Alerts ({summary.total_alerts})</button>
    <button class="tab-btn" onclick="switchTab('events', this)">Normalized Telemetry ({summary.total_parsed_events})</button>
  </div>

  <div class="controls-bar">
    <input id="searchInput" type="search" placeholder="Search by Alert ID, host, user, IP, MITRE technique, event ID, or message..." oninput="applyFilters()" />
    <select id="sevFilter" onchange="applyFilters()">
      <option value="">All Severities</option>
      <option value="Critical">Critical</option>
      <option value="High">High</option>
      <option value="Medium">Medium</option>
      <option value="Low">Low</option>
    </select>
    <select id="srcFilter" onchange="applyFilters()" style="display:none;">
      <option value="">All Sources</option>
      <option value="syslog">syslog</option>
      <option value="windows_security">windows_security</option>
    </select>
  </div>

  <div id="tab-alerts" class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Alert</th>
          <th>Severity</th>
          <th>Detection &amp; Summary</th>
          <th>Time Window (UTC)</th>
          <th>Hosts &amp; IPs</th>
          <th>Users</th>
          <th>MITRE / Frameworks</th>
          <th>Recommended Action</th>
        </tr>
      </thead>
      <tbody id="alertsBody">
        {''.join(alert_rows)}
      </tbody>
    </table>
  </div>

  <div id="tab-events" class="table-wrap hidden">
    <table>
      <thead>
        <tr>
          <th>UID</th>
          <th>Timestamp (UTC)</th>
          <th>Source / Host</th>
          <th>Event / Action</th>
          <th>Outcome</th>
          <th>User</th>
          <th>Source IP</th>
          <th>Command / Message</th>
        </tr>
      </thead>
      <tbody id="eventsBody">
        {''.join(event_rows)}
      </tbody>
    </table>
  </div>

  <footer>Generated by SIEM-Log-Telemetry-Pipeline &middot; 100% synthetic RFC 5737 / RFC 1918 lab telemetry</footer>
</div>

<script>
  function switchTab(tabName, btn) {{
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById('tab-alerts').classList.toggle('hidden', tabName !== 'alerts');
    document.getElementById('tab-events').classList.toggle('hidden', tabName !== 'events');
    document.getElementById('sevFilter').style.display = tabName === 'alerts' ? '' : 'none';
    document.getElementById('srcFilter').style.display = tabName === 'events' ? '' : 'none';
    applyFilters();
  }}

  function applyFilters() {{
    const q = document.getElementById('searchInput').value.trim().toLowerCase();
    const sev = document.getElementById('sevFilter').value;
    const src = document.getElementById('srcFilter').value;

    document.querySelectorAll('#alertsBody tr').forEach(row => {{
      const ok = (!q || row.dataset.search.includes(q)) && (!sev || row.dataset.sev === sev);
      row.style.display = ok ? '' : 'none';
    }});

    document.querySelectorAll('#eventsBody tr').forEach(row => {{
      const ok = (!q || row.dataset.search.includes(q)) && (!src || row.dataset.src === src);
      row.style.display = ok ? '' : 'none';
    }});
  }}
</script>
</body>
</html>
"""
    output_path.write_text(doc, encoding="utf-8")
    return output_path
