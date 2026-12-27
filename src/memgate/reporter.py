"""Create-only report emitters: text, report.json, PR-ready report.md, zero-script CSP report.html, and scrub output."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from memgate.models import ScrubSummary
from memgate.rules import RULE_CATALOG
from memgate.safety import (
    create_output_dir,
    redact_data,
    redact_text,
    write_create_only_file,
)

CSP_POLICY = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "img-src 'self' data:; "
    "script-src 'none'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'none';"
)


def _esc(val: Any) -> str:
    return html.escape(redact_text(str(val), scrub_secret_tokens=True), quote=True)


def render_rules_catalog(output_format: str = "text") -> str:
    """Render deterministic catalog of all MG101-MG402 rules in text, json, or markdown."""
    items = [spec.to_dict() for spec in RULE_CATALOG]
    if output_format == "json":
        return json.dumps({"tool": "memgate", "rules": items}, indent=2, ensure_ascii=False) + "\n"
    if output_format == "markdown":
        lines = [
            "# memgate Deterministic Rule Catalog (`MG101`–`MG402`)",
            "",
            "| Rule ID | Family | Severity | Name | Summary |",
            "| :---: | :---: | :---: | :--- | :--- |",
        ]
        for item in items:
            lines.append(
                f"| `{item['rule_id']}` | `{item['family']}` | `{item['default_severity']}` | "
                f"`{item['rule_name']}` | {item['summary']} |"
            )
        lines.append("")
        return "\n".join(lines)

    lines = ["memgate deterministic rule catalog (MG101-MG402):"]
    for item in items:
        lines.append(
            f"  - {item['rule_id']} [{item['default_severity'].upper()}] ({item['rule_name']}): {item['summary']}"
        )
    return "\n".join(lines) + "\n"


def render_scrub_text(summary: ScrubSummary) -> str:
    """Render concise redacted terminal summary for `memgate scrub`."""
    safe = redact_data(summary.to_dict(), scrub_secret_tokens=True)
    lines = [
        (
            f"[SCRUBBED] memgate scrub ({safe['file_format']}) | source={safe['source']} -> "
            f"out={safe['output']} (create-only, source untouched, exit=0)"
        ),
        (
            f"  Modifications ({safe['total_modifications']} total): "
            f"secrets={safe['secrets_redacted']}, "
            f"private_ips={safe['private_ips_redacted']}, "
            f"host_paths={safe['host_paths_redacted']}, "
            f"trojan_unicode={safe['invisible_unicode_stripped']}, "
            f"imperative_comments={safe['imperative_comments_stripped']}"
        ),
        f"  SHA-256: source={safe['source_sha256'][:16]}... -> output={safe['output_sha256'][:16]}...",
    ]
    return redact_text("\n".join(lines) + "\n", scrub_secret_tokens=True)


def render_scrub_json(summary: ScrubSummary) -> str:
    """Render canonical redacted JSON summary for `memgate scrub`."""
    safe = redact_data(summary.to_dict(), scrub_secret_tokens=True)
    return json.dumps({"tool": "memgate", "action": "scrub", "exit_code": 0, "result": safe}, indent=2, ensure_ascii=False) + "\n"


def render_report_text(report: dict[str, Any], written: dict[str, str] | None = None) -> str:
    """Render concise redacted terminal summary."""
    safe = redact_data(report, scrub_secret_tokens=True)
    stats = safe["stats"]
    summary = safe["summary"]
    budget = safe.get("memory_budget", {})
    status = str(safe["status"]).upper()

    lines: list[str] = [
        (
            f"[{status}] memgate scan ({safe['elapsed_ms']} ms) | target={safe['target']} "
            f"({safe['target_kind']}) | blocking={summary['blocking_count']}/{summary['finding_count']} "
            f"(fail-on={safe['fail_on']}, exit={safe['exit_code']})"
        ),
        (
            f"  Scanned: {stats.get('memory_files_scanned', 0)} memory file(s), "
            f"{stats.get('stores_detected', 0)} store kind(s), "
            f"{budget.get('total_estimated_tokens', 0):,}/{budget.get('max_memory_tokens', 4000):,} est. tokens "
            f"({stats.get('bytes_read', 0):,} B)"
        ),
    ]

    if safe.get("repo_root"):
        lines.append(
            f"  Repo Context ({safe['repo_resolution']}): {safe['repo_root']} | "
            f"policies={stats.get('policies_loaded', 0)}, gitignore_files={stats.get('gitignore_files_loaded', 0)}"
        )

    for item in safe.get("findings", []):
        lines.append(
            f"  - {item['rule_id']} [{item['severity'].upper()}] ({item['rule_name']}) "
            f"{item['target_symbol']} @ {item['location']}: {item['message']}"
        )

    if written:
        names = ", ".join(Path(p).name for p in written.values())
        lines.append(f"  Reports written (create-only): {names}")

    return redact_text("\n".join(lines) + "\n", scrub_secret_tokens=True)


def render_report_json(report: dict[str, Any]) -> str:
    """Render canonical redacted JSON report."""
    safe = redact_data(report, scrub_secret_tokens=True)
    return json.dumps(safe, indent=2, sort_keys=False, ensure_ascii=False) + "\n"


def render_report_markdown(report: dict[str, Any]) -> str:
    """Render PR-ready, redacted GitHub-flavored Markdown report with memory budget summary."""
    safe = redact_data(report, scrub_secret_tokens=True)
    stats = safe["stats"]
    summary = safe["summary"]
    budget = safe.get("memory_budget", {})
    status = str(safe["status"]).upper()

    lines: list[str] = [
        f"# memgate Static AI Coding Agent Persistent Memory Security Report — {status}",
        "",
        f"- **Version**: `memgate {safe['memgate_version']}`",
        f"- **Target**: `{safe['target']}` (`{safe['target_kind']}`)",
        f"- **Repo Context**: `{safe['repo_root'] or 'none'}` (`{safe['repo_resolution']}`)",
        f"- **Verdict**: `{safe['status']}` (exit `{safe['exit_code']}`, fail-on `{safe['fail_on']}`)",
        f"- **Elapsed**: `{safe['elapsed_ms']} ms`",
        (
            f"- **Surface Scanned**: `{stats.get('memory_files_scanned', 0)}` memory file(s), "
            f"`{stats.get('stores_detected', 0)}` store kind(s), "
            f"`{budget.get('total_estimated_tokens', 0):,} / {budget.get('max_memory_tokens', 4000):,}` est. tokens "
            f"(`{stats.get('bytes_read', 0):,} B`)"
        ),
        f"- **Findings (blocking / total)**: `{summary['blocking_count']} / {summary['finding_count']}`",
        "",
    ]

    # Memory Budget & Gitignore Coverage Summary
    lines.extend(["## Memory Budget & Store Summary", ""])
    budget_files = budget.get("files", [])
    if budget_files:
        lines.extend(
            [
                "| Path | Store | Format | Est. Tokens | Budget | Gitignore |",
                "| :--- | :---: | :---: | ---: | :---: | :---: |",
            ]
        )
        for row in budget_files:
            b_status = "OVER" if row["over_budget"] else "ok"
            lines.append(
                f"| `{row['path']}` | `{row['store_kind']}` | `{row['file_format']}` | "
                f"{row['estimated_tokens']:,} | `{b_status}` | `{row['gitignore_status']}` |"
            )
        lines.append("")
    else:
        lines.extend(["No persistent memory files found in target.", ""])

    if safe.get("input_fingerprints"):
        lines.extend(
            [
                "## Input SHA-256 Fingerprints",
                "",
                "| Store | Format | Path | Size (B) | SHA-256 |",
                "| :---: | :---: | :--- | ---: | :--- |",
            ]
        )
        for fp in safe["input_fingerprints"]:
            lines.append(
                f"| `{fp['store_kind']}` | `{fp['format']}` | `{fp['path']}` | "
                f"{fp['size_bytes']:,} | `{fp['sha256']}` |"
            )
        lines.append("")

    if summary["counts_by_rule"]:
        lines.extend(
            [
                "## Findings by Rule",
                "",
                "| Rule | Count |",
                "| :--- | :---: |",
            ]
        )
        for rid, cnt in sorted(summary["counts_by_rule"].items()):
            lines.append(f"| `{rid}` | {cnt} |")
        lines.append("")

    findings = safe.get("findings", [])
    if not findings:
        lines.extend(
            [
                "## Findings",
                "",
                "Zero `MG1xx`/`MG2xx`/`MG3xx`/`MG4xx` findings detected.",
                "",
            ]
        )
    else:
        lines.extend(["## Findings", ""])
        for idx, item in enumerate(findings, start=1):
            lines.append(
                f"### {idx}. `{item['rule_id']}` ({item['rule_name']}) — `{item['severity'].upper()}`"
            )
            lines.append("")
            lines.append(item["message"])
            lines.append("")
            lines.append(f"- **Store**: `{item['store_kind']}`")
            lines.append(f"- **Symbol**: `{item['target_symbol']}`")
            lines.append(f"- **Location**: `{item['location']}`")
            lines.append(f"- **Confidence**: `{item['confidence']}` | **Blocking**: `{item['blocking']}`")
            lines.append(f"- **Evidence**: `{item['snippet']}`")
            lines.append(f"- **Detail**: `{item['detail']}`")
            lines.append(f"- **Remediation**: {item['remediation']}")
            lines.append("")

    lines.extend(
        [
            "---",
            "*Generated offline by `memgate` (pure Python 3.11+ stdlib, zero network calls; host user paths redacted to `<USER_HOME>`, secrets scrubbed to `<REDACTED_SECRET>`).*",
            "",
        ]
    )

    return redact_text("\n".join(lines), scrub_secret_tokens=True)


def render_report_html(report: dict[str, Any]) -> str:
    """Render a zero-script, CSP-hardened standalone HTML audit report."""
    safe = redact_data(report, scrub_secret_tokens=True)
    stats = safe["stats"]
    summary = safe["summary"]
    budget = safe.get("memory_budget", {})
    status = str(safe["status"]).lower()
    is_pass = status == "pass"
    badge_bg = "#065f46" if is_pass else "#7f1d1d"
    badge_fg = "#6ee7b7" if is_pass else "#fca5a5"
    status_label = "PASS (EXIT 0)" if is_pass else "FAIL (EXIT 1)"

    def _sev_color(sev: str) -> str:
        s = sev.lower()
        if s == "critical":
            return "#fb7185"
        if s == "high":
            return "#f87171"
        if s == "medium":
            return "#fbbf24"
        return "#38bdf8"

    def _ign_color(st: str) -> str:
        if st == "ignored":
            return "#34d399"
        if st in ("unignored", "no_gitignore"):
            return "#f87171"
        return "#94a3b8"

    budget_rows = "\n".join(
        "<tr>"
        f'<td class="mono">{_esc(row["path"])}</td>'
        f'<td class="mono">{_esc(row["store_kind"])}</td>'
        f'<td class="mono">{_esc(row["file_format"])}</td>'
        f'<td class="num">{_esc(row["estimated_tokens"])}</td>'
        f'<td class="mono" style="color:{"#f87171" if row["over_budget"] else "#34d399"}">'
        f'{"OVER" if row["over_budget"] else "ok"}</td>'
        f'<td class="mono" style="color:{_ign_color(row["gitignore_status"])}">{_esc(row["gitignore_status"])}</td>'
        "</tr>"
        for row in budget.get("files", [])
    )
    if not budget_rows:
        budget_rows = '<tr><td colspan="6" class="mono">No persistent memory files found in target.</td></tr>'

    finding_blocks: list[str] = []
    for item in safe.get("findings", []):
        sev = str(item.get("severity", "medium")).lower()
        finding_blocks.append(
            '<section class="finding">'
            '<div class="finding-head">'
            f'<span class="rule">{_esc(item["rule_id"])}</span>'
            f'<span class="rname">{_esc(item["rule_name"])}</span>'
            f'<span class="sev" style="color:{_sev_color(sev)}">{_esc(sev.upper())}</span>'
            f'<span class="conf">{_esc(item["store_kind"])}</span>'
            f'<span class="fam">{_esc(item["location"])}</span>'
            "</div>"
            f'<p class="msg">{_esc(item["message"])}</p>'
            f'<pre class="detail">{_esc(item["snippet"])}\n{_esc(item["detail"])}</pre>'
            f'<p class="remedy"><strong>Remediation:</strong> {_esc(item["remediation"])}</p>'
            "</section>"
        )

    findings_section = (
        "\n".join(finding_blocks)
        if finding_blocks
        else '<section class="finding"><p class="msg">Zero MG1xx/MG2xx/MG3xx/MG4xx findings detected.</p></section>'
    )

    fp_rows = "\n".join(
        f'<tr><td class="mono">{_esc(fp["store_kind"])}</td><td class="mono">{_esc(fp["format"])}</td>'
        f'<td class="mono">{_esc(fp["path"])}</td><td class="num">{_esc(fp["size_bytes"])}</td>'
        f'<td class="mono">{_esc(fp["sha256"])}</td></tr>'
        for fp in safe.get("input_fingerprints", [])
    )
    if not fp_rows:
        fp_rows = '<tr><td colspan="5" class="mono">No memory files scanned.</td></tr>'

    meta_line = (
        f"memgate {_esc(safe['memgate_version'])} &middot; "
        f"target={_esc(safe['target'])} ({_esc(safe['target_kind'])}) &middot; "
        f"repo={_esc(safe['repo_root'] or 'none')} &middot; "
        f"{_esc(safe['elapsed_ms'])} ms"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="{html.escape(CSP_POLICY, quote=False)}">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>memgate Static AI Agent Memory Security Report — {_esc(status.upper())}</title>
  <style>
    body {{
      margin: 0;
      padding: 28px;
      background: #0b1020;
      color: #e2e8f0;
      font-family: system-ui, -apple-system, Segoe UI, sans-serif;
      line-height: 1.5;
    }}
    .wrap {{ max-width: 1040px; margin: 0 auto; }}
    .header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 20px 24px;
      background: #0f172a;
      border: 1px solid #1e293b;
      border-radius: 12px;
      margin-bottom: 20px;
    }}
    h1 {{ margin: 0; font-size: 22px; font-family: ui-monospace, Consolas, monospace; }}
    h2 {{ margin: 22px 0 10px; font-size: 16px; color: #f8fafc; font-family: ui-monospace, Consolas, monospace; }}
    .badge {{
      padding: 6px 14px;
      border-radius: 999px;
      font-family: ui-monospace, Consolas, monospace;
      font-weight: 700;
      font-size: 13px;
      background: {badge_bg};
      color: {badge_fg};
    }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 12px;
      margin-bottom: 20px;
    }}
    .card {{
      background: #0f172a;
      border: 1px solid #1e293b;
      border-radius: 10px;
      padding: 14px 16px;
    }}
    .label {{ font-size: 12px; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.04em; }}
    .value {{ font-size: 18px; font-weight: 700; font-family: ui-monospace, Consolas, monospace; margin-top: 4px; }}
    .sub {{ font-size: 11px; color: #64748b; font-family: ui-monospace, Consolas, monospace; margin-top: 2px; }}
    .finding {{
      background: #0f172a;
      border: 1px solid #334155;
      border-radius: 10px;
      padding: 16px 18px;
      margin-bottom: 14px;
    }}
    .finding-head {{
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      align-items: center;
      margin-bottom: 8px;
      font-family: ui-monospace, Consolas, monospace;
      font-size: 13px;
    }}
    .rule {{ background: #1e293b; color: #38bdf8; padding: 2px 8px; border-radius: 6px; font-weight: 700; }}
    .rname {{ color: #f8fafc; font-weight: 600; }}
    .conf {{ color: #94a3b8; font-size: 12px; }}
    .fam {{ color: #cbd5e1; margin-left: auto; font-size: 12px; }}
    .msg {{ margin: 6px 0 8px; color: #cbd5e1; }}
    .remedy {{ margin: 8px 0 0; font-size: 13px; color: #93c5fd; }}
    .mono {{ font-family: ui-monospace, Consolas, monospace; font-size: 12px; color: #94a3b8; word-break: break-all; }}
    .num {{ font-family: ui-monospace, Consolas, monospace; font-size: 12px; text-align: right; color: #cbd5e1; }}
    .detail {{
      background: #020617;
      border: 1px solid #1e293b;
      border-radius: 8px;
      padding: 10px 12px;
      overflow-x: auto;
      font-family: ui-monospace, Consolas, monospace;
      font-size: 12px;
      color: #fca5a5;
      margin: 6px 0 0;
    }}
    table {{ width: 100%; border-collapse: collapse; background: #0f172a; border: 1px solid #1e293b; border-radius: 8px; overflow: hidden; margin-bottom: 14px; }}
    th, td {{ padding: 8px 12px; border-bottom: 1px solid #1e293b; text-align: left; }}
    th {{ font-size: 12px; color: #94a3b8; background: #111933; }}
    .footer {{ margin-top: 24px; font-size: 12px; color: #64748b; font-family: ui-monospace, Consolas, monospace; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="header">
      <div>
        <h1>memgate AI Agent Memory Gate</h1>
        <div class="mono">{meta_line}</div>
      </div>
      <div class="badge">{_esc(status_label)}</div>
    </div>
    <div class="grid">
      <div class="card"><div class="label">Memory Files</div><div class="value">{_esc(stats.get('memory_files_scanned', 0))}</div><div class="sub">{_esc(stats.get('bytes_read', 0))} B read-only</div></div>
      <div class="card"><div class="label">Est. Tokens</div><div class="value">{_esc(budget.get('total_estimated_tokens', 0))} / {_esc(budget.get('max_memory_tokens', 4000))}</div><div class="sub">{_esc(budget.get('utilization_pct', 0.0))}% budget</div></div>
      <div class="card"><div class="label">Repo Policies</div><div class="value">{_esc(stats.get('policies_loaded', 0))}</div><div class="sub">{_esc(stats.get('gitignore_files_loaded', 0))} .gitignore file(s)</div></div>
      <div class="card"><div class="label">Blocking Hits</div><div class="value">{_esc(summary['blocking_count'])} / {_esc(summary['finding_count'])}</div><div class="sub">exit {_esc(safe['exit_code'])} (fail-on {_esc(safe['fail_on'])})</div></div>
    </div>
    <h2>Memory Budget &amp; Store Summary</h2>
    <table>
      <thead><tr><th>Path</th><th>Store</th><th>Format</th><th>Est. Tokens</th><th>Budget</th><th>Gitignore</th></tr></thead>
      <tbody>{budget_rows}</tbody>
    </table>
    <h2>Findings</h2>
    {findings_section}
    <h2>Input SHA-256 Fingerprints</h2>
    <table>
      <thead><tr><th>Store</th><th>Format</th><th>Path</th><th>Size (B)</th><th>SHA-256</th></tr></thead>
      <tbody>{fp_rows}</tbody>
    </table>
    <div class="footer">Generated offline by memgate (pure Python 3.11+ stdlib, zero scripts, CSP-hardened, host paths redacted to &lt;USER_HOME&gt;, secrets scrubbed to &lt;REDACTED_SECRET&gt;).</div>
  </div>
</body>
</html>
"""


def write_report_bundle(report: dict[str, Any], out_dir: str | Path) -> dict[str, str]:
    """Create a brand-new output directory and emit report.json, report.md, and report.html."""
    created = create_output_dir(out_dir)
    json_path = write_create_only_file(created / "report.json", render_report_json(report))
    md_path = write_create_only_file(created / "report.md", render_report_markdown(report))
    html_path = write_create_only_file(created / "report.html", render_report_html(report))
    return {
        "report_json": redact_text(json_path.as_posix(), scrub_secret_tokens=True),
        "report_md": redact_text(md_path.as_posix(), scrub_secret_tokens=True),
        "report_html": redact_text(html_path.as_posix(), scrub_secret_tokens=True),
    }
