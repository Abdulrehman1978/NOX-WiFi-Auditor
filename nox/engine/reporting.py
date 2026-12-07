"""Unified reports: one document for targets, findings, captures and commands."""

from __future__ import annotations

import html
import json
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional

from .findings import Finding, summarize

REPORT_SCHEMA = 2


def _escape(value: object) -> str:
    return html.escape(str(value))


@dataclass
class AuditReport:
    session: Dict[str, Any]
    findings: List[Finding]
    targets: List[Dict[str, Any]]
    captures: List[Dict[str, Any]]
    commands: List[Dict[str, Any]]
    events: List[Dict[str, Any]]
    tool_version: str = ""

    @classmethod
    def from_export(
        cls,
        exported: Dict[str, Any],
        targets: Optional[Iterable[Any]] = None,
        tool_version: str = "",
    ) -> "AuditReport":
        targets_dicts = [
            target.to_dict() if hasattr(target, "to_dict") else dict(target)
            for target in (targets or [])
        ]
        return cls(
            session=exported["session"],
            findings=[Finding.from_dict(item) for item in exported.get("findings", [])],
            targets=targets_dicts,
            captures=exported.get("captures", []),
            commands=exported.get("commands", []),
            events=exported.get("events", []),
            tool_version=tool_version,
        )

    # -- data -------------------------------------------------------------
    def to_dict(self) -> Dict[str, Any]:
        summary = summarize(self.findings)
        return {
            "schema": REPORT_SCHEMA,
            "tool": "nox-wifi-auditor",
            "tool_version": self.tool_version,
            "session": self.session,
            "summary": summary,
            "targets": self.targets,
            "findings": [finding.to_dict() for finding in self.findings],
            "captures": self.captures,
            "commands": self.commands,
            "events": self.events,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    # -- markdown ---------------------------------------------------------
    def to_markdown(self) -> str:
        summary = summarize(self.findings)
        session = self.session
        lines = [
            "# NOX audit report",
            "",
            f"- Session: `{session.get('id', '')}`",
            f"- Interface: `{session.get('interface', '')}`",
            f"- Started: {session.get('started_at', '')}",
            f"- Finished: {session.get('finished_at') or 'in progress'}",
            f"- Mode: {session.get('mode', '')} (dry run: {'yes' if session.get('dry_run') else 'no'})",
            f"- Risk score: **{summary['score']}/100** (grade **{summary['grade']}**)",
            "",
            "## Findings",
            "",
        ]
        if self.findings:
            lines += ["| Severity | Finding | Target |", "| --- | --- | --- |"]
            for finding in self.findings:
                lines.append(
                    f"| {finding.severity} | {_escape(finding.title)} | `{_escape(finding.target)}` |"
                )
                if finding.detail:
                    lines.append(f"| | {_escape(finding.detail)} | |")
        else:
            lines.append("_No findings were recorded._")
        if self.targets:
            lines += [
                "",
                "## Networks",
                "",
                "| SSID | BSSID | Channel | Signal | Encryption | Clients |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
            for target in self.targets:
                lines.append(
                    f"| {_escape(target.get('essid', ''))} | `{_escape(target.get('bssid', ''))}` "
                    f"| {_escape(target.get('channel', ''))} | {_escape(target.get('power', ''))} dBm "
                    f"| {_escape(target.get('encryption', ''))} | {_escape(target.get('clients', 0))} |"
                )
        if self.captures:
            lines += ["", "## Captures", ""]
            for capture in self.captures:
                lines.append(
                    f"- `{_escape(capture.get('kind', ''))}` {_escape(capture.get('path', ''))} "
                    f"({int(capture.get('size', 0))} bytes)"
                )
        lines += ["", "_Only audit networks you own or have written permission to test._"]
        return "\n".join(lines)

    # -- html -------------------------------------------------------------
    def to_html(self) -> str:
        summary = summarize(self.findings)
        rows = "".join(
            f"<tr class='sev-{_escape(finding.severity)}'><td><span class='pill'>{_escape(finding.severity)}</span></td>"
            f"<td><strong>{_escape(finding.title)}</strong><div class='detail'>{_escape(finding.detail)}</div></td>"
            f"<td><code>{_escape(finding.target)}</code></td></tr>"
            for finding in self.findings
        ) or "<tr><td colspan='3'>No findings were recorded.</td></tr>"
        network_rows = "".join(
            f"<tr><td>{_escape(target.get('essid', ''))}</td><td><code>{_escape(target.get('bssid', ''))}</code></td>"
            f"<td>{_escape(target.get('channel', ''))}</td><td>{_escape(target.get('power', ''))} dBm</td>"
            f"<td>{_escape(target.get('encryption', ''))}</td><td>{_escape(target.get('clients', 0))}</td></tr>"
            for target in self.targets
        )
        captures = "".join(
            f"<li><code>{_escape(item.get('kind', ''))}</code> {_escape(item.get('path', ''))}</li>"
            for item in self.captures
        ) or "<li>No captures.</li>"
        session = self.session
        return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>NOX audit report</title>
<style>
:root{{--bg:#0b0d10;--card:#14181d;--line:#232a32;--text:#e8edf3;--muted:#8b97a5;--accent:#ff2d55}}
*{{box-sizing:border-box}} body{{margin:0;font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--text);padding:2.5rem}}
h1{{margin:0 0 .3rem;font-size:1.6rem}} .meta{{color:var(--muted);font-size:.9rem}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:1rem;margin:1.6rem 0}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:1rem}}
.card .k{{color:var(--muted);font-size:.75rem;text-transform:uppercase;letter-spacing:.08em}}
.card .v{{font-size:1.6rem;font-weight:700;margin-top:.3rem}}
table{{border-collapse:collapse;width:100%;background:var(--card);border-radius:12px;overflow:hidden}}
th,td{{padding:.65rem .8rem;border-bottom:1px solid var(--line);text-align:left;font-size:.9rem;vertical-align:top}}
th{{color:var(--muted);font-weight:600;font-size:.75rem;text-transform:uppercase;letter-spacing:.06em}}
code{{font-size:.82rem;color:#c7d2de}} .detail{{color:var(--muted);font-size:.82rem;margin-top:.2rem}}
.pill{{display:inline-block;padding:.15rem .5rem;border-radius:999px;font-size:.72rem;text-transform:uppercase;border:1px solid var(--line)}}
.sev-critical .pill{{background:#3a0d17;color:#ff6b86;border-color:#5c1424}}
.sev-high .pill{{background:#3a1a0d;color:#ffa06b;border-color:#5c2a14}}
.sev-medium .pill{{background:#3a330d;color:#ffd86b;border-color:#5c5214}}
.sev-low .pill{{background:#0d2a3a;color:#6bc8ff;border-color:#14506b}}
.sev-info .pill{{background:#1a2330;color:#9fb3c8}}
footer{{margin-top:2rem;color:var(--muted);font-size:.8rem}}
</style></head><body>
<h1>NOX audit report</h1>
<p class="meta">Session <code>{_escape(session.get('id', ''))}</code> &middot; {_escape(session.get('interface', ''))}
&middot; started {_escape(session.get('started_at', ''))} &middot; {'dry run' if session.get('dry_run') else 'live run'}</p>
<div class="grid">
<div class="card"><div class="k">Risk score</div><div class="v">{summary['score']}/100</div></div>
<div class="card"><div class="k">Grade</div><div class="v">{summary['grade']}</div></div>
<div class="card"><div class="k">Findings</div><div class="v">{summary['total']}</div></div>
<div class="card"><div class="k">Worst severity</div><div class="v">{_escape(summary['worst'])}</div></div>
</div>
<h2>Findings</h2>
<table><thead><tr><th>Severity</th><th>Finding</th><th>Target</th></tr></thead><tbody>{rows}</tbody></table>
<h2>Networks</h2>
<table><thead><tr><th>SSID</th><th>BSSID</th><th>Channel</th><th>Signal</th><th>Encryption</th><th>Clients</th></tr></thead>
<tbody>{network_rows or '<tr><td colspan="6">No networks were captured.</td></tr>'}</tbody></table>
<h2>Captures</h2><ul>{captures}</ul>
<footer>NOX v{_escape(self.tool_version)} &middot; Only audit networks you own or have written permission to test.</footer>
</body></html>"""

    def render(self, fmt: str) -> str:
        if fmt == "json":
            return self.to_json()
        if fmt == "md":
            return self.to_markdown()
        if fmt == "html":
            return self.to_html()
        raise ValueError(f"unknown format: {fmt}")
