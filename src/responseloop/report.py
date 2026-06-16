"""Render a deterministic incident-response report (Markdown and HTML).

Output is a pure function of the case + result — no wall-clock, no environment
— so the report can be golden-tested like any other artifact.
"""

from __future__ import annotations

import html
from datetime import UTC, datetime

from responseloop.analyze import CaseResult, FindingResult


def _fmt_ts(ts: float | None) -> str:
    if ts is None:
        return "(undated)"
    return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%d %H:%M:%SZ")


def _verdict(fr: FindingResult) -> str:
    if not fr.passed:
        return "UNEXPECTED"
    return "CONFIRMED" if fr.matched else "RULED OUT"


def render_markdown(result: CaseResult) -> str:
    case = result.case
    lines: list[str] = []
    lines.append(f"# Incident Report: {case.title}")
    lines.append("")
    lines.append(f"- **Case id:** `{case.id}`")
    lines.append(f"- **Emulated scenario:** `{case.attack.scenario}`")
    lines.append(f"- **ATT&CK techniques:** {', '.join(case.attack.techniques)}")
    status = "all findings as expected" if result.ok else "UNEXPECTED findings present"
    lines.append(f"- **Status:** {status}")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append(case.summary)
    lines.append("")

    lines.append("## Timeline")
    lines.append("")
    lines.append("| Time (UTC) | Source | Event |")
    lines.append("| --- | --- | --- |")
    for obs in result.timeline:
        lines.append(f"| {_fmt_ts(obs.timestamp)} | {obs.source} | {obs.summary} |")
    lines.append("")

    lines.append("## Findings")
    lines.append("")
    lines.append("| Finding | Severity | Expected | Verdict |")
    lines.append("| --- | --- | --- | --- |")
    for fr in result.findings:
        lines.append(
            f"| {fr.finding.title} | {fr.finding.severity} | {fr.finding.expect} | {_verdict(fr)} |"
        )
    lines.append("")

    lines.append("## Indicators of compromise")
    lines.append("")
    if result.iocs:
        lines.append("| Type | Value | Context |")
        lines.append("| --- | --- | --- |")
        for ioc in result.iocs:
            lines.append(f"| {ioc.type} | `{ioc.value}` | {ioc.context} |")
    else:
        lines.append("_None recovered._")
    lines.append("")

    lines.append("## Response")
    lines.append("")
    for heading, items in (
        ("Containment", case.response.containment),
        ("Eradication", case.response.eradication),
        ("Recovery", case.response.recovery),
        ("Lessons learned", case.response.lessons),
    ):
        lines.append(f"### {heading}")
        lines.append("")
        if items:
            lines.extend(f"- {item}" for item in items)
        else:
            lines.append("_Not documented._")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _row(cells: list[str]) -> str:
    return "<tr>" + "".join(f"<td>{html.escape(c)}</td>" for c in cells) + "</tr>"


def _section_list(title: str, items: tuple[str, ...]) -> str:
    body = (
        "<ul>" + "".join(f"<li>{html.escape(i)}</li>" for i in items) + "</ul>"
        if items
        else "<p><em>Not documented.</em></p>"
    )
    return f"<h3>{html.escape(title)}</h3>{body}"


def render_html(result: CaseResult) -> str:
    case = result.case
    timeline = "".join(_row([_fmt_ts(o.timestamp), o.source, o.summary]) for o in result.timeline)
    findings = "".join(
        _row([fr.finding.title, fr.finding.severity, fr.finding.expect, _verdict(fr)])
        for fr in result.findings
    )
    iocs = (
        "".join(_row([i.type, i.value, i.context]) for i in result.iocs)
        if result.iocs
        else _row(["", "none recovered", ""])
    )
    response = "".join(
        _section_list(title, items)
        for title, items in (
            ("Containment", case.response.containment),
            ("Eradication", case.response.eradication),
            ("Recovery", case.response.recovery),
            ("Lessons learned", case.response.lessons),
        )
    )
    return _HTML_TEMPLATE.format(
        title=html.escape(case.title),
        case_id=html.escape(case.id),
        scenario=html.escape(case.attack.scenario),
        techniques=html.escape(", ".join(case.attack.techniques)),
        summary=html.escape(case.summary),
        timeline=timeline,
        findings=findings,
        iocs=iocs,
        response=response,
    )


_HTML_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Incident Report: {title}</title>
<style>
body {{ font-family: system-ui, sans-serif; max-width: 60rem; margin: 2rem auto; padding: 0 1rem; }}
table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
th, td {{ border: 1px solid #ccc; padding: 0.35rem 0.5rem; text-align: left; vertical-align: top; }}
th {{ background: #f3f3f3; }}
code {{ background: #f3f3f3; padding: 0 0.2rem; }}
</style>
</head>
<body>
<h1>Incident Report: {title}</h1>
<p><strong>Case:</strong> <code>{case_id}</code> &middot;
<strong>Scenario:</strong> <code>{scenario}</code> &middot;
<strong>ATT&amp;CK:</strong> {techniques}</p>
<h2>Summary</h2>
<p>{summary}</p>
<h2>Timeline</h2>
<table>
<thead><tr><th>Time (UTC)</th><th>Source</th><th>Event</th></tr></thead>
<tbody>{timeline}</tbody></table>
<h2>Findings</h2>
<table>
<thead><tr><th>Finding</th><th>Severity</th><th>Expected</th><th>Verdict</th></tr></thead>
<tbody>{findings}</tbody></table>
<h2>Indicators of compromise</h2>
<table>
<thead><tr><th>Type</th><th>Value</th><th>Context</th></tr></thead>
<tbody>{iocs}</tbody></table>
<h2>Response</h2>
{response}
</body>
</html>
"""


__all__ = ["render_html", "render_markdown"]
