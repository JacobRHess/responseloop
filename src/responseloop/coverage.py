"""ATT&CK coverage views over the case suite.

Produces a MITRE ATT&CK Navigator layer (which techniques the suite investigates)
and an HTML index that links every per-case report. Both are deterministic.
"""

from __future__ import annotations

import html
import json

from responseloop.analyze import CaseResult

_COVERED_COLOR = "#2e7d32"


def coverage_map(results: list[CaseResult]) -> dict[str, list[str]]:
    """Map each ATT&CK technique to the sorted case ids that investigate it."""
    technique_to_cases: dict[str, set[str]] = {}
    for result in results:
        for technique in result.case.attack.techniques:
            technique_to_cases.setdefault(technique, set()).add(result.case.id)
    return {tech: sorted(cases) for tech, cases in sorted(technique_to_cases.items())}


def navigator_layer(results: list[CaseResult]) -> dict[str, object]:
    """Build a MITRE ATT&CK Navigator layer for the investigated techniques."""
    coverage = coverage_map(results)
    techniques = [
        {
            "techniqueID": technique,
            "score": len(cases),
            "color": _COVERED_COLOR,
            "comment": ", ".join(cases),
            "enabled": True,
        }
        for technique, cases in coverage.items()
    ]
    return {
        "name": "responseloop coverage",
        "versions": {"layer": "4.5", "navigator": "4.9.1", "attack": "15"},
        "domain": "enterprise-attack",
        "description": "ATT&CK techniques investigated by responseloop cases.",
        "techniques": techniques,
    }


def navigator_json(results: list[CaseResult]) -> str:
    return json.dumps(navigator_layer(results), indent=2, sort_keys=True)


def coverage_html(results: list[CaseResult]) -> str:
    """Render an HTML index: coverage table plus links to each case report."""
    coverage = coverage_map(results)
    cases = sorted(r.case.id for r in results)
    titles = {r.case.id: r.case.title for r in results}

    technique_rows = "".join(
        "<tr><td><code>{tech}</code></td><td>{cases}</td></tr>".format(
            tech=html.escape(tech),
            cases=", ".join(
                f'<a href="{html.escape(c)}.html">{html.escape(c)}</a>' for c in case_ids
            ),
        )
        for tech, case_ids in coverage.items()
    )
    case_items = "".join(
        '<li><a href="{c}.html">{c}</a> — {title}</li>'.format(
            c=html.escape(case_id), title=html.escape(titles[case_id])
        )
        for case_id in cases
    )
    return _HTML_TEMPLATE.format(
        case_count=len(cases),
        technique_count=len(coverage),
        technique_rows=technique_rows,
        case_items=case_items,
    )


_HTML_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>responseloop coverage</title>
<style>
body {{ font-family: system-ui, sans-serif; max-width: 60rem; margin: 2rem auto; padding: 0 1rem; }}
table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
th, td {{ border: 1px solid #ccc; padding: 0.35rem 0.5rem; text-align: left; }}
th {{ background: #f3f3f3; }}
code {{ background: #f3f3f3; padding: 0 0.2rem; }}
</style>
</head>
<body>
<h1>responseloop coverage</h1>
<p>{case_count} investigations across {technique_count} ATT&amp;CK techniques.</p>
<h2>Techniques</h2>
<table>
<thead><tr><th>Technique</th><th>Investigated by</th></tr></thead>
<tbody>{technique_rows}</tbody></table>
<h2>Cases</h2>
<ul>{case_items}</ul>
</body>
</html>
"""
