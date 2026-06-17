"""Tests for the self-contained HTML console."""

from __future__ import annotations

import json
import re
import textwrap

from conftest import CASES_ROOT, REPO_ROOT, CaseBuilder
from responseloop.analyze import investigate
from responseloop.cli import main
from responseloop.console import console_model, render_console
from responseloop.correlate import correlate
from responseloop.models import load_all_cases, load_case


def _all_results() -> list:  # type: ignore[type-arg]
    return [investigate(c) for c in load_all_cases(CASES_ROOT, repo_root=REPO_ROOT)]


def _embedded_json(html: str) -> dict:  # type: ignore[type-arg]
    m = re.search(r'type="application/json">(.*?)</script>', html, re.S)
    assert m, "data script block not found"
    return json.loads(m.group(1).replace("\\u003c", "<").replace("\\u0026", "&"))


def test_model_summary_counts() -> None:
    results = _all_results()
    model = console_model(results, correlate(results))
    assert model["summary"]["cases"] == len(results)  # type: ignore[index]
    assert len(model["cases"]) == len(results)  # type: ignore[arg-type]


def test_render_is_self_contained_html() -> None:
    results = _all_results()
    html = render_console(results, correlate(results))
    assert html.startswith("<!doctype html>")
    assert "__RL_DATA__" not in html  # placeholder fully substituted
    data = _embedded_json(html)
    assert {c["id"] for c in data["cases"]} >= {"linux-persistence", "benign-baseline"}


def test_render_is_deterministic() -> None:
    results = _all_results()
    campaigns = correlate(results)
    assert render_console(results, campaigns) == render_console(results, campaigns)


def test_plan_travels_into_console() -> None:
    results = _all_results()
    data = _embedded_json(render_console(results, correlate(results)))
    persistence = next(c for c in data["cases"] if c["id"] == "linux-persistence")
    steps = [s for ph in persistence["plan"]["phases"] for s in ph["steps"]]
    assert any(s["required"] and s["addresses"] for s in steps)
    assert persistence["plan"]["gaps"] == []


_XSS_CASE = textwrap.dedent(
    """
    id: demo
    title: Demo case
    summary: "danger <img src=x onerror=alert(1)> and & ampersand"
    evidence_year: 2026
    attack:
      scenario: demo
      techniques: [T1053.003]
    evidence:
      - name: hist
        analyzer: bash_history
        path: evidence/bash_history
        source: /home/x/.bash_history
    findings:
      - id: f1
        title: A finding
        analyzer: bash_history
        expect: present
        match:
          field: command
          contains: crontab
    """
).strip()


def test_hostile_content_cannot_inject_markup(make_case: CaseBuilder) -> None:
    case_dir, repo_root = make_case(_XSS_CASE, {"evidence/bash_history": "crontab -l\n"})
    html = render_console([investigate(load_case(case_dir, repo_root))], [])
    # The raw payload must not contain a live tag or bare ampersand; both are escaped.
    m = re.search(r'type="application/json">(.*?)</script>', html, re.S)
    payload = m.group(1)  # type: ignore[union-attr]
    assert "<img" not in payload
    assert "\\u003cimg" in payload
    # ...but the value round-trips intact once decoded.
    data = _embedded_json(html)
    assert "<img src=x onerror=alert(1)>" in data["cases"][0]["summary"]


def test_cli_console_writes_file(tmp_path) -> None:  # type: ignore[no-untyped-def]
    out = tmp_path / "console.html"
    code = main(["--cases", str(CASES_ROOT), "console", "--out", str(out)])
    assert code == 0
    assert out.read_text(encoding="utf-8").startswith("<!doctype html>")
