"""ATT&CK coverage view tests."""

from __future__ import annotations

from conftest import CASES_ROOT, REPO_ROOT
from responseloop.analyze import CaseResult, investigate
from responseloop.coverage import coverage_html, coverage_map, navigator_json, navigator_layer
from responseloop.models import load_all_cases


def _all_results() -> list[CaseResult]:
    return [investigate(case) for case in load_all_cases(CASES_ROOT, repo_root=REPO_ROOT)]


def test_coverage_map_groups_cases_by_technique() -> None:
    cov = coverage_map(_all_results())
    assert cov["T1053.003"] == ["linux-persistence"]
    assert set(cov["T1087.001"]) == {"benign-baseline", "linux-discovery"}


def test_navigator_layer_lists_techniques() -> None:
    layer = navigator_layer(_all_results())
    assert layer["domain"] == "enterprise-attack"
    ids = {t["techniqueID"] for t in layer["techniques"]}  # type: ignore[attr-defined]
    assert {"T1053.003", "T1190", "T1071.004"} <= ids


def test_navigator_json_is_deterministic() -> None:
    results = _all_results()
    assert navigator_json(results) == navigator_json(results)


def test_coverage_html_links_case_reports() -> None:
    out = coverage_html(_all_results())
    assert "responseloop coverage" in out
    assert 'href="linux-persistence.html"' in out
    assert "ATT&amp;CK" in out
