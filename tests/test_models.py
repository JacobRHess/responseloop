"""Validation tests for case-manifest loading."""

from __future__ import annotations

import textwrap

import pytest

from conftest import CASES_ROOT, REPO_ROOT, CaseBuilder
from responseloop.models import CaseError, load_all_cases, load_case

_VALID = textwrap.dedent(
    """
    id: demo
    title: Demo case
    summary: A demo.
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


def test_loads_shipped_cases() -> None:
    cases = load_all_cases(CASES_ROOT, repo_root=REPO_ROOT)
    ids = {c.id for c in cases}
    assert {"linux-persistence", "linux-privesc"} <= ids
    for case in cases:
        assert case.evidence
        assert case.findings


def test_valid_manifest(make_case: CaseBuilder) -> None:
    case_dir, repo_root = make_case(_VALID, {"evidence/bash_history": "id\n"})
    case = load_case(case_dir, repo_root)
    assert case.id == "demo"
    assert case.attack.techniques == ("T1053.003",)
    assert case.findings[0].matcher.contains == "crontab"


def test_id_must_match_directory(make_case: CaseBuilder) -> None:
    bad = _VALID.replace("id: demo", "id: other")
    case_dir, repo_root = make_case(bad, {"evidence/bash_history": "id\n"})
    with pytest.raises(CaseError, match="match directory"):
        load_case(case_dir, repo_root)


def test_invalid_technique(make_case: CaseBuilder) -> None:
    bad = _VALID.replace("T1053.003", "TX")
    case_dir, repo_root = make_case(bad, {"evidence/bash_history": "id\n"})
    with pytest.raises(CaseError, match="ATT&CK"):
        load_case(case_dir, repo_root)


def test_path_traversal_rejected(make_case: CaseBuilder) -> None:
    bad = _VALID.replace("evidence/bash_history", "../../../etc/passwd")
    case_dir, repo_root = make_case(bad, {"evidence/bash_history": "id\n"})
    with pytest.raises(CaseError, match="outside the repository"):
        load_case(case_dir, repo_root)


def test_unknown_analyzer_rejected(make_case: CaseBuilder) -> None:
    bad = _VALID.replace("analyzer: bash_history", "analyzer: nope", 1)
    case_dir, repo_root = make_case(bad, {"evidence/bash_history": "id\n"})
    with pytest.raises(CaseError, match="unknown analyzer"):
        load_case(case_dir, repo_root)


def test_bad_expect_rejected(make_case: CaseBuilder) -> None:
    bad = _VALID.replace("expect: present", "expect: maybe")
    case_dir, repo_root = make_case(bad, {"evidence/bash_history": "id\n"})
    with pytest.raises(CaseError, match="expect must be"):
        load_case(case_dir, repo_root)


def test_empty_matcher_rejected(make_case: CaseBuilder) -> None:
    bad = _VALID.replace("\n      contains: crontab", "")
    case_dir, repo_root = make_case(bad, {"evidence/bash_history": "id\n"})
    with pytest.raises(CaseError, match="at least one of"):
        load_case(case_dir, repo_root)


def test_empty_contains_rejected(make_case: CaseBuilder) -> None:
    bad = _VALID.replace("contains: crontab", 'contains: ""')
    case_dir, repo_root = make_case(bad, {"evidence/bash_history": "id\n"})
    with pytest.raises(CaseError, match="non-empty string"):
        load_case(case_dir, repo_root)


def test_missing_evidence_file_rejected(make_case: CaseBuilder) -> None:
    case_dir, repo_root = make_case(_VALID, {})
    with pytest.raises(CaseError, match="does not exist"):
        load_case(case_dir, repo_root)


def test_duplicate_finding_id_rejected(make_case: CaseBuilder) -> None:
    dup = _VALID + (
        "\n  - id: f1\n    title: dup\n    expect: present\n    match:\n      contains: x\n"
    )
    case_dir, repo_root = make_case(dup, {"evidence/bash_history": "id\n"})
    with pytest.raises(CaseError, match="duplicate finding id"):
        load_case(case_dir, repo_root)


def test_invalid_year_rejected(make_case: CaseBuilder) -> None:
    bad = _VALID.replace("evidence_year: 2026", "evidence_year: 1900")
    case_dir, repo_root = make_case(bad, {"evidence/bash_history": "id\n"})
    with pytest.raises(CaseError, match="evidence_year"):
        load_case(case_dir, repo_root)


def test_non_mapping_top_level_rejected(make_case: CaseBuilder) -> None:
    case_dir, repo_root = make_case("- just\n- a\n- list\n", {"evidence/bash_history": "id\n"})
    with pytest.raises(CaseError, match="must be a mapping"):
        load_case(case_dir, repo_root)
