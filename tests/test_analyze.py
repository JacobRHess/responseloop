"""Tests for the investigate-and-judge loop."""

from __future__ import annotations

import textwrap

import pytest

from conftest import CASES_ROOT, REPO_ROOT, CaseBuilder
from responseloop.analyze import investigate, severity_band
from responseloop.models import Case, load_all_cases, load_case


def _shipped(name: str) -> object:
    return load_case(CASES_ROOT / name, repo_root=REPO_ROOT)


@pytest.mark.parametrize(
    "case",
    load_all_cases(CASES_ROOT, repo_root=REPO_ROOT),
    ids=lambda c: c.id,
)
def test_every_shipped_case_passes(case: Case) -> None:
    assert investigate(case).ok


def test_defense_evasion_detects_tampering() -> None:
    result = investigate(_shipped("linux-defense-evasion"))  # type: ignore[arg-type]
    fr = {f.finding.id: f for f in result.findings}["no-surviving-logins"]
    assert fr.passed
    assert not fr.matched


def test_data_collection_finds_staged_archive() -> None:
    result = investigate(_shipped("data-collection"))  # type: ignore[arg-type]
    assert "/tmp/.cache/loot.tar.gz" in {ioc.value for ioc in result.iocs}


def test_severity_score_weights_confirmed_findings() -> None:
    persistence = investigate(_shipped("linux-persistence"))  # type: ignore[arg-type]
    assert persistence.severity_score == 8  # high(3) + high(3) + medium(2)
    assert persistence.severity_band == "high"
    benign = investigate(_shipped("benign-baseline"))  # type: ignore[arg-type]
    assert benign.severity_score == 1  # only the low confirmed login; absent findings excluded
    assert benign.severity_band == "low"


def test_severity_band_buckets() -> None:
    assert severity_band(0) == "clean"
    assert severity_band(2) == "low"
    assert severity_band(5) == "medium"
    assert severity_band(6) == "high"


def test_benign_baseline_passes_without_alarms() -> None:
    result = investigate(_shipped("benign-baseline"))  # type: ignore[arg-type]
    assert result.ok
    by_id = {fr.finding.id: fr for fr in result.findings}
    assert by_id["legitimate-login"].matched  # we still see normal activity
    assert not by_id["no-tmp-cron-payload"].matched  # and raise nothing malicious
    assert not by_id["no-log-tampering"].matched


def test_network_cases_recover_iocs() -> None:
    exfil = investigate(_shipped("data-exfil"))  # type: ignore[arg-type]
    assert "203.0.113.9" in {ioc.value for ioc in exfil.iocs}
    lateral = investigate(_shipped("lateral-movement-ssh"))  # type: ignore[arg-type]
    assert "10.0.0.14" in {ioc.value for ioc in lateral.iocs}
    dns = investigate(_shipped("dns-c2"))  # type: ignore[arg-type]
    assert any(ioc.type == "domain" for ioc in dns.iocs)


def test_persistence_case_passes() -> None:
    result = investigate(_shipped("linux-persistence"))  # type: ignore[arg-type]
    assert result.ok
    by_id = {fr.finding.id: fr for fr in result.findings}
    assert by_id["cron-payload-entry"].matched
    assert by_id["remote-ssh-source"].matched
    ioc_values = {ioc.value for ioc in result.iocs}
    assert "/tmp/.sysupdate/payload.sh" in ioc_values
    assert "10.10.14.7" in ioc_values


def test_privesc_rules_out_tmp_suid() -> None:
    result = investigate(_shipped("linux-privesc"))  # type: ignore[arg-type]
    assert result.ok
    ruled_out = {fr.finding.id: fr for fr in result.findings}["no-suid-in-tmp"]
    assert ruled_out.passed
    assert not ruled_out.matched


def test_iocs_are_deduped_and_sorted() -> None:
    result = investigate(_shipped("linux-persistence"))  # type: ignore[arg-type]
    keys = [(i.type, i.value) for i in result.iocs]
    assert keys == sorted(keys)
    assert len(keys) == len(set(keys))


_PRESENT_BUT_MISSING = textwrap.dedent(
    """
    id: demo
    title: Demo
    summary: s
    evidence_year: 2026
    attack:
      scenario: demo
      techniques: [T1059.004]
    evidence:
      - name: hist
        analyzer: bash_history
        path: evidence/bash_history
        source: /home/x/.bash_history
    findings:
      - id: missing
        title: Should have matched
        expect: present
        match:
          contains: this-string-is-not-present
    """
).strip()


def test_expected_present_but_absent_fails(make_case: CaseBuilder) -> None:
    case_dir, repo_root = make_case(_PRESENT_BUT_MISSING, {"evidence/bash_history": "id\n"})
    result = investigate(load_case(case_dir, repo_root))
    assert not result.ok
    assert not result.findings[0].passed


_MATCHER_VARIANTS = textwrap.dedent(
    """
    id: demo
    title: Demo
    summary: s
    evidence_year: 2026
    attack:
      scenario: demo
      techniques: [T1059.004]
    evidence:
      - name: hist
        analyzer: bash_history
        path: evidence/bash_history
        source: /home/x/.bash_history
    findings:
      - id: by-kind
        title: kind-only
        expect: present
        match:
          kind: shell_command
      - id: by-equals
        title: exact summary
        expect: present
        match:
          equals: whoami
    """
).strip()


def test_kind_and_equals_matchers(make_case: CaseBuilder) -> None:
    case_dir, repo_root = make_case(_MATCHER_VARIANTS, {"evidence/bash_history": "whoami\n"})
    result = investigate(load_case(case_dir, repo_root))
    assert result.ok
    assert all(fr.matched for fr in result.findings)
