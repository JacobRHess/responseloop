"""Tests for the finding-conditioned response action plan."""

from __future__ import annotations

import json
import textwrap

import pytest

from conftest import CASES_ROOT, REPO_ROOT, CaseBuilder
from responseloop.analyze import investigate
from responseloop.cli import main
from responseloop.models import CaseError, load_all_cases, load_case
from responseloop.respond import build_plan, render_markdown

# A case with one present finding (found) and one absent finding (ruled out),
# each tied to its own remediation step.
_CASE = textwrap.dedent(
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
      - id: installed
        title: Payload installed
        analyzer: bash_history
        expect: present
        severity: high
        match:
          field: command
          contains: crontab
      - id: not-cleared
        title: Logs not cleared
        analyzer: bash_history
        expect: absent
        match:
          field: command
          contains: shred
    response:
      containment:
        - Isolate the host.
      eradication:
        - do: Remove the cron payload.
          for: [installed]
        - do: Rebuild log pipeline.
          for: [not-cleared]
    """
).strip()

_FILES = {"evidence/bash_history": "crontab -l | crontab -\n"}


def _plan_from(builder: CaseBuilder):  # type: ignore[no-untyped-def]
    case_dir, repo_root = builder(_CASE, _FILES)
    return build_plan(investigate(load_case(case_dir, repo_root)))


def test_step_for_confirmed_is_required(make_case: CaseBuilder) -> None:
    plan = _plan_from(make_case)
    erad = next(p for p in plan.phases if p.heading == "Eradication")
    by_text = {s.text: s for s in erad.steps}
    assert by_text["Remove the cron payload."].required is True


def test_step_for_ruled_out_is_dropped(make_case: CaseBuilder) -> None:
    plan = _plan_from(make_case)
    erad = next(p for p in plan.phases if p.heading == "Eradication")
    by_text = {s.text: s for s in erad.steps}
    assert by_text["Rebuild log pipeline."].required is False
    assert "ruled out" in by_text["Rebuild log pipeline."].reason


def test_unconditional_step_always_required(make_case: CaseBuilder) -> None:
    plan = _plan_from(make_case)
    cont = next(p for p in plan.phases if p.heading == "Containment")
    assert cont.steps[0].required is True
    assert cont.steps[0].addresses == ()


def test_confirmed_finding_with_no_step_is_a_gap(make_case: CaseBuilder) -> None:
    # Drop the eradication step that addressed the confirmed finding.
    yaml = _CASE.replace("    - do: Remove the cron payload.\n      for: [installed]\n", "")
    case_dir, repo_root = make_case(yaml, _FILES)
    plan = build_plan(investigate(load_case(case_dir, repo_root)))
    assert plan.gaps == ("installed",)
    assert plan.has_gaps


def test_no_gap_when_confirmed_addressed(make_case: CaseBuilder) -> None:
    plan = _plan_from(make_case)
    assert plan.gaps == ()
    assert not plan.has_gaps


def test_dangling_finding_reference_rejected(make_case: CaseBuilder) -> None:
    bad = _CASE.replace("for: [installed]", "for: [ghost]")
    case_dir, repo_root = make_case(bad, _FILES)
    with pytest.raises(CaseError, match="unknown finding id"):
        load_case(case_dir, repo_root)


def test_for_must_be_list_of_strings(make_case: CaseBuilder) -> None:
    bad = _CASE.replace("for: [installed]", "for: installed")
    case_dir, repo_root = make_case(bad, _FILES)
    with pytest.raises(CaseError, match="must be a list of finding ids"):
        load_case(case_dir, repo_root)


def test_empty_do_rejected(make_case: CaseBuilder) -> None:
    bad = _CASE.replace("do: Remove the cron payload.", 'do: ""')
    case_dir, repo_root = make_case(bad, _FILES)
    with pytest.raises(CaseError, match="'do' must be a non-empty string"):
        load_case(case_dir, repo_root)


def test_unknown_step_key_rejected(make_case: CaseBuilder) -> None:
    # A typo'd key (fro:) must not silently parse as an unconditional step.
    bad = _CASE.replace("      for: [installed]", "      fro: [installed]")
    case_dir, repo_root = make_case(bad, _FILES)
    with pytest.raises(CaseError, match="unknown response step key"):
        load_case(case_dir, repo_root)


# An expected-absent finding whose artifact *is* present (a surprise) keeps its
# remediation step required, even though it is never a "confirmed" gap.
_SURPRISE_CASE = textwrap.dedent(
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
      - id: surprise
        title: Unexpected artifact present
        analyzer: bash_history
        expect: absent
        match:
          field: command
          contains: crontab
    response:
      eradication:
        - do: Handle the surprise.
          for: [surprise]
    """
).strip()


def test_surprise_finding_keeps_step_required(make_case: CaseBuilder) -> None:
    case_dir, repo_root = make_case(_SURPRISE_CASE, _FILES)
    plan = build_plan(investigate(load_case(case_dir, repo_root)))
    step = plan.phases[1].steps[0]  # eradication
    assert step.required is True
    assert plan.confirmed == ()  # an expected-absent finding is never "confirmed"
    assert plan.gaps == ()


def test_markdown_renders_checklist_and_gaps(make_case: CaseBuilder) -> None:
    plan = _plan_from(make_case)
    md = render_markdown(plan)
    assert "# Response Action Plan: Demo case" in md
    assert "- [ ] Remove the cron payload." in md
    assert "~~Rebuild log pipeline.~~" in md


def test_shipped_cases_have_no_response_gaps() -> None:
    # The whole point: every confirmed finding in every shipped case is
    # consciously triaged by a response step. A new untriaged finding fails here.
    for case in load_all_cases(CASES_ROOT, repo_root=REPO_ROOT):
        plan = build_plan(investigate(case))
        assert not plan.has_gaps, f"{case.id} has unaddressed confirmed findings: {plan.gaps}"


def test_cli_respond_json(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["--cases", str(CASES_ROOT), "respond", "--case", "linux-persistence", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload[0]["case"] == "linux-persistence"
    assert payload[0]["gaps"] == []


def test_cli_respond_all_cases_exit_zero(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--cases", str(CASES_ROOT), "respond"]) == 0


def test_cli_respond_exits_nonzero_on_gap(
    make_case: CaseBuilder, capsys: pytest.CaptureFixture[str]
) -> None:
    yaml = _CASE.replace("    - do: Remove the cron payload.\n      for: [installed]\n", "")
    _, repo_root = make_case(yaml, _FILES)
    code = main(["--cases", str(repo_root / "cases"), "respond", "--case", "demo"])
    assert code == 1
    assert "without a remediation step" in capsys.readouterr().err
