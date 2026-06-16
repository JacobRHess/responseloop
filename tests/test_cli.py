"""CLI dispatch tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import CASES_ROOT
from responseloop.cli import main


def _args(*extra: str) -> list[str]:
    return ["--cases", str(CASES_ROOT), *extra]


def test_list(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(_args("list")) == 0
    out = capsys.readouterr().out
    assert "linux-persistence" in out
    assert "linux-privesc" in out


def test_investigate_all_pass(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(_args("investigate")) == 0
    assert "[ok]" in capsys.readouterr().out


def test_investigate_json(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(_args("investigate", "--case", "linux-persistence", "--json")) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload[0]["case"] == "linux-persistence"
    assert payload[0]["ok"] is True


def test_report_markdown_stdout(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(_args("report", "--case", "linux-privesc")) == 0
    assert "# Incident Report" in capsys.readouterr().out


def test_report_html_to_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "report.html"
    args = _args("report", "--case", "linux-persistence", "--format", "html", "--out", str(out))
    assert main(args) == 0
    assert "<!doctype html>" in out.read_text(encoding="utf-8")


def test_unknown_case_errors(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(_args("investigate", "--case", "does-not-exist")) == 2
    assert "no such case" in capsys.readouterr().err


def test_missing_cases_dir_errors(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--cases", "nope-not-here", "list"]) == 2
    assert "cases directory not found" in capsys.readouterr().err
