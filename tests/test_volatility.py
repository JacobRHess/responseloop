"""Offline tests for the Volatility 3 integration."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from responseloop.acquire import RunOutcome
from responseloop.volatility import (
    VolatilityError,
    list_processes,
    parse_pslist,
    pslist_argv,
)

_SAMPLE = json.dumps(
    [
        {"PID": 4, "PPID": 0, "ImageFileName": "System", "CreateTime": "2026-06-07T13:00:00+00:00"},
        {
            "PID": 666,
            "PPID": 4,
            "ImageFileName": "evil.exe",
            "CreateTime": "2026-06-07T13:05:00+00:00",
        },
        {"PID": "bad", "ImageFileName": "skip.exe"},
    ]
)


def test_pslist_argv() -> None:
    argv = pslist_argv(Path("/img/mem.raw"))
    assert argv[0] == "vol"
    assert "windows.pslist" in argv
    assert f"{Path('/img/mem.raw')}" in argv


def test_parse_pslist() -> None:
    entries = parse_pslist(_SAMPLE)
    assert len(entries) == 2  # the malformed PID row is skipped
    assert entries[1].pid == 666
    assert entries[1].name == "evil.exe"
    assert entries[1].ppid == 4


def test_parse_pslist_rejects_non_json() -> None:
    with pytest.raises(VolatilityError, match="invalid Volatility JSON"):
        parse_pslist("not json")


def test_parse_pslist_rejects_non_list() -> None:
    with pytest.raises(VolatilityError, match="expected a JSON list"):
        parse_pslist('{"PID": 4}')


class _FakeRunner:
    def __init__(self, outcome: RunOutcome) -> None:
        self.outcome = outcome
        self.calls: list[list[str]] = []

    def run(self, argv: list[str]) -> RunOutcome:
        self.calls.append(argv)
        return self.outcome


def test_list_processes_with_fake_runner() -> None:
    runner = _FakeRunner(RunOutcome(returncode=0, stdout=_SAMPLE))
    processes = list_processes(Path("/img/mem.raw"), runner=runner)
    assert [p.name for p in processes] == ["System", "evil.exe"]
    assert runner.calls[0][0] == "vol"


def test_list_processes_raises_on_failure() -> None:
    runner = _FakeRunner(RunOutcome(returncode=1, stderr="no symbols"))
    with pytest.raises(VolatilityError, match="volatility failed"):
        list_processes(Path("/img/mem.raw"), runner=runner)
