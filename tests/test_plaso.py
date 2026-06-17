"""Offline tests for the Plaso integration (parser + command building)."""

from __future__ import annotations

from pathlib import Path

import pytest

from responseloop.acquire import RunOutcome
from responseloop.plaso import (
    PLASO_IMAGE,
    PlasoError,
    build_super_timeline,
    log2timeline_argv,
    parse_super_timeline,
    psort_argv,
)


def test_parse_super_timeline() -> None:
    text = "\n".join(
        [
            '{"timestamp": 1717801000000000, "message": "login from 10.10.14.7",'
            ' "data_type": "syslog:line", "display_name": "auth.log"}',
            '{"timestamp": "bad", "message": "no ts"}',
            "not json",
            '{"no_message": true}',
        ]
    )
    events = parse_super_timeline(text)
    assert len(events) == 2
    assert events[0].timestamp == 1717801000.0
    assert "10.10.14.7" in events[0].message
    assert events[1].timestamp is None


def test_argv_building() -> None:
    ingest = log2timeline_argv(Path("/ev"), Path("/out"), "t.plaso")
    assert PLASO_IMAGE in ingest
    assert "log2timeline.py" in ingest
    assert f"{Path('/ev')}:/data:ro" in ingest  # path repr is platform-dependent
    render = psort_argv(Path("/out"), "t.plaso")
    assert "psort.py" in render
    assert "json_line" in render


class _FakeRunner:
    def __init__(self, outcomes: list[RunOutcome]) -> None:
        self.outcomes = outcomes
        self.calls: list[list[str]] = []

    def run(self, argv: list[str]) -> RunOutcome:
        self.calls.append(argv)
        return self.outcomes.pop(0)


def test_build_super_timeline_with_fake_runner(tmp_path: Path) -> None:
    psort_out = (
        '{"timestamp": 1717801000000000, "message": "x", "data_type": "d", "display_name": "f"}'
    )
    runner = _FakeRunner([RunOutcome(returncode=0), RunOutcome(returncode=0, stdout=psort_out)])
    events = build_super_timeline(tmp_path / "ev", tmp_path / "out", runner=runner)
    assert len(events) == 1
    assert len(runner.calls) == 2


def test_build_super_timeline_raises_on_failure(tmp_path: Path) -> None:
    runner = _FakeRunner([RunOutcome(returncode=1, stderr="boom")])
    with pytest.raises(PlasoError, match="log2timeline failed"):
        build_super_timeline(tmp_path / "ev", tmp_path / "out", runner=runner)
