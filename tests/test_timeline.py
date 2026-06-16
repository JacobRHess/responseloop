"""Timeline ordering tests."""

from __future__ import annotations

from responseloop.analyzers import Observation
from responseloop.timeline import build_timeline


def _obs(ts: float | None, source: str, kind: str = "k", summary: str = "s") -> Observation:
    return Observation(timestamp=ts, kind=kind, summary=summary, source=source)


def test_dated_before_undated_and_sorted_by_time() -> None:
    ordered = build_timeline([_obs(None, "z"), _obs(20.0, "b"), _obs(10.0, "a")])
    assert [o.timestamp for o in ordered] == [10.0, 20.0, None]


def test_ties_break_deterministically() -> None:
    a = _obs(5.0, "src1", "alpha")
    b = _obs(5.0, "src1", "beta")
    c = _obs(5.0, "src0", "zeta")
    ordered = build_timeline([a, b, c])
    assert ordered == (c, a, b)


def test_empty_timeline() -> None:
    assert build_timeline([]) == ()
