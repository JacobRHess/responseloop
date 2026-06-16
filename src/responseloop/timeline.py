"""Merge observations into a single, deterministically ordered incident timeline."""

from __future__ import annotations

from datetime import UTC, datetime

from responseloop.analyzers import Observation


def format_timestamp(ts: float | None) -> str:
    """Format an epoch timestamp as a UTC string; undated events read ``(undated)``."""
    if ts is None:
        return "(undated)"
    return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%d %H:%M:%SZ")


def timeline_key(obs: Observation) -> tuple[bool, float, str, str, str]:
    """Deterministic sort key: dated-before-undated, then time, then stable tiebreak."""
    return (
        obs.timestamp is None,
        obs.timestamp if obs.timestamp is not None else 0.0,
        obs.source,
        obs.kind,
        obs.summary,
    )


def build_timeline(observations: list[Observation]) -> tuple[Observation, ...]:
    """Order observations by time; undated artifacts (e.g. cron entries) sort last.

    Reproducible across runs and platforms — a hard requirement for
    golden-testing the report.
    """
    return tuple(sorted(observations, key=timeline_key))
