"""Merge observations into a single, deterministically ordered incident timeline."""

from __future__ import annotations

from responseloop.analyzers import Observation


def build_timeline(observations: list[Observation]) -> tuple[Observation, ...]:
    """Order observations by time; undated artifacts (e.g. cron entries) sort last.

    Ties break on (source, kind, summary) so the timeline is reproducible across
    runs and platforms — a hard requirement for golden-testing the report.
    """

    def key(obs: Observation) -> tuple[bool, float, str, str, str]:
        return (
            obs.timestamp is None,
            obs.timestamp if obs.timestamp is not None else 0.0,
            obs.source,
            obs.kind,
            obs.summary,
        )

    return tuple(sorted(observations, key=key))
