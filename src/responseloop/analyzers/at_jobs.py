"""Parse ``atq`` output for scheduled at-jobs (T1053.002).

Like cron entries, at-jobs carry a future run time rather than an event time,
so observations are undated; the queued schedule is kept in fields.
"""

from __future__ import annotations

import re
from pathlib import Path

from responseloop.analyzers.base import AnalyzeContext, Observation, read_lines

# atq line: "<job>\t<Day Mon DD HH:MM:SS YYYY> <queue> <user>"
_AT = re.compile(r"^(?P<job>\d+)\s+(?P<when>.+?)\s+(?P<queue>[a-z=])\s+(?P<user>\S+)$")


class AtJobsAnalyzer:
    name = "at_jobs"

    def analyze(self, artifact: Path, evidence_name: str, ctx: AnalyzeContext) -> list[Observation]:
        observations: list[Observation] = []
        for raw in read_lines(artifact):
            match = _AT.match(raw.strip())
            if not match:
                continue
            when = " ".join(match["when"].split())
            observations.append(
                Observation(
                    timestamp=None,
                    kind="at_job",
                    summary=f"at job {match['job']} for {match['user']} scheduled {when}",
                    source=evidence_name,
                    fields={"job": match["job"], "user": match["user"], "scheduled": when},
                )
            )
        return observations
