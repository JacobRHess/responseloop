"""Parse a ``.bash_history`` file (optionally with HISTTIMEFORMAT epochs)."""

from __future__ import annotations

import re
from pathlib import Path

from responseloop.analyzers.base import IOC, AnalyzeContext, Observation, read_artifact

# bash writes a leading `#<epoch>` comment line per command when HISTTIMEFORMAT is set.
_EPOCH = re.compile(r"^#(\d{9,11})$")
# Absolute-path tokens are the most useful pivot in shell history.
_PATH_TOKEN = re.compile(r"(?<![\w/])(/[\w./-]+)")


class BashHistoryAnalyzer:
    name = "bash_history"

    def analyze(self, artifact: Path, evidence_name: str, ctx: AnalyzeContext) -> list[Observation]:
        observations: list[Observation] = []
        pending_ts: float | None = None
        for raw in read_artifact(artifact).splitlines():
            line = raw.strip()
            if not line:
                continue
            epoch = _EPOCH.match(line)
            if epoch:
                pending_ts = float(epoch.group(1))
                continue
            iocs = tuple(
                IOC(type="path", value=path, context="referenced in shell history")
                for path in dict.fromkeys(_PATH_TOKEN.findall(line))
            )
            observations.append(
                Observation(
                    timestamp=pending_ts,
                    kind="shell_command",
                    summary=line,
                    source=evidence_name,
                    fields={"command": line},
                    iocs=iocs,
                )
            )
            pending_ts = None
        return observations
