"""Parse a user crontab spool file."""

from __future__ import annotations

import re
from pathlib import Path

from responseloop.analyzers.base import IOC, AnalyzeContext, Observation, read_artifact

# minute hour dom month dow <command...>  (also accepts @reboot-style shortcuts)
_CRON = re.compile(
    r"^(?P<schedule>(@\w+)|(\S+\s+){4}\S+)\s+(?P<command>.+)$",
)
_PATH_TOKEN = re.compile(r"(?<![\w/])(/[\w./-]+)")


class CrontabAnalyzer:
    name = "crontab"

    def analyze(self, artifact: Path, evidence_name: str, ctx: AnalyzeContext) -> list[Observation]:
        observations: list[Observation] = []
        for raw in read_artifact(artifact).splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" in line.split(" ", 1)[0]:
                continue
            match = _CRON.match(line)
            if not match:
                continue
            command = match["command"].strip()
            iocs = [IOC(type="command", value=command, context="scheduled cron command")]
            iocs += [
                IOC(type="path", value=path, context="cron payload path")
                for path in dict.fromkeys(_PATH_TOKEN.findall(command))
            ]
            observations.append(
                Observation(
                    # Cron entries carry no inherent time; the install time lives in shell history.
                    timestamp=None,
                    kind="cron_entry",
                    summary=f"cron: {match['schedule']} -> {command}",
                    source=evidence_name,
                    fields={"schedule": match["schedule"], "command": command},
                    iocs=tuple(iocs),
                )
            )
        return observations
