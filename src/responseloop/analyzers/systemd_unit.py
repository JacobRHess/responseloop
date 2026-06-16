"""Parse a systemd service unit for its executed commands.

A unit that runs a payload from a writable or hidden path is a common
persistence mechanism; the ``ExecStart*`` lines are what matter.
"""

from __future__ import annotations

from pathlib import Path

from responseloop.analyzers.base import IOC, PATH_TOKEN, AnalyzeContext, Observation, read_lines


class SystemdUnitAnalyzer:
    name = "systemd_unit"

    def analyze(self, artifact: Path, evidence_name: str, ctx: AnalyzeContext) -> list[Observation]:
        observations: list[Observation] = []
        for raw in read_lines(artifact):
            line = raw.strip()
            if not line.startswith("ExecStart") or "=" not in line:
                continue
            command = line.split("=", 1)[1].strip()
            if not command:
                continue
            iocs = tuple(
                IOC(type="path", value=path, context="systemd ExecStart path")
                for path in dict.fromkeys(PATH_TOKEN.findall(command))
            )
            observations.append(
                Observation(
                    timestamp=None,
                    kind="systemd_exec",
                    summary=f"systemd ExecStart: {command}",
                    source=evidence_name,
                    fields={"command": command},
                    iocs=iocs,
                )
            )
        return observations
