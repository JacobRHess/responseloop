"""Parse a setuid-binary inventory (``find / -perm -4000`` output).

Accepts bare paths or ``ls -l``-style lines; the last whitespace token is the
path and a leading ``-rws`` mode column, if present, is preserved.
"""

from __future__ import annotations

import re
from pathlib import Path

from responseloop.analyzers.base import IOC, AnalyzeContext, Observation, read_artifact

_MODE = re.compile(r"^[-bcdlsp][-rwxsStT]{9}$")


class SuidAnalyzer:
    name = "suid"

    def analyze(self, artifact: Path, evidence_name: str, ctx: AnalyzeContext) -> list[Observation]:
        observations: list[Observation] = []
        for raw in read_artifact(artifact).splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            tokens = line.split()
            path = tokens[-1]
            if not path.startswith("/"):
                continue
            mode = tokens[0] if len(tokens) > 1 and _MODE.match(tokens[0]) else ""
            observations.append(
                Observation(
                    timestamp=None,
                    kind="suid_binary",
                    summary=f"setuid binary: {path}" + (f" ({mode})" if mode else ""),
                    source=evidence_name,
                    fields={"path": path, "mode": mode},
                    iocs=(IOC(type="path", value=path, context="setuid binary"),),
                )
            )
        return observations
