"""Parse ``/etc/ld.so.preload`` for libraries forced into every process.

A writable-path library here is a stealthy execution-hijack / persistence
mechanism (T1574.006). Libraries may be newline- or space-separated.
"""

from __future__ import annotations

from pathlib import Path

from responseloop.analyzers.base import IOC, AnalyzeContext, Observation, read_lines


class LdPreloadAnalyzer:
    name = "ld_preload"

    def analyze(self, artifact: Path, evidence_name: str, ctx: AnalyzeContext) -> list[Observation]:
        observations: list[Observation] = []
        for raw in read_lines(artifact):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            for token in line.split():
                if not token.startswith("/"):
                    continue
                observations.append(
                    Observation(
                        timestamp=None,
                        kind="preload_lib",
                        summary=f"preloaded library: {token}",
                        source=evidence_name,
                        fields={"path": token},
                        iocs=(IOC(type="path", value=token, context="ld.so.preload library"),),
                    )
                )
        return observations
