"""Parse a file inventory (``find ... -printf '%s\\t%p\\n'`` or bare paths).

Used to spot staged data: large archives dropped in a working directory before
exfiltration. Each line is ``<size>\\t<path>`` or just ``<path>``.
"""

from __future__ import annotations

from pathlib import Path

from responseloop.analyzers.base import IOC, AnalyzeContext, Observation, read_artifact


class FileListingAnalyzer:
    name = "file_listing"

    def analyze(self, artifact: Path, evidence_name: str, ctx: AnalyzeContext) -> list[Observation]:
        observations: list[Observation] = []
        for raw in read_artifact(artifact).splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            size, path = self._split(line)
            if path is None or not path.startswith("/"):
                continue
            fields = {"path": path}
            if size is not None:
                fields["size"] = str(size)
            observations.append(
                Observation(
                    timestamp=None,
                    kind="file_entry",
                    summary=f"file: {path}" + (f" ({size} bytes)" if size is not None else ""),
                    source=evidence_name,
                    fields=fields,
                    iocs=(IOC(type="path", value=path, context="file on disk"),),
                )
            )
        return observations

    @staticmethod
    def _split(line: str) -> tuple[int | None, str | None]:
        parts = line.split(maxsplit=1)
        if len(parts) == 2 and parts[0].isdigit():
            return int(parts[0]), parts[1].strip()
        return None, line
