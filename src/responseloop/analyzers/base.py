"""Core forensic-analysis types.

Evidence is attacker-controlled input: analyzers MUST treat every artifact as
hostile. Parse defensively, never execute artifact content, never interpolate
it into a shell, and keep memory bounded.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

# Hard ceiling so a malformed or maliciously large artifact cannot exhaust memory.
MAX_ARTIFACT_BYTES = 8 * 1024 * 1024


@dataclass(frozen=True)
class IOC:
    """An indicator of compromise recovered from evidence."""

    type: str  # path | command | user | ip | host
    value: str
    context: str = ""


@dataclass(frozen=True)
class Observation:
    """A single typed forensic event extracted from one artifact."""

    timestamp: float | None
    kind: str
    summary: str
    source: str  # the evidence name the observation came from
    fields: dict[str, str] = field(default_factory=dict)
    iocs: tuple[IOC, ...] = ()


@dataclass(frozen=True)
class AnalyzeContext:
    """Per-case parsing context.

    `year` anchors syslog lines, which carry no year of their own; pinning it
    per case keeps the reconstructed timeline deterministic.
    """

    year: int


class Analyzer(Protocol):
    """Turns one evidence artifact into a list of observations."""

    name: str

    def analyze(
        self, artifact: Path, evidence_name: str, ctx: AnalyzeContext
    ) -> list[Observation]: ...


def read_artifact(artifact: Path) -> str:
    """Read an evidence file with a size ceiling and lenient decoding.

    Attacker-authored artifacts may contain invalid UTF-8; we replace rather
    than raise so a single bad byte cannot abort an investigation.
    """
    size = artifact.stat().st_size
    if size > MAX_ARTIFACT_BYTES:
        raise ValueError(f"{artifact.name}: {size} bytes exceeds {MAX_ARTIFACT_BYTES} limit")
    return artifact.read_text(encoding="utf-8", errors="replace")


def read_json_lines(artifact: Path) -> list[dict[str, Any]]:
    """Read newline-delimited JSON objects (Zeek logs), skipping malformed lines."""
    records: list[dict[str, Any]] = []
    for line in read_artifact(artifact).splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            records.append(obj)
    return records
