"""Core forensic-analysis types.

Evidence is attacker-controlled input: analyzers MUST treat every artifact as
hostile. Parse defensively, never execute artifact content, never interpolate
it into a shell, and keep memory bounded.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

# Hard ceiling so a malformed or maliciously large artifact cannot exhaust memory.
MAX_ARTIFACT_BYTES = 8 * 1024 * 1024
# Per-line ceiling so one giant line in hostile evidence cannot drive
# superlinear parsing even if a future pattern backtracks.
MAX_LINE_CHARS = 64 * 1024

# Absolute-path tokens are the most useful pivot when parsing command lines.
PATH_TOKEN = re.compile(r"(?<![\w/])(/[\w./-]+)")


@dataclass(frozen=True)
class IOC:
    """An indicator of compromise recovered from evidence."""

    type: str  # path | command | ip | domain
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


def read_lines(artifact: Path) -> list[str]:
    """Split an artifact into lines, truncating any single overlong line."""
    return [line[:MAX_LINE_CHARS] for line in read_artifact(artifact).splitlines()]


def as_number(value: Any) -> float | None:
    """Coerce a JSON number to float, rejecting booleans and non-finite values."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value) if math.isfinite(value) else None


def _reject_constant(token: str) -> float:
    raise ValueError(f"non-finite JSON constant: {token}")


def read_json_lines(artifact: Path) -> list[dict[str, Any]]:
    """Read newline-delimited JSON objects (Zeek logs), skipping malformed lines.

    NaN/Infinity tokens are rejected (their line is dropped) so a non-finite
    value can never reach the timeline and break deterministic ordering.
    """
    records: list[dict[str, Any]] = []
    for line in read_lines(artifact):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped, parse_constant=_reject_constant)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(obj, dict):
            records.append(obj)
    return records
