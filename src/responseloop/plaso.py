"""Build a forensic super-timeline with Plaso (log2timeline + psort).

This wraps the industry-standard timeline engine rather than reimplementing it:
``log2timeline`` ingests an evidence directory into a ``.plaso`` store and
``psort`` renders it as JSON-line events. The tool runs in the official Plaso
container (invoked through an injectable runner, never a shell); only the
command building and the psort-output parsing live here, and both are unit
tested offline.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from responseloop.acquire import CommandRunner, DockerRunner

# Pinned Plaso release image; the tag is a dated, immutable Plaso release.
PLASO_IMAGE = "log2timeline/plaso:20240308"


class PlasoError(RuntimeError):
    pass


@dataclass(frozen=True)
class SuperTimelineEvent:
    timestamp: float | None  # epoch seconds
    message: str
    data_type: str
    source: str


def log2timeline_argv(evidence_dir: Path, storage_dir: Path, storage_name: str) -> list[str]:
    """Argv to ingest an evidence directory into a .plaso storage file."""
    return [
        "docker",
        "run",
        "--rm",
        "-v",
        f"{evidence_dir}:/data:ro",
        "-v",
        f"{storage_dir}:/out",
        PLASO_IMAGE,
        "log2timeline.py",
        "--status_view",
        "none",
        "--storage-file",
        f"/out/{storage_name}",
        "/data",
    ]


def psort_argv(storage_dir: Path, storage_name: str) -> list[str]:
    """Argv to render a .plaso storage file as JSON-line events on stdout."""
    return [
        "docker",
        "run",
        "--rm",
        "-v",
        f"{storage_dir}:/out",
        PLASO_IMAGE,
        "psort.py",
        "-o",
        "json_line",
        f"/out/{storage_name}",
    ]


def parse_super_timeline(text: str) -> list[SuperTimelineEvent]:
    """Parse psort ``json_line`` output into typed events."""
    events: list[SuperTimelineEvent] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        message = obj.get("message")
        if not isinstance(message, str):
            continue
        events.append(
            SuperTimelineEvent(
                timestamp=_micros_to_epoch(obj.get("timestamp")),
                message=message,
                data_type=str(obj.get("data_type", "")),
                source=str(obj.get("display_name", "")),
            )
        )
    return events


def _micros_to_epoch(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value / 1_000_000


def build_super_timeline(
    evidence_dir: Path,
    storage_dir: Path,
    runner: CommandRunner | None = None,
    storage_name: str = "timeline.plaso",
) -> list[SuperTimelineEvent]:
    """Run Plaso over an evidence directory and return the parsed super-timeline."""
    runner = runner or DockerRunner()
    storage_dir.mkdir(parents=True, exist_ok=True)
    ingest = runner.run(log2timeline_argv(evidence_dir, storage_dir, storage_name))
    if ingest.returncode != 0:
        raise PlasoError(f"log2timeline failed: {ingest.stderr[:200]}")
    rendered = runner.run(psort_argv(storage_dir, storage_name))
    if rendered.returncode != 0:
        raise PlasoError(f"psort failed: {rendered.stderr[:200]}")
    return parse_super_timeline(rendered.stdout)
