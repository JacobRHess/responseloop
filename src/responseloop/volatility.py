"""Memory forensics via Volatility 3.

Like ``acquire``, this drives an external tool (the ``vol`` CLI) against an input
that cannot live in the repository (a memory image), so the command building and
the JSON output parsing are unit tested here while the live run is documented.
Volatility 3 is invoked as an external tool, not imported, so it is not a Python
dependency — install it however you like so ``vol`` is on PATH.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from responseloop.acquire import CommandRunner, DockerRunner


class VolatilityError(RuntimeError):
    pass


@dataclass(frozen=True)
class ProcessEntry:
    pid: int
    ppid: int
    name: str
    create_time: str


def pslist_argv(image: Path, plugin: str = "windows.pslist") -> list[str]:
    """Argv to render a Volatility plugin as JSON for a memory image."""
    return ["vol", "-r", "json", "-f", str(image), plugin]


def parse_pslist(text: str) -> list[ProcessEntry]:
    """Parse Volatility 3 ``-r json`` pslist output into typed process entries."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise VolatilityError(f"invalid Volatility JSON: {exc}") from exc
    if not isinstance(data, list):
        raise VolatilityError("expected a JSON list from Volatility")
    entries: list[ProcessEntry] = []
    for row in data:
        if not isinstance(row, dict):
            continue
        pid = row.get("PID")
        name = row.get("ImageFileName")
        if not isinstance(pid, int) or isinstance(pid, bool) or not isinstance(name, str):
            continue
        ppid = row.get("PPID")
        entries.append(
            ProcessEntry(
                pid=pid,
                ppid=ppid if isinstance(ppid, int) and not isinstance(ppid, bool) else -1,
                name=name,
                create_time=str(row.get("CreateTime", "")),
            )
        )
    return entries


def list_processes(
    image: Path,
    runner: CommandRunner | None = None,
    plugin: str = "windows.pslist",
) -> list[ProcessEntry]:
    """Run a Volatility process-listing plugin over a memory image."""
    runner = runner or DockerRunner()
    outcome = runner.run(pslist_argv(image, plugin))
    if outcome.returncode != 0:
        raise VolatilityError(f"volatility failed: {outcome.stderr[:200]}")
    return parse_pslist(outcome.stdout)
