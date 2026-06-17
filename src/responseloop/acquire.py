"""Acquire evidence from a live purpleloop victim container.

This is the coupling seam: given a running ``pl-victim`` (or any container), copy
each artifact named by a case's ``source`` path into a local directory so it can
be sanitised and committed as a fixture. The command building is pure and unit
tested; only the thin runner shells out.
"""

from __future__ import annotations

import re
import shutil

# subprocess is driven only by a validated, list-form argv (never a shell); see DockerRunner.
import subprocess  # nosec B404
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from responseloop.models import Case

_CONTAINER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


class AcquireError(RuntimeError):
    pass


@dataclass(frozen=True)
class RunOutcome:
    returncode: int
    stderr: str = ""
    stdout: str = ""


class CommandRunner(Protocol):
    def run(self, argv: list[str]) -> RunOutcome: ...


class DockerRunner:
    """Default runner: resolve ``argv[0]`` on PATH and run it, never via a shell."""

    def run(self, argv: list[str]) -> RunOutcome:
        binary = shutil.which(argv[0])
        if binary is None:
            raise AcquireError(f"{argv[0]!r} not found on PATH")
        # argv is validated by callers and no shell is used.
        proc = subprocess.run(  # noqa: S603  # nosec B603
            [binary, *argv[1:]],
            capture_output=True,
            text=True,
            check=False,
        )
        return RunOutcome(
            returncode=proc.returncode, stderr=proc.stderr.strip(), stdout=proc.stdout
        )


@dataclass(frozen=True)
class AcquireResult:
    evidence_name: str
    source: str
    destination: Path
    ok: bool
    detail: str


def copy_argv(container: str, source: str, destination: Path) -> list[str]:
    """Build the ``docker cp`` argv for one artifact (pure, no side effects)."""
    if not _CONTAINER.match(container):
        raise AcquireError(f"invalid container name: {container!r}")
    if not source.startswith("/"):
        raise AcquireError(f"evidence source must be an absolute path: {source!r}")
    return ["docker", "cp", f"{container}:{source}", str(destination)]


def acquire_case(
    case: Case,
    container: str,
    out_dir: Path,
    runner: CommandRunner | None = None,
) -> list[AcquireResult]:
    """Copy every artifact of ``case`` from ``container`` into ``out_dir``."""
    runner = runner or DockerRunner()
    out_dir.mkdir(parents=True, exist_ok=True)
    results: list[AcquireResult] = []
    for evidence in case.evidence:
        destination = out_dir / evidence.path.name
        argv = copy_argv(container, evidence.source, destination)
        outcome = runner.run(argv)
        results.append(
            AcquireResult(
                evidence_name=evidence.name,
                source=evidence.source,
                destination=destination,
                ok=outcome.returncode == 0,
                detail=outcome.stderr or "ok",
            )
        )
    return results
