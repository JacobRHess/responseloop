"""Evidence-acquisition tests (command building + fake runner)."""

from __future__ import annotations

from pathlib import Path

import pytest

from conftest import CASES_ROOT, REPO_ROOT
from responseloop.acquire import (
    AcquireError,
    CommandRunner,
    RunOutcome,
    acquire_case,
    copy_argv,
)
from responseloop.models import load_case


class FakeRunner:
    def __init__(self, returncode: int = 0) -> None:
        self.calls: list[list[str]] = []
        self.returncode = returncode

    def run(self, argv: list[str]) -> RunOutcome:
        self.calls.append(argv)
        return RunOutcome(returncode=self.returncode, stderr="" if self.returncode == 0 else "boom")


def test_copy_argv_builds_docker_cp() -> None:
    argv = copy_argv("pl-victim", "/var/log/auth.log", Path("/tmp/out/auth.log"))
    assert argv[:3] == ["docker", "cp", "pl-victim:/var/log/auth.log"]


def test_copy_argv_rejects_bad_container() -> None:
    with pytest.raises(AcquireError, match="invalid container"):
        copy_argv("bad name; rm -rf /", "/x", Path("/tmp/x"))


def test_copy_argv_rejects_relative_source() -> None:
    with pytest.raises(AcquireError, match="absolute path"):
        copy_argv("pl-victim", "relative/path", Path("/tmp/x"))


def test_acquire_case_runs_per_evidence(tmp_path: Path) -> None:
    case = load_case(CASES_ROOT / "linux-persistence", repo_root=REPO_ROOT)
    runner: CommandRunner = FakeRunner()
    results = acquire_case(case, container="pl-victim", out_dir=tmp_path, runner=runner)
    assert len(results) == len(case.evidence)
    assert all(r.ok for r in results)
    assert tmp_path.is_dir()


def test_acquire_case_reports_failure(tmp_path: Path) -> None:
    case = load_case(CASES_ROOT / "linux-persistence", repo_root=REPO_ROOT)
    results = acquire_case(case, container="pl-victim", out_dir=tmp_path, runner=FakeRunner(1))
    assert all(not r.ok for r in results)
    assert results[0].detail == "boom"
