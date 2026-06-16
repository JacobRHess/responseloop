"""Shared test fixtures."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CASES_ROOT = REPO_ROOT / "cases"

CaseBuilder = Callable[[str, dict[str, str], str], tuple[Path, Path]]


@pytest.fixture
def make_case(tmp_path: Path) -> CaseBuilder:
    """Write a case directory under a throwaway repo root.

    Returns ``(case_dir, repo_root)`` for passing straight into ``load_case``.
    """

    def _make(case_yaml: str, files: dict[str, str], case_id: str = "demo") -> tuple[Path, Path]:
        repo_root = tmp_path
        case_dir = repo_root / "cases" / case_id
        (case_dir / "evidence").mkdir(parents=True)
        for name, content in files.items():
            (case_dir / name).write_text(content, encoding="utf-8")
        (case_dir / "case.yaml").write_text(case_yaml, encoding="utf-8")
        return case_dir, repo_root

    return _make
