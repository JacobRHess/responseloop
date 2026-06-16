"""Report rendering tests (deterministic, escaping)."""

from __future__ import annotations

from conftest import CASES_ROOT, REPO_ROOT
from responseloop.analyze import investigate
from responseloop.models import load_case
from responseloop.report import render_html, render_markdown


def _result(name: str) -> object:
    return investigate(load_case(CASES_ROOT / name, repo_root=REPO_ROOT))


def test_markdown_has_core_sections() -> None:
    md = render_markdown(_result("linux-persistence"))  # type: ignore[arg-type]
    for heading in ("# Incident Report", "## Timeline", "## Findings", "## Response"):
        assert heading in md
    assert "CONFIRMED" in md
    assert "/tmp/.sysupdate/payload.sh" in md


def test_ruled_out_renders() -> None:
    md = render_markdown(_result("linux-privesc"))  # type: ignore[arg-type]
    assert "RULED OUT" in md


def test_markdown_is_deterministic() -> None:
    assert render_markdown(_result("linux-persistence")) == render_markdown(  # type: ignore[arg-type]
        _result("linux-persistence")  # type: ignore[arg-type]
    )


def test_html_escapes_and_renders() -> None:
    html = render_html(_result("linux-persistence"))  # type: ignore[arg-type]
    assert "<!doctype html>" in html
    assert "ATT&amp;CK" in html
    assert "10.10.14.7" in html
