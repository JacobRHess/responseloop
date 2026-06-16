"""Unit tests for the forensic analyzers."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from responseloop.analyzers import AnalyzeContext
from responseloop.analyzers.auth_log import AuthLogAnalyzer
from responseloop.analyzers.base import MAX_ARTIFACT_BYTES, read_artifact
from responseloop.analyzers.bash_history import BashHistoryAnalyzer
from responseloop.analyzers.crontab import CrontabAnalyzer
from responseloop.analyzers.file_listing import FileListingAnalyzer
from responseloop.analyzers.suid import SuidAnalyzer

CTX = AnalyzeContext(year=2026)


def _write(tmp_path: Path, content: str) -> Path:
    target = tmp_path / "artifact"
    target.write_text(content, encoding="utf-8")
    return target


def test_bash_history_pairs_epoch_with_command(tmp_path: Path) -> None:
    artifact = _write(tmp_path, "#1780842150\n(crontab -l; echo x) | crontab -\n")
    obs = BashHistoryAnalyzer().analyze(artifact, "hist", CTX)
    assert len(obs) == 1
    assert obs[0].timestamp == 1780842150.0
    assert obs[0].kind == "shell_command"


def test_bash_history_command_without_timestamp(tmp_path: Path) -> None:
    artifact = _write(tmp_path, "id\nls /tmp/loot\n")
    obs = BashHistoryAnalyzer().analyze(artifact, "hist", CTX)
    assert [o.timestamp for o in obs] == [None, None]
    paths = {ioc.value for o in obs for ioc in o.iocs}
    assert "/tmp/loot" in paths


def test_auth_log_classifies_events(tmp_path: Path) -> None:
    content = (
        "Jun 07 14:21:58 victim01 sshd[1041]: Accepted password for analyst "
        "from 10.10.14.7 port 51022 ssh2\n"
        "Jun 07 13:40:02 victim01 sshd[992]: Failed password for invalid user admin "
        "from 185.23.44.9 port 40122 ssh2\n"
        "Jun 07 14:25:13 victim01 sudo:  analyst : TTY=pts/0 ; PWD=/h ; USER=root ; "
        "COMMAND=/usr/bin/crontab -l\n"
    )
    obs = AuthLogAnalyzer().analyze(_write(tmp_path, content), "auth", CTX)
    kinds = [o.kind for o in obs]
    assert kinds == ["ssh_login", "ssh_failed", "sudo_command"]
    expected = datetime(2026, 6, 7, 14, 21, 58, tzinfo=UTC).timestamp()
    assert obs[0].timestamp == expected
    assert obs[0].fields["src_ip"] == "10.10.14.7"


def test_auth_log_skips_unparseable_lines(tmp_path: Path) -> None:
    obs = AuthLogAnalyzer().analyze(_write(tmp_path, "not a syslog line\n\n"), "auth", CTX)
    assert obs == []


def test_crontab_parses_entry_and_skips_env(tmp_path: Path) -> None:
    content = "# comment\nSHELL=/bin/sh\n* * * * * /tmp/.x/payload.sh\n"
    obs = CrontabAnalyzer().analyze(_write(tmp_path, content), "cron", CTX)
    assert len(obs) == 1
    assert obs[0].kind == "cron_entry"
    assert obs[0].fields["command"] == "/tmp/.x/payload.sh"
    ioc_types = {ioc.type for ioc in obs[0].iocs}
    assert ioc_types == {"command", "path"}


def test_suid_parses_paths_and_modes(tmp_path: Path) -> None:
    content = "# header\n/usr/bin/sudo\n-rwsr-xr-x root root /home/a/.cache/bash\nnotapath\n"
    obs = SuidAnalyzer().analyze(_write(tmp_path, content), "suid", CTX)
    paths = [o.fields["path"] for o in obs]
    assert paths == ["/usr/bin/sudo", "/home/a/.cache/bash"]
    assert obs[1].fields["mode"] == "-rwsr-xr-x"


def test_file_listing_parses_size_and_path(tmp_path: Path) -> None:
    content = "# header\n5242880 /tmp/.cache/loot.tar.gz\n/usr/bin/bare\nnotapath\n"
    obs = FileListingAnalyzer().analyze(_write(tmp_path, content), "fl", CTX)
    assert len(obs) == 2
    assert obs[0].fields == {"path": "/tmp/.cache/loot.tar.gz", "size": "5242880"}
    assert obs[1].fields == {"path": "/usr/bin/bare"}


def test_read_artifact_rejects_oversized(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    artifact = _write(tmp_path, "x")
    monkeypatch.setattr("responseloop.analyzers.base.MAX_ARTIFACT_BYTES", 0)
    with pytest.raises(ValueError, match="exceeds"):
        read_artifact(artifact)


def test_read_artifact_replaces_bad_bytes(tmp_path: Path) -> None:
    artifact = tmp_path / "bad"
    artifact.write_bytes(b"ok\xff\n")
    assert "ok" in read_artifact(artifact)
    assert MAX_ARTIFACT_BYTES > 0
