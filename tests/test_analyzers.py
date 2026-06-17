"""Unit tests for the forensic analyzers."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from responseloop.analyzers import AnalyzeContext
from responseloop.analyzers.at_jobs import AtJobsAnalyzer
from responseloop.analyzers.auth_log import AuthLogAnalyzer
from responseloop.analyzers.base import read_artifact, read_lines
from responseloop.analyzers.bash_history import BashHistoryAnalyzer
from responseloop.analyzers.crontab import CrontabAnalyzer
from responseloop.analyzers.file_listing import FileListingAnalyzer
from responseloop.analyzers.ld_preload import LdPreloadAnalyzer
from responseloop.analyzers.ssh_authorized_keys import SshAuthorizedKeysAnalyzer
from responseloop.analyzers.suid import SuidAnalyzer
from responseloop.analyzers.suricata_eve import SuricataEveAnalyzer
from responseloop.analyzers.systemd_unit import SystemdUnitAnalyzer
from responseloop.analyzers.zeek_conn import ZeekConnAnalyzer
from responseloop.analyzers.zeek_dns import ZeekDnsAnalyzer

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


def test_zeek_conn_detects_exfil_and_fanout(tmp_path: Path) -> None:
    def conn(**kw: object) -> str:
        return json.dumps({"src_ip": "10.0.0.5", **kw})

    lines = [
        conn(ts=1, dest_ip="203.0.113.9", orig_bytes=6000000),
        conn(ts=2, dest_ip="203.0.113.9", orig_bytes=6000000),
        conn(ts=3, dest_ip="10.0.0.11", dest_port=22, service="ssh"),
        conn(ts=4, dest_ip="10.0.0.12", dest_port=22, service="ssh"),
        conn(ts=5, dest_ip="10.0.0.13", dest_port=22, service="ssh"),
        "not json",
    ]
    obs = ZeekConnAnalyzer().analyze(_write(tmp_path, "\n".join(lines)), "z", CTX)
    assert {o.kind for o in obs} == {"bulk_outbound", "ssh_fanout"}
    exfil = next(o for o in obs if o.kind == "bulk_outbound")
    assert exfil.timestamp == 1.0
    assert any(i.value == "203.0.113.9" for i in exfil.iocs)
    fanout = next(o for o in obs if o.kind == "ssh_fanout")
    assert fanout.fields["targets"] == "3"


def test_zeek_conn_ignores_below_threshold(tmp_path: Path) -> None:
    line = '{"ts": 1, "src_ip": "a", "dest_ip": "b", "orig_bytes": 500}'
    assert ZeekConnAnalyzer().analyze(_write(tmp_path, line), "z", CTX) == []


def test_zeek_dns_detects_beacon(tmp_path: Path) -> None:
    lines = [
        json.dumps({"ts": i, "src_ip": "10.0.0.5", "query": f"{i:024d}.c2.evil.example"})
        for i in range(5)
    ]
    lines.append(json.dumps({"ts": 9, "src_ip": "10.0.0.5", "query": "short.example"}))
    obs = ZeekDnsAnalyzer().analyze(_write(tmp_path, "\n".join(lines)), "z", CTX)
    assert len(obs) == 1
    assert obs[0].kind == "dns_beacon"
    assert obs[0].fields["unique_long_queries"] == "5"


def test_zeek_dns_ignores_few_queries(tmp_path: Path) -> None:
    line = json.dumps({"ts": 1, "src_ip": "x", "query": "a" * 45})
    assert ZeekDnsAnalyzer().analyze(_write(tmp_path, line), "z", CTX) == []


def test_suricata_eve_extracts_alerts(tmp_path: Path) -> None:
    lines = [
        json.dumps(
            {
                "timestamp": "2026-06-07T13:05:00+00:00",
                "event_type": "alert",
                "src_ip": "185.23.44.9",
                "dest_ip": "10.0.0.5",
                "alert": {"signature": "ET EXPLOIT x", "category": "c", "severity": 1},
            }
        ),
        json.dumps({"timestamp": "2026-06-07T13:05:01+00:00", "event_type": "flow"}),
    ]
    obs = SuricataEveAnalyzer().analyze(_write(tmp_path, "\n".join(lines)), "s", CTX)
    assert len(obs) == 1
    assert obs[0].kind == "ids_alert"
    assert obs[0].fields["signature"] == "ET EXPLOIT x"
    assert obs[0].timestamp is not None


def test_suricata_eve_ignores_malformed_alert(tmp_path: Path) -> None:
    line = json.dumps({"event_type": "alert", "alert": "not-a-dict"})
    assert SuricataEveAnalyzer().analyze(_write(tmp_path, line), "s", CTX) == []


def test_systemd_unit_extracts_execstart(tmp_path: Path) -> None:
    content = (
        "[Service]\nExecStart=/dev/shm/.x/implant --daemon\nExecStartPre=/bin/true\nType=simple\n"
    )
    obs = SystemdUnitAnalyzer().analyze(_write(tmp_path, content), "u", CTX)
    commands = [o.fields["command"] for o in obs]
    assert "/dev/shm/.x/implant --daemon" in commands
    paths = {ioc.value for o in obs for ioc in o.iocs}
    assert "/dev/shm/.x/implant" in paths


def test_ssh_authorized_keys_parses_comment(tmp_path: Path) -> None:
    content = "# comment\nssh-ed25519 AAAAdata analyst@ws\nssh-rsa AAAAB3 attacker@kali\n"
    obs = SshAuthorizedKeysAnalyzer().analyze(_write(tmp_path, content), "k", CTX)
    assert [o.fields["comment"] for o in obs] == ["analyst@ws", "attacker@kali"]
    assert obs[1].fields["algorithm"] == "ssh-rsa"


def test_ssh_authorized_keys_handles_options_prefix(tmp_path: Path) -> None:
    obs = SshAuthorizedKeysAnalyzer().analyze(
        _write(tmp_path, 'no-pty,command="x" ssh-ed25519 AAAA root@evil\n'), "k", CTX
    )
    assert len(obs) == 1
    assert obs[0].fields["algorithm"] == "ssh-ed25519"
    assert obs[0].fields["comment"] == "root@evil"


def test_ld_preload_parses_libraries(tmp_path: Path) -> None:
    content = "# comment\n/tmp/.cache/libhook.so\n/usr/lib/legit.so /opt/x.so\n"
    obs = LdPreloadAnalyzer().analyze(_write(tmp_path, content), "p", CTX)
    assert [o.fields["path"] for o in obs] == [
        "/tmp/.cache/libhook.so",
        "/usr/lib/legit.so",
        "/opt/x.so",
    ]
    assert all(o.iocs for o in obs)


def test_at_jobs_parses_queue(tmp_path: Path) -> None:
    content = "3\tSat Jun  7 03:00:00 2026 a analyst\nnonsense\n"
    obs = AtJobsAnalyzer().analyze(_write(tmp_path, content), "a", CTX)
    assert len(obs) == 1
    assert obs[0].fields["user"] == "analyst"
    assert obs[0].fields["job"] == "3"
    assert "2026" in obs[0].fields["scheduled"]


def test_read_artifact_rejects_oversized(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    artifact = _write(tmp_path, "x")
    monkeypatch.setattr("responseloop.analyzers.base.MAX_ARTIFACT_BYTES", 0)
    with pytest.raises(ValueError, match="exceeds"):
        read_artifact(artifact)


def test_read_artifact_replaces_bad_bytes(tmp_path: Path) -> None:
    artifact = tmp_path / "bad"
    artifact.write_bytes(b"ok\xff\n")
    assert "ok" in read_artifact(artifact)


def test_read_lines_truncates_overlong_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("responseloop.analyzers.base.MAX_LINE_CHARS", 8)
    lines = read_lines(_write(tmp_path, "x" * 1000 + "\nshort\n"))
    assert lines == ["xxxxxxxx", "short"]


def test_auth_log_colon_without_command_is_ignored(tmp_path: Path) -> None:
    # A colon-bearing message with no COMMAND= must not produce a sudo event
    # (and must not trip the ReDoS guard).
    line = "Jun 07 14:22:01 victim sshd[1]: user:" + "a" * 5000
    assert AuthLogAnalyzer().analyze(_write(tmp_path, line), "auth", CTX) == []


def test_zeek_conn_rejects_nan_timestamp(tmp_path: Path) -> None:
    lines = [
        '{"ts": NaN, "src_ip": "10.0.0.5", "dest_ip": "203.0.113.9", "orig_bytes": 20000000}',
        '{"ts": 5, "src_ip": "10.0.0.5", "dest_ip": "203.0.113.9", "orig_bytes": 20000000}',
    ]
    obs = ZeekConnAnalyzer().analyze(_write(tmp_path, "\n".join(lines)), "z", CTX)
    assert len(obs) == 1
    assert obs[0].timestamp == 5.0  # NaN line dropped, so ordering stays finite


def test_zeek_conn_handles_string_port(tmp_path: Path) -> None:
    lines = [
        json.dumps({"ts": i, "src_ip": "10.0.0.5", "dest_ip": f"10.0.0.{i}", "dest_port": "22"})
        for i in range(3)
    ]
    obs = ZeekConnAnalyzer().analyze(_write(tmp_path, "\n".join(lines)), "z", CTX)
    assert any(o.kind == "ssh_fanout" for o in obs)
