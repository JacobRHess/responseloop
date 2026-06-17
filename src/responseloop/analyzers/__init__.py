"""Forensic analyzers, keyed by the name used in a case manifest."""

from __future__ import annotations

from responseloop.analyzers.at_jobs import AtJobsAnalyzer
from responseloop.analyzers.auth_log import AuthLogAnalyzer
from responseloop.analyzers.base import (
    IOC,
    AnalyzeContext,
    Analyzer,
    Observation,
)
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

ANALYZERS: dict[str, Analyzer] = {
    a.name: a
    for a in (
        AtJobsAnalyzer(),
        AuthLogAnalyzer(),
        BashHistoryAnalyzer(),
        CrontabAnalyzer(),
        FileListingAnalyzer(),
        LdPreloadAnalyzer(),
        SshAuthorizedKeysAnalyzer(),
        SuidAnalyzer(),
        SuricataEveAnalyzer(),
        SystemdUnitAnalyzer(),
        ZeekConnAnalyzer(),
        ZeekDnsAnalyzer(),
    )
}

ANALYZER_NAMES = frozenset(ANALYZERS)

__all__ = [
    "ANALYZERS",
    "ANALYZER_NAMES",
    "IOC",
    "AnalyzeContext",
    "Analyzer",
    "Observation",
]
