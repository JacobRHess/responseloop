"""Parse a syslog-format ``auth.log`` (sshd / sudo events)."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path

from responseloop.analyzers.base import IOC, AnalyzeContext, Observation, read_lines

_MONTHS = {
    m: i
    for i, m in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"],
        start=1,
    )
}
# `Jun 07 14:22:01 victim01 sshd[1234]: message`
_LINE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<proc>[\w./-]+?)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
_ACCEPTED = re.compile(r"Accepted \w+ for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")
_FAILED = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)"
)
_SUDO = re.compile(r"(?P<user>\S+)\s*:.*COMMAND=(?P<cmd>.+)$")


def _epoch(mon: str, day: str, time: str, year: int) -> float | None:
    month = _MONTHS.get(mon)
    if month is None:
        return None
    hh, mm, ss = (int(p) for p in time.split(":"))
    try:
        dt = datetime(year, month, int(day), hh, mm, ss, tzinfo=UTC)
    except ValueError:
        return None
    return dt.timestamp()


class AuthLogAnalyzer:
    name = "auth_log"

    def analyze(self, artifact: Path, evidence_name: str, ctx: AnalyzeContext) -> list[Observation]:
        observations: list[Observation] = []
        for raw in read_lines(artifact):
            line = _LINE.match(raw.strip())
            if not line:
                continue
            ts = _epoch(line["mon"], line["day"], line["time"], ctx.year)
            msg = line["msg"]
            host = line["host"]
            obs = self._classify(msg, ts, evidence_name, host)
            if obs is not None:
                observations.append(obs)
        return observations

    def _classify(
        self, msg: str, ts: float | None, evidence_name: str, host: str
    ) -> Observation | None:
        accepted = _ACCEPTED.search(msg)
        if accepted:
            return Observation(
                timestamp=ts,
                kind="ssh_login",
                summary=f"Accepted SSH login: {accepted['user']} from {accepted['ip']}",
                source=evidence_name,
                fields={"user": accepted["user"], "src_ip": accepted["ip"], "host": host},
                iocs=(IOC(type="ip", value=accepted["ip"], context="source of SSH login"),),
            )
        failed = _FAILED.search(msg)
        if failed:
            return Observation(
                timestamp=ts,
                kind="ssh_failed",
                summary=f"Failed SSH login: {failed['user']} from {failed['ip']}",
                source=evidence_name,
                fields={"user": failed["user"], "src_ip": failed["ip"], "host": host},
                iocs=(IOC(type="ip", value=failed["ip"], context="source of failed SSH login"),),
            )
        # Cheap substring gate first: without it, _SUDO's `.*COMMAND=` backtracks
        # quadratically on any colon-bearing line that lacks COMMAND= (ReDoS).
        if "COMMAND=" not in msg:
            return None
        sudo = _SUDO.search(msg)
        if sudo:
            return Observation(
                timestamp=ts,
                kind="sudo_command",
                summary=f"sudo by {sudo['user']}: {sudo['cmd']}",
                source=evidence_name,
                fields={"user": sudo["user"], "command": sudo["cmd"], "host": host},
            )
        return None
