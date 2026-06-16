"""Analyze Zeek conn-log JSON for exfiltration volume and SSH lateral fan-out.

Field names match the flattened schema purpleloop ships to Splunk (``src_ip``,
``dest_ip``, ``orig_bytes``, ``dest_port``, ``service``, ``ts``). The analyzer
aggregates per source so a single recovered observation captures the pattern,
keeping the finding matcher simple.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any

from responseloop.analyzers.base import IOC, AnalyzeContext, Observation, read_json_lines

EXFIL_BYTES = 10_000_000
FANOUT_MIN_TARGETS = 3


def _num(value: Any) -> float | None:
    return float(value) if isinstance(value, (int, float)) else None


class ZeekConnAnalyzer:
    name = "zeek_conn"

    def analyze(self, artifact: Path, evidence_name: str, ctx: AnalyzeContext) -> list[Observation]:
        bytes_out: dict[tuple[str, str], float] = defaultdict(float)
        pair_ts: dict[tuple[str, str], list[float]] = defaultdict(list)
        ssh_targets: dict[str, set[str]] = defaultdict(set)
        ssh_ts: dict[str, list[float]] = defaultdict(list)

        for record in read_json_lines(artifact):
            src = record.get("src_ip")
            dst = record.get("dest_ip")
            if not isinstance(src, str) or not isinstance(dst, str):
                continue
            ts = _num(record.get("ts"))
            sent = _num(record.get("orig_bytes"))
            if sent is not None:
                bytes_out[(src, dst)] += sent
                if ts is not None:
                    pair_ts[(src, dst)].append(ts)
            if record.get("service") == "ssh" or record.get("dest_port") == 22:
                ssh_targets[src].add(dst)
                if ts is not None:
                    ssh_ts[src].append(ts)

        return self._exfil(bytes_out, pair_ts, evidence_name) + self._fanout(
            ssh_targets, ssh_ts, evidence_name
        )

    @staticmethod
    def _exfil(
        bytes_out: dict[tuple[str, str], float],
        pair_ts: dict[tuple[str, str], list[float]],
        evidence_name: str,
    ) -> list[Observation]:
        observations: list[Observation] = []
        for (src, dst), total in sorted(bytes_out.items()):
            if total < EXFIL_BYTES:
                continue
            stamps = pair_ts[(src, dst)]
            observations.append(
                Observation(
                    timestamp=min(stamps) if stamps else None,
                    kind="bulk_outbound",
                    summary=f"bulk outbound: {src} -> {dst} {int(total)} bytes",
                    source=evidence_name,
                    fields={"src_ip": src, "dest_ip": dst, "bytes_out": str(int(total))},
                    iocs=(IOC(type="ip", value=dst, context="exfiltration destination"),),
                )
            )
        return observations

    @staticmethod
    def _fanout(
        ssh_targets: dict[str, set[str]],
        ssh_ts: dict[str, list[float]],
        evidence_name: str,
    ) -> list[Observation]:
        observations: list[Observation] = []
        for src, targets in sorted(ssh_targets.items()):
            if len(targets) < FANOUT_MIN_TARGETS:
                continue
            stamps = ssh_ts[src]
            hosts = sorted(targets)
            observations.append(
                Observation(
                    timestamp=min(stamps) if stamps else None,
                    kind="ssh_fanout",
                    summary=f"ssh fan-out: {src} -> {len(hosts)} hosts",
                    source=evidence_name,
                    fields={"src_ip": src, "targets": str(len(hosts)), "hosts": ",".join(hosts)},
                    iocs=tuple(
                        IOC(type="ip", value=h, context="ssh lateral target") for h in hosts
                    ),
                )
            )
        return observations
