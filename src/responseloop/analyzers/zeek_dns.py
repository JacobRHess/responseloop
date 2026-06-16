"""Analyze Zeek dns-log JSON for command-and-control beaconing.

Many long, unique queries from one host is the classic DNS-tunnel / beacon
signature. Aggregated per source so one observation captures the pattern.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any

from responseloop.analyzers.base import IOC, AnalyzeContext, Observation, read_json_lines

LONG_QUERY_LEN = 40
BEACON_MIN_QUERIES = 5
_MAX_IOC_DOMAINS = 5


def _num(value: Any) -> float | None:
    return float(value) if isinstance(value, (int, float)) else None


class ZeekDnsAnalyzer:
    name = "zeek_dns"

    def analyze(self, artifact: Path, evidence_name: str, ctx: AnalyzeContext) -> list[Observation]:
        queries: dict[str, set[str]] = defaultdict(set)
        stamps: dict[str, list[float]] = defaultdict(list)

        for record in read_json_lines(artifact):
            src = record.get("src_ip")
            query = record.get("query")
            if not isinstance(src, str) or not isinstance(query, str):
                continue
            if len(query) >= LONG_QUERY_LEN:
                queries[src].add(query)
                ts = _num(record.get("ts"))
                if ts is not None:
                    stamps[src].append(ts)

        observations: list[Observation] = []
        for src, unique in sorted(queries.items()):
            if len(unique) < BEACON_MIN_QUERIES:
                continue
            sample = sorted(unique)
            # The C2 domains are the portable indicator; the beaconing host is
            # an internal address recorded in fields, not an exportable IOC.
            iocs = tuple(
                IOC(type="domain", value=q, context="c2 query") for q in sample[:_MAX_IOC_DOMAINS]
            )
            observations.append(
                Observation(
                    timestamp=min(stamps[src]) if stamps[src] else None,
                    kind="dns_beacon",
                    summary=f"DNS beacon: {src} made {len(unique)} long unique queries",
                    source=evidence_name,
                    fields={"src_ip": src, "unique_long_queries": str(len(unique))},
                    iocs=iocs,
                )
            )
        return observations
