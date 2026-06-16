"""Export confirmed indicators as Sigma rules.

Closes the loop back to the detection portfolio: indicators recovered during an
investigation become detection content. Only IOCs from confirmed ``present``
findings that the case author marked ``ioc: true`` are exported, so the output
is curated indicators rather than every artifact the investigation touched.

Output is deterministic: rule ids are uuid5 over (case id, surface) and there
are no timestamps, so the Sigma can be golden-tested.
"""

from __future__ import annotations

import uuid
from typing import Any

import yaml

from responseloop.analyze import CaseResult
from responseloop.analyzers import IOC

# Stable namespace so the same indicators always produce the same rule ids.
_NAMESPACE = uuid.UUID("6b3f2c1a-9d4e-5f60-8a7b-1c2d3e4f5a6b")

_HOST_TYPES = frozenset({"path", "command"})


def confirmed_iocs(result: CaseResult) -> tuple[IOC, ...]:
    """IOCs from confirmed, ioc-flagged ``present`` findings, deduped and sorted."""
    seen: dict[tuple[str, str], IOC] = {}
    for fr in result.findings:
        if fr.finding.expect != "present" or not fr.matched or not fr.finding.ioc:
            continue
        if fr.evidence is None:
            continue
        for ioc in fr.evidence.iocs:
            seen.setdefault((ioc.type, ioc.value), ioc)
    return tuple(sorted(seen.values(), key=lambda i: (i.type, i.value)))


def _tags(result: CaseResult) -> list[str]:
    return [f"attack.{technique.lower()}" for technique in result.case.attack.techniques]


def _rule(
    result: CaseResult,
    surface: str,
    logsource: dict[str, str],
    selection: dict[str, list[str]],
) -> dict[str, Any]:
    case = result.case
    return {
        "title": f"responseloop {case.id} - {surface} indicators",
        "id": str(uuid.uuid5(_NAMESPACE, f"{case.id}:{surface}")),
        "status": "experimental",
        "description": (
            f"Indicators recovered by responseloop while investigating {case.id} "
            f"({', '.join(case.attack.techniques)})."
        ),
        "references": [f"responseloop case {case.id}"],
        "author": "responseloop",
        "logsource": logsource,
        "detection": {"selection": selection, "condition": "selection"},
        "level": "high",
        "tags": _tags(result),
    }


def sigma_rules(result: CaseResult) -> list[dict[str, Any]]:
    """Build Sigma rule dicts from a case's confirmed indicators."""
    iocs = confirmed_iocs(result)
    host = sorted({i.value for i in iocs if i.type in _HOST_TYPES})
    ips = sorted({i.value for i in iocs if i.type == "ip"})
    domains = sorted({i.value for i in iocs if i.type == "domain"})

    rules: list[dict[str, Any]] = []
    if host:
        rules.append(
            _rule(
                result,
                "host",
                {"product": "linux", "category": "process_creation"},
                {"CommandLine|contains": host},
            )
        )
    if ips:
        rules.append(_rule(result, "network", {"product": "zeek"}, {"dest_ip": ips}))
    if domains:
        rules.append(_rule(result, "dns", {"product": "zeek"}, {"query": domains}))
    return rules


def to_sigma(results: list[CaseResult]) -> str:
    """Render confirmed indicators across cases as a multi-document Sigma file."""
    docs = [rule for result in results for rule in sigma_rules(result)]
    if not docs:
        return "# No exportable indicators in the selected case(s).\n"
    rendered = [yaml.safe_dump(doc, sort_keys=False, default_flow_style=False) for doc in docs]
    return "---\n".join(rendered)
