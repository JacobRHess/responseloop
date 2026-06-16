"""Export confirmed indicators as Sigma rules or a STIX 2.1 bundle.

Closes the loop back to the detection portfolio: indicators recovered during an
investigation become detection content. Only IOCs from confirmed ``present``
findings that the case author marked ``ioc: true`` are exported, so the output
is curated indicators rather than every artifact the investigation touched.

Output is deterministic: ids are uuid5 over stable keys and timestamps are fixed,
so both the Sigma and the STIX can be golden-tested.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

import yaml

from responseloop.analyze import CaseResult
from responseloop.analyzers import IOC
from responseloop.models import Case

# Stable namespace so the same indicators always produce the same ids.
_NAMESPACE = uuid.UUID("6b3f2c1a-9d4e-5f60-8a7b-1c2d3e4f5a6b")
# Fixed STIX timestamp so bundles are reproducible (these are illustrative IOCs).
_STIX_TS = "2026-01-01T00:00:00.000Z"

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


def _stix_pattern(ioc: IOC) -> str:
    value = ioc.value.replace("\\", "\\\\").replace("'", "\\'")
    if ioc.type == "ip":
        return f"[ipv4-addr:value = '{value}']"
    if ioc.type == "domain":
        return f"[domain-name:value = '{value}']"
    return f"[process:command_line LIKE '%{value}%']"  # path / command


def _stix_indicator(case: Case, ioc: IOC) -> dict[str, Any]:
    indicator_id = uuid.uuid5(_NAMESPACE, f"stix:{case.id}:{ioc.type}:{ioc.value}")
    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": f"indicator--{indicator_id}",
        "created": _STIX_TS,
        "modified": _STIX_TS,
        "valid_from": _STIX_TS,
        "name": f"{case.id} {ioc.type}: {ioc.value}",
        "description": ioc.context or f"Recovered while investigating {case.id}.",
        "indicator_types": ["malicious-activity"],
        "pattern": _stix_pattern(ioc),
        "pattern_type": "stix",
        "external_references": [
            {"source_name": "mitre-attack", "external_id": technique}
            for technique in case.attack.techniques
        ],
    }


def stix_bundle(results: list[CaseResult]) -> dict[str, Any]:
    """Build a STIX 2.1 bundle of confirmed indicators across cases."""
    ordered = sorted(results, key=lambda r: r.case.id)
    objects = [_stix_indicator(r.case, ioc) for r in ordered for ioc in confirmed_iocs(r)]
    bundle_id = uuid.uuid5(_NAMESPACE, "bundle:" + ",".join(r.case.id for r in ordered))
    return {"type": "bundle", "id": f"bundle--{bundle_id}", "objects": objects}


def to_stix(results: list[CaseResult]) -> str:
    """Render confirmed indicators across cases as a STIX 2.1 bundle JSON."""
    return json.dumps(stix_bundle(results), indent=2, sort_keys=True)
