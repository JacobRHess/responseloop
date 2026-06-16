"""Correlate individual investigations into intrusion campaigns.

Each case is investigated in isolation, but real intrusions span several. This
links cases that share a network pivot (an attacker or victim IP, a C2 domain)
into campaigns, so the suite reads as one story rather than ten unrelated
incidents. Correlation is evidence-driven: a link exists only when two cases
genuinely share an observed indicator.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from responseloop.analyze import CaseResult
from responseloop.analyzers import Observation
from responseloop.timeline import format_timestamp, timeline_key

# Observation fields whose values are network pivots worth correlating on.
_PIVOT_FIELDS = ("src_ip", "dest_ip")
# IOC types that make good cross-case pivots (host paths are too local to link).
_PIVOT_IOC_TYPES = frozenset({"ip", "domain"})


@dataclass(frozen=True)
class Entity:
    type: str
    value: str


@dataclass(frozen=True)
class CampaignEvent:
    case_id: str
    observation: Observation


@dataclass(frozen=True)
class Campaign:
    case_ids: tuple[str, ...]
    pivots: tuple[Entity, ...]  # entities shared by >= 2 member cases
    techniques: tuple[str, ...]
    timeline: tuple[CampaignEvent, ...]


def entities(result: CaseResult) -> set[Entity]:
    """Network pivot entities observed anywhere in a case's evidence."""
    found: set[Entity] = set()
    for obs in result.observations:
        for field_name in _PIVOT_FIELDS:
            value = obs.fields.get(field_name)
            if value:
                found.add(Entity("ip", value))
        for ioc in obs.iocs:
            if ioc.type in _PIVOT_IOC_TYPES:
                found.add(Entity(ioc.type, ioc.value))
    return found


class _Union:
    """Minimal union-find over case ids."""

    def __init__(self, ids: list[str]) -> None:
        self._parent = {i: i for i in ids}

    def find(self, x: str) -> str:
        root = x
        while self._parent[root] != root:
            root = self._parent[root]
        while self._parent[x] != root:
            self._parent[x], x = root, self._parent[x]
        return root

    def union(self, a: str, b: str) -> None:
        self._parent[self.find(a)] = self.find(b)


def correlate(results: list[CaseResult]) -> list[Campaign]:
    """Group cases into campaigns by shared pivots; return multi-case campaigns."""
    entities_by_case = {r.case.id: entities(r) for r in results}
    result_by_id = {r.case.id: r for r in results}

    cases_by_entity: dict[Entity, list[str]] = defaultdict(list)
    for case_id, ents in entities_by_case.items():
        for entity in ents:
            cases_by_entity[entity].append(case_id)

    union = _Union(list(entities_by_case))
    for case_ids in cases_by_entity.values():
        for other in case_ids[1:]:
            union.union(case_ids[0], other)

    components: dict[str, list[str]] = defaultdict(list)
    for case_id in entities_by_case:
        components[union.find(case_id)].append(case_id)

    campaigns: list[Campaign] = []
    for members in components.values():
        if len(members) < 2:
            continue
        member_set = set(members)
        pivots = sorted(
            (e for e, cids in cases_by_entity.items() if len(set(cids) & member_set) >= 2),
            key=lambda e: (e.type, e.value),
        )
        techniques = sorted({t for m in member_set for t in result_by_id[m].case.attack.techniques})
        events = sorted(
            (
                CampaignEvent(case_id=m, observation=o)
                for m in member_set
                for o in result_by_id[m].observations
            ),
            key=lambda e: (timeline_key(e.observation), e.case_id),
        )
        campaigns.append(
            Campaign(
                case_ids=tuple(sorted(member_set)),
                pivots=tuple(pivots),
                techniques=tuple(techniques),
                timeline=tuple(events),
            )
        )
    return sorted(campaigns, key=lambda c: (-len(c.case_ids), c.case_ids))


def render_campaigns(campaigns: list[Campaign]) -> str:
    """Render correlated campaigns as deterministic Markdown."""
    if not campaigns:
        return "# No multi-case campaigns correlated.\n"
    lines: list[str] = []
    for index, campaign in enumerate(campaigns, start=1):
        lines.append(f"# Campaign {index}: {len(campaign.case_ids)} linked investigations")
        lines.append("")
        lines.append(f"- **Cases:** {', '.join(campaign.case_ids)}")
        lines.append(f"- **ATT&CK techniques:** {', '.join(campaign.techniques)}")
        lines.append("")
        lines.append("## Shared pivots")
        lines.append("")
        lines.extend(f"- {pivot.type}: `{pivot.value}`" for pivot in campaign.pivots)
        lines.append("")
        lines.append("## Merged timeline")
        lines.append("")
        lines.append("| Time (UTC) | Case | Event |")
        lines.append("| --- | --- | --- |")
        for event in campaign.timeline:
            ts = format_timestamp(event.observation.timestamp)
            lines.append(f"| {ts} | {event.case_id} | {event.observation.summary} |")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
