"""Run analyzers over a case's evidence and judge findings against expectations.

This is the forensic counterpart to purpleloop's detection loop: instead of
asserting that a detection fires, we assert that the investigation recovers (or
rules out) a specific artifact of the attack.
"""

from __future__ import annotations

from dataclasses import dataclass

from responseloop.analyzers import ANALYZERS, IOC, AnalyzeContext, Observation
from responseloop.models import Case, Finding, Matcher
from responseloop.timeline import build_timeline


@dataclass(frozen=True)
class FindingResult:
    finding: Finding
    matched: bool
    evidence: Observation | None  # the first observation that satisfied the matcher
    passed: bool


def verdict(fr: FindingResult) -> str:
    """CONFIRMED if the artifact was found as expected, RULED OUT if correctly
    absent, UNEXPECTED if the result defied the case's expectation."""
    if not fr.passed:
        return "UNEXPECTED"
    return "CONFIRMED" if fr.matched else "RULED OUT"


_SEVERITY_WEIGHT = {"high": 3, "medium": 2, "low": 1}


def severity_band(score: int) -> str:
    """Bucket a numeric severity score into a triage band."""
    if score == 0:
        return "clean"
    if score <= 2:
        return "low"
    if score <= 5:
        return "medium"
    return "high"


@dataclass(frozen=True)
class CaseResult:
    case: Case
    observations: tuple[Observation, ...]
    timeline: tuple[Observation, ...]
    findings: tuple[FindingResult, ...]
    iocs: tuple[IOC, ...]

    @property
    def ok(self) -> bool:
        return all(fr.passed for fr in self.findings)

    @property
    def severity_score(self) -> int:
        """Weighted score over confirmed malicious findings (present + matched)."""
        return sum(
            _SEVERITY_WEIGHT.get(fr.finding.severity, 1)
            for fr in self.findings
            if fr.matched and fr.finding.expect == "present"
        )

    @property
    def severity_band(self) -> str:
        return severity_band(self.severity_score)


def _target(obs: Observation, matcher: Matcher) -> str | None:
    if matcher.field is not None:
        return obs.fields.get(matcher.field)
    return obs.summary


def _matches(obs: Observation, matcher: Matcher) -> bool:
    if matcher.kind is not None and obs.kind != matcher.kind:
        return False
    if matcher.contains is None and matcher.equals is None:
        return True  # kind-only matcher already satisfied
    target = _target(obs, matcher)
    if target is None:
        return False
    if matcher.equals is not None and target != matcher.equals:
        return False
    return not (matcher.contains is not None and matcher.contains not in target)


def investigate(case: Case) -> CaseResult:
    analyzer_by_evidence = {e.name: e.analyzer for e in case.evidence}
    observations: list[Observation] = []
    for evidence in case.evidence:
        analyzer = ANALYZERS[evidence.analyzer]
        observations.extend(
            analyzer.analyze(evidence.path, evidence.name, AnalyzeContext(year=case.year))
        )

    findings = tuple(
        _judge(finding, observations, analyzer_by_evidence) for finding in case.findings
    )
    return CaseResult(
        case=case,
        observations=tuple(observations),
        timeline=build_timeline(observations),
        findings=findings,
        iocs=_dedupe_iocs(observations),
    )


def _judge(
    finding: Finding,
    observations: list[Observation],
    analyzer_by_evidence: dict[str, str],
) -> FindingResult:
    hit: Observation | None = None
    for obs in observations:
        source_analyzer = analyzer_by_evidence.get(obs.source)
        if finding.analyzer is not None and source_analyzer != finding.analyzer:
            continue
        if _matches(obs, finding.matcher):
            hit = obs
            break
    matched = hit is not None
    passed = matched == (finding.expect == "present")
    return FindingResult(finding=finding, matched=matched, evidence=hit, passed=passed)


def _dedupe_iocs(observations: list[Observation]) -> tuple[IOC, ...]:
    seen: dict[tuple[str, str], IOC] = {}
    for obs in observations:
        for ioc in obs.iocs:
            seen.setdefault((ioc.type, ioc.value), ioc)
    return tuple(sorted(seen.values(), key=lambda i: (i.type, i.value)))
