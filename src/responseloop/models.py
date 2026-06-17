"""Investigation-case manifests: load and validate ``case.yaml`` defensively.

A manifest is repo-authored, but the paths it names are still validated to stay
inside the repository so a stray ``../`` can never reach an arbitrary file.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from responseloop.analyzers import ANALYZER_NAMES

_TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
_CASE_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_EXPECT = frozenset({"present", "absent"})


class CaseError(ValueError):
    """A case manifest is malformed or references something invalid."""


@dataclass(frozen=True)
class Matcher:
    contains: str | None
    equals: str | None
    kind: str | None
    field: str | None


@dataclass(frozen=True)
class Finding:
    id: str
    title: str
    analyzer: str | None
    expect: str
    severity: str
    matcher: Matcher
    ioc: bool  # whether this finding's matched observation yields exportable indicators


@dataclass(frozen=True)
class Evidence:
    name: str
    analyzer: str
    path: Path
    source: str


@dataclass(frozen=True)
class Attack:
    scenario: str
    techniques: tuple[str, ...]


@dataclass(frozen=True)
class ResponseStep:
    text: str
    addresses: tuple[str, ...]  # finding ids this step remediates; empty = unconditional


@dataclass(frozen=True)
class Response:
    containment: tuple[ResponseStep, ...]
    eradication: tuple[ResponseStep, ...]
    recovery: tuple[ResponseStep, ...]
    lessons: tuple[ResponseStep, ...]

    @property
    def phases(self) -> tuple[tuple[str, tuple[ResponseStep, ...]], ...]:
        return (
            ("Containment", self.containment),
            ("Eradication", self.eradication),
            ("Recovery", self.recovery),
            ("Lessons learned", self.lessons),
        )


@dataclass(frozen=True)
class Case:
    id: str
    title: str
    summary: str
    year: int
    attack: Attack
    evidence: tuple[Evidence, ...]
    findings: tuple[Finding, ...]
    response: Response


def _require(data: dict[str, Any], key: str, typ: type, where: str) -> Any:
    if key not in data:
        raise CaseError(f"{where}: missing required key {key!r}")
    value = data[key]
    if not isinstance(value, typ):
        raise CaseError(f"{where}: {key!r} must be {typ.__name__}, got {type(value).__name__}")
    return value


def _str_list(data: dict[str, Any], key: str, where: str) -> tuple[str, ...]:
    value = data.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise CaseError(f"{where}: {key!r} must be a list of strings")
    return tuple(value)


def _contained_path(repo_root: Path, base: Path, raw: object, where: str) -> Path:
    if not isinstance(raw, str) or not raw.strip():
        raise CaseError(f"{where}: expected a non-empty path string, got {raw!r}")
    candidate = (base / raw).resolve()
    if not candidate.is_relative_to(repo_root.resolve()):
        raise CaseError(f"{where}: {raw!r} resolves outside the repository")
    if not candidate.is_file():
        raise CaseError(f"{where}: {candidate} does not exist")
    return candidate


def _parse_attack(data: dict[str, Any]) -> Attack:
    block = _require(data, "attack", dict, "attack")
    scenario = _require(block, "scenario", str, "attack")
    techniques = _str_list(block, "techniques", "attack")
    if not techniques:
        raise CaseError("attack: 'techniques' must list at least one ATT&CK id")
    for tech in techniques:
        if not _TECHNIQUE.match(tech):
            raise CaseError(f"attack: {tech!r} is not a valid ATT&CK technique id")
    return Attack(scenario=scenario, techniques=techniques)


def _parse_evidence(repo_root: Path, base: Path, data: dict[str, Any]) -> Evidence:
    name = _require(data, "name", str, "evidence")
    analyzer = _require(data, "analyzer", str, f"evidence {name!r}")
    if analyzer not in ANALYZER_NAMES:
        raise CaseError(f"evidence {name!r}: unknown analyzer {analyzer!r}")
    path = _contained_path(repo_root, base, data.get("path"), f"evidence {name!r} path")
    source = _require(data, "source", str, f"evidence {name!r}")
    return Evidence(name=name, analyzer=analyzer, path=path, source=source)


def _parse_matcher(data: dict[str, Any], where: str) -> Matcher:
    block = data.get("match")
    if not isinstance(block, dict):
        raise CaseError(f"{where}: 'match' must be a mapping")
    matcher = Matcher(
        contains=block.get("contains"),
        equals=block.get("equals"),
        kind=block.get("kind"),
        field=block.get("field"),
    )
    if matcher.contains is None and matcher.equals is None and matcher.kind is None:
        raise CaseError(f"{where}: 'match' needs at least one of contains/equals/kind")
    for attr in ("contains", "equals", "kind", "field"):
        value = getattr(matcher, attr)
        if value is not None and (not isinstance(value, str) or value == ""):
            raise CaseError(f"{where}: match.{attr} must be a non-empty string")
    return matcher


def _parse_finding(data: dict[str, Any]) -> Finding:
    fid = _require(data, "id", str, "finding")
    title = _require(data, "title", str, f"finding {fid!r}")
    expect = _require(data, "expect", str, f"finding {fid!r}")
    if expect not in _EXPECT:
        raise CaseError(f"finding {fid!r}: expect must be one of {sorted(_EXPECT)}")
    analyzer = data.get("analyzer")
    if analyzer is not None and analyzer not in ANALYZER_NAMES:
        raise CaseError(f"finding {fid!r}: unknown analyzer {analyzer!r}")
    severity = data.get("severity", "medium")
    if not isinstance(severity, str):
        raise CaseError(f"finding {fid!r}: severity must be a string")
    ioc = data.get("ioc", False)
    if not isinstance(ioc, bool):
        raise CaseError(f"finding {fid!r}: ioc must be a boolean")
    return Finding(
        id=fid,
        title=title,
        analyzer=analyzer,
        expect=expect,
        severity=severity,
        matcher=_parse_matcher(data, f"finding {fid!r}"),
        ioc=ioc,
    )


def _parse_step(raw: object, where: str) -> ResponseStep:
    """A response step is either a plain string (unconditional) or a mapping
    ``{do: <text>, for: [<finding id>, ...]}`` tying the step to findings."""
    if isinstance(raw, str):
        if not raw.strip():
            raise CaseError(f"{where}: response step must be a non-empty string")
        return ResponseStep(text=raw.strip(), addresses=())
    if isinstance(raw, dict):
        unknown = set(raw) - {"do", "for"}
        if unknown:
            raise CaseError(f"{where}: unknown response step key(s) {sorted(unknown)}")
        text = raw.get("do")
        if not isinstance(text, str) or not text.strip():
            raise CaseError(f"{where}: response step 'do' must be a non-empty string")
        addresses = raw.get("for", [])
        if not isinstance(addresses, list) or not all(isinstance(a, str) for a in addresses):
            raise CaseError(f"{where}: response step 'for' must be a list of finding ids")
        return ResponseStep(text=text.strip(), addresses=tuple(addresses))
    raise CaseError(f"{where}: response step must be a string or a mapping")


def _parse_phase(block: dict[str, Any], key: str) -> tuple[ResponseStep, ...]:
    value = block.get(key, [])
    if not isinstance(value, list):
        raise CaseError(f"response.{key}: must be a list")
    return tuple(_parse_step(item, f"response.{key}") for item in value)


def _parse_response(data: dict[str, Any]) -> Response:
    block = data.get("response", {})
    if not isinstance(block, dict):
        raise CaseError("response: must be a mapping")
    return Response(
        containment=_parse_phase(block, "containment"),
        eradication=_parse_phase(block, "eradication"),
        recovery=_parse_phase(block, "recovery"),
        lessons=_parse_phase(block, "lessons"),
    )


def load_case(case_dir: Path, repo_root: Path) -> Case:
    """Load and fully validate a single case directory."""
    manifest = case_dir / "case.yaml"
    if not manifest.is_file():
        raise CaseError(f"{case_dir}: no case.yaml")
    try:
        data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise CaseError(f"{manifest}: invalid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise CaseError(f"{manifest}: top level must be a mapping")

    case_id = _require(data, "id", str, "case")
    if not _CASE_ID.match(case_id):
        raise CaseError(f"case: id {case_id!r} must be lowercase kebab-case")
    if case_id != case_dir.name:
        raise CaseError(f"case: id {case_id!r} must match directory name {case_dir.name!r}")

    year = data.get("evidence_year")
    if not isinstance(year, int) or not (2000 <= year <= 2100):
        raise CaseError("case: 'evidence_year' must be an int between 2000 and 2100")

    evidence_raw = _require(data, "evidence", list, "case")
    if not evidence_raw:
        raise CaseError("case: 'evidence' must list at least one artifact")
    evidence = tuple(_parse_evidence(repo_root, case_dir, e) for e in evidence_raw)
    _assert_unique((e.name for e in evidence), "evidence name")

    findings_raw = _require(data, "findings", list, "case")
    if not findings_raw:
        raise CaseError("case: 'findings' must list at least one finding")
    findings = tuple(_parse_finding(f) for f in findings_raw)
    _assert_unique((f.id for f in findings), "finding id")

    response = _parse_response(data)
    finding_ids = {f.id for f in findings}
    for _, steps in response.phases:
        for step in steps:
            for ref in step.addresses:
                if ref not in finding_ids:
                    raise CaseError(f"response: step addresses unknown finding id {ref!r}")

    return Case(
        id=case_id,
        title=_require(data, "title", str, "case"),
        summary=_require(data, "summary", str, "case"),
        year=year,
        attack=_parse_attack(data),
        evidence=evidence,
        findings=findings,
        response=response,
    )


def _assert_unique(values: Any, label: str) -> None:
    seen: set[str] = set()
    for value in values:
        if value in seen:
            raise CaseError(f"duplicate {label}: {value!r}")
        seen.add(value)


def load_all_cases(cases_root: Path, repo_root: Path) -> list[Case]:
    """Load every case directory under ``cases_root``, sorted by id."""
    return [
        load_case(child, repo_root)
        for child in sorted(cases_root.iterdir())
        if child.is_dir() and (child / "case.yaml").is_file()
    ]
