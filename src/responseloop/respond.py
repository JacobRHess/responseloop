"""Build a finding-conditioned incident-response action plan.

The investigation says what happened; the action plan says what to do about it,
choosing remediation steps by what the case actually *confirmed*. A step tied to
a confirmed finding is required, a step tied only to ruled-out findings is
dropped as not applicable, and a confirmed finding with no remediation step is a
coverage gap the CI loop fails on. This is the "respond" leg of emulate → detect
→ respond, held to the same "CI fails on a surprise" bar as the rest of the loop.
"""

from __future__ import annotations

from dataclasses import dataclass

from responseloop.analyze import CaseResult, FindingResult
from responseloop.models import ResponseStep


@dataclass(frozen=True)
class PlanStep:
    text: str
    required: bool
    reason: str
    addresses: tuple[str, ...]


@dataclass(frozen=True)
class PlanPhase:
    heading: str
    steps: tuple[PlanStep, ...]


@dataclass(frozen=True)
class ResponsePlan:
    case_id: str
    title: str
    severity_score: int
    severity_band: str
    confirmed: tuple[str, ...]  # ids of findings that confirm a real compromise
    phases: tuple[PlanPhase, ...]
    gaps: tuple[str, ...]  # confirmed findings no required step remediates

    @property
    def has_gaps(self) -> bool:
        return bool(self.gaps)


def _is_confirmed(fr: FindingResult) -> bool:
    """A confirmed compromise: the artifact was found and that was expected."""
    return fr.matched and fr.passed and fr.finding.expect == "present"


def _is_active(fr: FindingResult) -> bool:
    """Worth remediating: the artifact was found, or the verdict was a surprise
    (an expected-absent artifact that turned up, or an expected-present one that
    did not). A correctly ruled-out finding is not active."""
    return fr.matched or not fr.passed


def _status(step: ResponseStep, by_id: dict[str, FindingResult]) -> tuple[bool, str]:
    if not step.addresses:
        return True, "applies regardless of findings"
    active = [a for a in step.addresses if _is_active(by_id[a])]
    if active:
        return True, "addresses " + ", ".join(active)
    return False, "not required — addressed findings ruled out"


def build_plan(result: CaseResult) -> ResponsePlan:
    by_id = {fr.finding.id: fr for fr in result.findings}
    confirmed = tuple(fr.finding.id for fr in result.findings if _is_confirmed(fr))

    addressed: set[str] = set()
    phases: list[PlanPhase] = []
    for heading, steps in result.case.response.phases:
        plan_steps: list[PlanStep] = []
        for step in steps:
            required, reason = _status(step, by_id)
            if required:
                addressed.update(step.addresses)
            plan_steps.append(
                PlanStep(
                    text=step.text,
                    required=required,
                    reason=reason,
                    addresses=step.addresses,
                )
            )
        phases.append(PlanPhase(heading=heading, steps=tuple(plan_steps)))

    gaps = tuple(fid for fid in confirmed if fid not in addressed)
    return ResponsePlan(
        case_id=result.case.id,
        title=result.case.title,
        severity_score=result.severity_score,
        severity_band=result.severity_band,
        confirmed=confirmed,
        phases=tuple(phases),
        gaps=gaps,
    )


def render_markdown(plan: ResponsePlan) -> str:
    lines: list[str] = []
    lines.append(f"# Response Action Plan: {plan.title}")
    lines.append("")
    lines.append(f"- **Case id:** `{plan.case_id}`")
    lines.append(f"- **Severity:** {plan.severity_score} ({plan.severity_band})")
    lines.append(f"- **Confirmed findings:** {len(plan.confirmed)}")
    if plan.gaps:
        lines.append(f"- **UNADDRESSED confirmed findings:** {', '.join(plan.gaps)}")
    lines.append("")

    for phase in plan.phases:
        lines.append(f"## {phase.heading}")
        lines.append("")
        if not phase.steps:
            lines.append("_None documented._")
            lines.append("")
            continue
        for step in phase.steps:
            if step.required:
                tag = f" _(addresses {', '.join(step.addresses)})_" if step.addresses else ""
                lines.append(f"- [ ] {step.text}{tag}")
            else:
                lines.append(f"- ~~{step.text}~~ — {step.reason}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def plan_json(plan: ResponsePlan) -> dict[str, object]:
    return {
        "case": plan.case_id,
        "severity_score": plan.severity_score,
        "severity_band": plan.severity_band,
        "confirmed": list(plan.confirmed),
        "gaps": list(plan.gaps),
        "phases": [
            {
                "heading": phase.heading,
                "steps": [
                    {
                        "text": step.text,
                        "required": step.required,
                        "reason": step.reason,
                        "addresses": list(step.addresses),
                    }
                    for step in phase.steps
                ],
            }
            for phase in plan.phases
        ],
    }


__all__ = ["ResponsePlan", "build_plan", "plan_json", "render_markdown"]
