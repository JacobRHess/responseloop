"""``responseloop`` command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from responseloop.acquire import AcquireError, acquire_case
from responseloop.analyze import CaseResult, investigate
from responseloop.console import render_console
from responseloop.correlate import correlate, render_campaigns
from responseloop.coverage import coverage_html, coverage_map, navigator_json
from responseloop.export import to_sigma, to_stix
from responseloop.models import Case, CaseError, load_all_cases, load_case
from responseloop.plaso import PlasoError, build_super_timeline
from responseloop.report import render_html, render_markdown
from responseloop.respond import build_plan, plan_json
from responseloop.respond import render_markdown as render_plan_markdown
from responseloop.timeline import format_timestamp
from responseloop.volatility import VolatilityError, list_processes


def _cases_root(arg: str) -> Path:
    root = Path(arg).resolve()
    if not root.is_dir():
        raise CaseError(f"cases directory not found: {root}")
    return root


def _load_one(cases_root: Path, case_id: str) -> Case:
    case_dir = cases_root / case_id
    if not case_dir.is_dir():
        raise CaseError(f"no such case: {case_id!r}")
    return load_case(case_dir, repo_root=cases_root.parent)


def _cmd_list(args: argparse.Namespace) -> int:
    cases_root = _cases_root(args.cases)
    for case in load_all_cases(cases_root, repo_root=cases_root.parent):
        print(f"{case.id}\t{', '.join(case.attack.techniques)}\t{case.title}")
    return 0


def _print_result(result: CaseResult) -> None:
    flag = "ok" if result.ok else "FAIL"
    score = f"severity {result.severity_score} ({result.severity_band})"
    print(f"[{flag}] {result.case.id}  ({len(result.findings)} findings, {score})")
    for fr in result.findings:
        mark = "pass" if fr.passed else "FAIL"
        print(f"    {mark}  {fr.finding.id}: expected {fr.finding.expect}, matched={fr.matched}")


def _cmd_investigate(args: argparse.Namespace) -> int:
    cases_root = _cases_root(args.cases)
    cases = (
        [_load_one(cases_root, args.case)]
        if args.case
        else load_all_cases(cases_root, repo_root=cases_root.parent)
    )
    results = [investigate(case) for case in cases]
    if args.json:
        print(json.dumps([_result_json(r) for r in results], indent=2))
    else:
        for result in results:
            _print_result(result)
    return 0 if all(r.ok for r in results) else 1


def _result_json(result: CaseResult) -> dict[str, object]:
    return {
        "case": result.case.id,
        "ok": result.ok,
        "severity_score": result.severity_score,
        "severity_band": result.severity_band,
        "findings": [
            {
                "id": fr.finding.id,
                "expect": fr.finding.expect,
                "matched": fr.matched,
                "passed": fr.passed,
            }
            for fr in result.findings
        ],
        "iocs": [{"type": i.type, "value": i.value} for i in result.iocs],
    }


def _cmd_report(args: argparse.Namespace) -> int:
    cases_root = _cases_root(args.cases)
    result = investigate(_load_one(cases_root, args.case))
    rendered = render_html(result) if args.format == "html" else render_markdown(result)
    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        print(rendered)
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    cases_root = _cases_root(args.cases)
    cases = (
        [_load_one(cases_root, args.case)]
        if args.case
        else load_all_cases(cases_root, repo_root=cases_root.parent)
    )
    results = [investigate(case) for case in cases]
    rendered = to_stix(results) if args.format == "stix" else to_sigma(results)
    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        print(rendered)
    return 0


def _cmd_respond(args: argparse.Namespace) -> int:
    cases_root = _cases_root(args.cases)
    cases = (
        [_load_one(cases_root, args.case)]
        if args.case
        else load_all_cases(cases_root, repo_root=cases_root.parent)
    )
    plans = [build_plan(investigate(case)) for case in cases]
    if args.json:
        print(json.dumps([plan_json(p) for p in plans], indent=2))
    else:
        rendered = "\n\n".join(render_plan_markdown(p) for p in plans)
        if args.out:
            Path(args.out).write_text(rendered, encoding="utf-8")
            print(f"wrote {args.out}")
        else:
            print(rendered)
    gapped = [p for p in plans if p.has_gaps]
    for plan in gapped:
        print(
            f"error: {plan.case_id}: confirmed findings without a remediation step: "
            f"{', '.join(plan.gaps)}",
            file=sys.stderr,
        )
    return 1 if gapped else 0


def _cmd_correlate(args: argparse.Namespace) -> int:
    cases_root = _cases_root(args.cases)
    cases = load_all_cases(cases_root, repo_root=cases_root.parent)
    campaigns = correlate([investigate(case) for case in cases])
    rendered = render_campaigns(campaigns)
    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        print(rendered)
    return 0


def _cmd_console(args: argparse.Namespace) -> int:
    cases_root = _cases_root(args.cases)
    results = [
        investigate(case) for case in load_all_cases(cases_root, repo_root=cases_root.parent)
    ]
    rendered = render_console(results, correlate(results))
    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        print(rendered)
    return 0


def _cmd_coverage(args: argparse.Namespace) -> int:
    cases_root = _cases_root(args.cases)
    results = [
        investigate(case) for case in load_all_cases(cases_root, repo_root=cases_root.parent)
    ]
    if args.layer:
        Path(args.layer).write_text(navigator_json(results), encoding="utf-8")
        print(f"wrote {args.layer}")
    if args.html:
        Path(args.html).write_text(coverage_html(results), encoding="utf-8")
        print(f"wrote {args.html}")
    if not args.layer and not args.html:
        cov = coverage_map(results)
        print(f"{len(results)} cases, {len(cov)} ATT&CK techniques")
        for technique, cases in cov.items():
            print(f"{technique}\t{', '.join(cases)}")
    return 0


def _cmd_supertimeline(args: argparse.Namespace) -> int:
    cases_root = _cases_root(args.cases)
    case = _load_one(cases_root, args.case)
    evidence_dir = cases_root / case.id / "evidence"
    storage_dir = Path(args.storage)
    events = build_super_timeline(evidence_dir, storage_dir)
    lines = [
        f"{format_timestamp(event.timestamp)}\t{event.data_type}\t{event.message}"
        for event in events
    ]
    rendered = "\n".join(lines) + ("\n" if lines else "")
    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
        print(f"wrote {args.out} ({len(events)} events)")
    else:
        print(rendered)
    return 0


def _cmd_memory(args: argparse.Namespace) -> int:
    processes = list_processes(Path(args.image), plugin=args.plugin)
    for proc in processes:
        print(f"{proc.pid}\t{proc.ppid}\t{proc.name}\t{proc.create_time}")
    print(f"# {len(processes)} processes", file=sys.stderr)
    return 0


def _cmd_acquire(args: argparse.Namespace) -> int:
    cases_root = _cases_root(args.cases)
    case = _load_one(cases_root, args.case)
    out_dir = Path(args.out) if args.out else cases_root / case.id / "evidence"
    results = acquire_case(case, container=args.container, out_dir=out_dir)
    for res in results:
        flag = "ok" if res.ok else "FAIL"
        print(f"[{flag}] {res.evidence_name}: {res.source} -> {res.destination} ({res.detail})")
    return 0 if all(r.ok for r in results) else 1


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="responseloop", description=__doc__)
    parser.add_argument("--cases", default="cases", help="path to the cases directory")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list", help="list investigation cases").set_defaults(func=_cmd_list)

    investigate_p = sub.add_parser("investigate", help="run cases and check findings")
    investigate_p.add_argument("--case", help="a single case id (default: all)")
    investigate_p.add_argument("--json", action="store_true", help="emit JSON")
    investigate_p.set_defaults(func=_cmd_investigate)

    report_p = sub.add_parser("report", help="render an incident report")
    report_p.add_argument("--case", required=True)
    report_p.add_argument("--format", choices=("md", "html"), default="md")
    report_p.add_argument("--out", help="output file (default: stdout)")
    report_p.set_defaults(func=_cmd_report)

    export_p = sub.add_parser("export", help="export confirmed indicators (Sigma or STIX)")
    export_p.add_argument("--case", help="a single case id (default: all)")
    export_p.add_argument("--format", choices=("sigma", "stix"), default="sigma")
    export_p.add_argument("--out", help="output file (default: stdout)")
    export_p.set_defaults(func=_cmd_export)

    respond_p = sub.add_parser(
        "respond", help="build a finding-conditioned incident-response action plan"
    )
    respond_p.add_argument("--case", help="a single case id (default: all)")
    respond_p.add_argument("--json", action="store_true", help="emit JSON")
    respond_p.add_argument("--out", help="output file (default: stdout)")
    respond_p.set_defaults(func=_cmd_respond)

    correlate_p = sub.add_parser("correlate", help="link cases into intrusion campaigns")
    correlate_p.add_argument("--out", help="output file (default: stdout)")
    correlate_p.set_defaults(func=_cmd_correlate)

    console_p = sub.add_parser(
        "console", help="render a single self-contained HTML console for the whole suite"
    )
    console_p.add_argument("--out", help="output file (default: stdout)")
    console_p.set_defaults(func=_cmd_console)

    coverage_p = sub.add_parser("coverage", help="ATT&CK coverage layer and HTML index")
    coverage_p.add_argument("--layer", help="write a MITRE ATT&CK Navigator layer JSON")
    coverage_p.add_argument("--html", help="write an HTML coverage index")
    coverage_p.set_defaults(func=_cmd_coverage)

    supertimeline_p = sub.add_parser(
        "supertimeline", help="build a Plaso super-timeline for a case (needs Docker)"
    )
    supertimeline_p.add_argument("--case", required=True)
    supertimeline_p.add_argument("--storage", default="plaso-out", help="Plaso storage dir")
    supertimeline_p.add_argument("--out", help="output file (default: stdout)")
    supertimeline_p.set_defaults(func=_cmd_supertimeline)

    memory_p = sub.add_parser(
        "memory", help="list processes from a memory image (needs Volatility 3)"
    )
    memory_p.add_argument("--image", required=True, help="path to a memory image")
    memory_p.add_argument("--plugin", default="windows.pslist")
    memory_p.set_defaults(func=_cmd_memory)

    acquire_p = sub.add_parser("acquire", help="copy evidence from a live victim container")
    acquire_p.add_argument("--case", required=True)
    acquire_p.add_argument("--container", default="pl-victim")
    acquire_p.add_argument("--out", help="output dir (default: the case's evidence dir)")
    acquire_p.set_defaults(func=_cmd_acquire)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        result: int = args.func(args)
    except (CaseError, AcquireError, PlasoError, VolatilityError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return result


if __name__ == "__main__":
    sys.exit(main())
