"""A single self-contained HTML console for the whole case suite.

One file, no server and no runtime dependencies: it embeds every investigated
case (timeline, findings, IOCs and the finding-conditioned response plan), the
ATT&CK coverage matrix and the correlated campaigns as JSON, and renders them
client-side. Evidence-derived strings are written into the DOM via ``textContent``
only — never as HTML — so hostile content in a fixture cannot inject markup. The
output is a pure function of the results, so it is golden-testable like every
other artifact.
"""

from __future__ import annotations

import json

from responseloop.analyze import CaseResult, FindingResult
from responseloop.correlate import Campaign
from responseloop.coverage import coverage_map
from responseloop.respond import build_plan
from responseloop.timeline import format_timestamp


def _verdict(fr: FindingResult) -> str:
    if not fr.passed:
        return "UNEXPECTED"
    return "CONFIRMED" if fr.matched else "RULED OUT"


def _case_data(result: CaseResult) -> dict[str, object]:
    plan = build_plan(result)
    return {
        "id": result.case.id,
        "title": result.case.title,
        "summary": result.case.summary,
        "scenario": result.case.attack.scenario,
        "techniques": list(result.case.attack.techniques),
        "severity_score": result.severity_score,
        "severity_band": result.severity_band,
        "ok": result.ok,
        "timeline": [
            {"ts": format_timestamp(o.timestamp), "source": o.source, "summary": o.summary}
            for o in result.timeline
        ],
        "findings": [
            {
                "title": fr.finding.title,
                "severity": fr.finding.severity,
                "expect": fr.finding.expect,
                "verdict": _verdict(fr),
            }
            for fr in result.findings
        ],
        "iocs": [{"type": i.type, "value": i.value, "context": i.context} for i in result.iocs],
        "plan": {
            "confirmed": len(plan.confirmed),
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
        },
    }


def _campaign_data(index: int, campaign: Campaign) -> dict[str, object]:
    return {
        "index": index,
        "case_ids": list(campaign.case_ids),
        "techniques": list(campaign.techniques),
        "pivots": [{"type": p.type, "value": p.value} for p in campaign.pivots],
        "timeline": [
            {
                "ts": format_timestamp(e.observation.timestamp),
                "case": e.case_id,
                "summary": e.observation.summary,
            }
            for e in campaign.timeline
        ],
    }


def console_model(results: list[CaseResult], campaigns: list[Campaign]) -> dict[str, object]:
    coverage = coverage_map(results)
    confirmed_total = sum(len(build_plan(r).confirmed) for r in results)
    return {
        "summary": {
            "cases": len(results),
            "techniques": len(coverage),
            "confirmed": confirmed_total,
            "campaigns": len(campaigns),
        },
        "cases": [_case_data(r) for r in results],
        "coverage": [{"technique": t, "cases": c} for t, c in coverage.items()],
        "campaigns": [_campaign_data(i, c) for i, c in enumerate(campaigns, start=1)],
    }


def render_console(results: list[CaseResult], campaigns: list[Campaign]) -> str:
    model = console_model(results, campaigns)
    # Escape so the JSON cannot terminate the surrounding </script> or be parsed
    # as HTML; the client JSON.parse()s it and renders every value via textContent.
    payload = json.dumps(model, indent=2).replace("<", "\\u003c").replace("&", "\\u0026")
    return _TEMPLATE.replace("/*__RL_DATA__*/null", payload)


_TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>responseloop incident suite</title>
<style>
:root {
  --bg: #15171b; --hover: #1c1f25; --active: #21252c;
  --rule: #2d313a; --hair: #23262d; --muted: #8b919c; --text: #d7dae0;
  --confirmed: #ef5b5b; --ruled: #5cb37a; --unexpected: #b292f0;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text);
  font: 14px/1.55 -apple-system, "Segoe UI", Roboto, Helvetica, sans-serif; }
.mono, code, .id { font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; }
header { display: flex; align-items: baseline; gap: 1rem; padding: .6rem 1.5rem;
  border-bottom: 1px solid var(--rule); }
header h1 { margin: 0; font-size: .92rem; font-weight: 700; letter-spacing: .01em; }
header .stats { color: var(--muted); font-size: .81rem; }
nav { margin-left: auto; display: flex; gap: 1.2rem; }
nav a { color: var(--muted); cursor: pointer; font-size: .84rem; padding-bottom: 3px;
  border-bottom: 2px solid transparent; }
nav a.active { color: var(--text); border-bottom-color: var(--text); }
.layout { display: flex; align-items: flex-start; }
aside { width: 19rem; flex: none; border-right: 1px solid var(--rule);
  position: sticky; top: 0; align-self: stretch; max-height: 100vh; overflow-y: auto; }
aside .item { padding: .45rem 1.1rem; cursor: pointer; border-bottom: 1px solid var(--hair); }
aside .item:hover { background: var(--hover); }
aside .item.active { background: var(--active); box-shadow: inset 3px 0 0 var(--text); }
aside .item .t { font-family: ui-monospace, Menlo, Consolas, monospace; font-size: .84rem; }
aside .item .m { color: var(--muted); font-size: .74rem; margin-top: .1rem; }
main { flex: 1; padding: 1.3rem 2rem 3rem; max-width: 58rem; }
h2.case-title { margin: 0 0 .15rem; font-size: 1.18rem; font-weight: 700; }
h2.case-title .id { color: var(--muted); font-weight: 400; }
.sub { color: var(--muted); font-size: .85rem; margin: 0 0 1.3rem; }
.section { margin: 1.5rem 0; }
.section > h3 { font-size: .73rem; letter-spacing: .09em; text-transform: uppercase;
  color: var(--muted); margin: 0 0 .55rem; padding-bottom: .25rem;
  border-bottom: 1px solid var(--rule); }
.section p { margin: .3rem 0; max-width: 52rem; }
table { border-collapse: collapse; width: 100%; font-size: .87rem; }
th, td { text-align: left; padding: .3rem .9rem .3rem 0; border-bottom: 1px solid var(--hair);
  vertical-align: top; }
th { color: var(--muted); font-weight: 600; font-size: .77rem; letter-spacing: .02em; }
td.id, td .id { white-space: nowrap; }
.v-CONFIRMED { color: var(--confirmed); font-weight: 700; }
.v-RULED { color: var(--ruled); font-weight: 700; }
.v-UNEXPECTED { color: var(--unexpected); font-weight: 700; }
.plan-phase { margin: 0 0 .55rem; }
.plan-phase .label { display: inline-block; min-width: 8.5rem; color: var(--muted);
  font-size: .73rem; letter-spacing: .06em; text-transform: uppercase; }
.steps { margin: .15rem 0 .5rem; padding: 0; list-style: none; }
.steps li { padding: .1rem 0 .1rem 1rem; text-indent: -1rem; }
.steps li.skip { color: var(--muted); }
.steps li .note { color: var(--muted); }
.gap { color: var(--confirmed); font-weight: 700; margin: 0 0 .6rem; }
.empty { color: var(--muted); font-style: italic; }
</style>
</head>
<body>
<header>
  <h1>responseloop &mdash; incident suite</h1>
  <span class="stats" id="stats"></span>
  <nav id="nav"></nav>
</header>
<div class="layout">
  <aside id="aside"></aside>
  <main id="main"></main>
</div>
<script id="data" type="application/json">/*__RL_DATA__*/null</script>
<script>
const DATA = JSON.parse(document.getElementById("data").textContent);
const el = (tag, cls, text) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
};
const verdictClass = v => "v-" + v.split(" ")[0];
let view = "cases", current = 0;

function setStats() {
  const s = DATA.summary;
  document.getElementById("stats").textContent =
    s.cases + " cases, " + s.techniques + " ATT&CK techniques, " +
    s.confirmed + " confirmed findings, " + s.campaigns + " campaign(s)";
}

function setNav() {
  const nav = document.getElementById("nav");
  nav.textContent = "";
  const tabs = [["cases", "Cases"], ["coverage", "Coverage"], ["campaigns", "Campaigns"]];
  tabs.forEach(([k, label]) => {
    const a = el("a", view === k ? "active" : "", label);
    a.onclick = () => { view = k; render(); };
    nav.appendChild(a);
  });
}

function renderSidebar() {
  const aside = document.getElementById("aside");
  aside.textContent = "";
  if (view !== "cases") { aside.style.display = "none"; return; }
  aside.style.display = "";
  DATA.cases.forEach((c, i) => {
    const item = el("div", "item" + (i === current ? " active" : ""));
    item.appendChild(el("div", "t", c.id));
    item.appendChild(el("div", "m", c.severity_band + " · " + c.techniques.join(", ")));
    item.onclick = () => { current = i; render(); };
    aside.appendChild(item);
  });
}

function section(title, node) {
  const s = el("div", "section");
  s.appendChild(el("h3", null, title));
  s.appendChild(node);
  return s;
}

function tableFrom(headers, rows) {
  const t = el("table");
  const thead = el("thead"), htr = el("tr");
  headers.forEach(h => htr.appendChild(el("th", null, h)));
  thead.appendChild(htr); t.appendChild(thead);
  const tb = el("tbody");
  rows.forEach(cells => {
    const tr = el("tr");
    cells.forEach(c => {
      const td = el("td");
      if (c instanceof Node) td.appendChild(c); else td.textContent = c;
      tr.appendChild(td);
    });
    tb.appendChild(tr);
  });
  t.appendChild(tb);
  return t;
}

function mono(text) { return el("span", "id", text); }

function renderCase() {
  const m = document.getElementById("main");
  m.textContent = "";
  const c = DATA.cases[current];

  const title = el("h2", "case-title");
  title.appendChild(mono(c.id));
  title.appendChild(document.createTextNode("  —  " + c.title));
  m.appendChild(title);
  m.appendChild(el("p", "sub",
    "severity " + c.severity_score + " (" + c.severity_band + ")  ·  scenario " +
    c.scenario + "  ·  ATT&CK " + c.techniques.join(", ")));

  m.appendChild(section("Summary", el("p", null, c.summary)));

  m.appendChild(section("Findings", tableFrom(
    ["Finding", "Severity", "Expected", "Verdict"],
    c.findings.map(f => [f.title, f.severity, f.expect,
      el("span", verdictClass(f.verdict), f.verdict)]))));

  m.appendChild(section("Timeline", tableFrom(
    ["Time (UTC)", "Source", "Event"],
    c.timeline.map(o => [mono(o.ts), o.source, o.summary]))));

  if (c.iocs.length) {
    m.appendChild(section("Indicators of compromise", tableFrom(
      ["Type", "Value", "Context"],
      c.iocs.map(i => [i.type, mono(i.value), i.context]))));
  }

  const plan = el("div");
  if (c.plan.gaps.length) {
    plan.appendChild(el("p", "gap",
      "Unaddressed confirmed findings: " + c.plan.gaps.join(", ")));
  }
  c.plan.phases.forEach(ph => {
    const box = el("div", "plan-phase");
    box.appendChild(el("span", "label", ph.heading));
    const ul = el("ul", "steps");
    if (!ph.steps.length) {
      ul.appendChild(el("li", "skip", "none documented"));
    }
    ph.steps.forEach(s => {
      const li = el("li", s.required ? "" : "skip");
      li.appendChild(document.createTextNode(s.text));
      if (s.required && s.addresses.length) {
        li.appendChild(el("span", "note", "  (addresses " + s.addresses.join(", ") + ")"));
      } else if (!s.required) {
        li.appendChild(el("span", "note", "  — " + s.reason));
      }
      ul.appendChild(li);
    });
    box.appendChild(ul);
    plan.appendChild(box);
  });
  m.appendChild(section("Response plan", plan));
}

function renderCoverage() {
  const m = document.getElementById("main");
  m.textContent = "";
  m.appendChild(el("h2", "case-title", "ATT&CK coverage"));
  m.appendChild(el("p", "sub",
    DATA.coverage.length + " techniques across " + DATA.summary.cases + " cases"));
  m.appendChild(section("Techniques", tableFrom(
    ["Technique", "Investigated by"],
    DATA.coverage.map(r => [mono(r.technique), r.cases.join(", ")]))));
}

function renderCampaigns() {
  const m = document.getElementById("main");
  m.textContent = "";
  m.appendChild(el("h2", "case-title", "Correlated campaigns"));
  if (!DATA.campaigns.length) {
    m.appendChild(el("p", "empty", "No multi-case campaigns correlated."));
    return;
  }
  DATA.campaigns.forEach(c => {
    const body = el("div");
    body.appendChild(el("p", null, "Cases: " + c.case_ids.join(", ")));
    body.appendChild(el("p", "sub",
      "ATT&CK " + c.techniques.join(", ") + "  ·  shared pivots: " +
      c.pivots.map(p => p.type + " " + p.value).join(", ")));
    body.appendChild(tableFrom(["Time (UTC)", "Case", "Event"],
      c.timeline.map(e => [mono(e.ts), e.case, e.summary])));
    m.appendChild(section(
      "Campaign " + c.index + " — " + c.case_ids.length + " linked investigations", body));
  });
}

function render() {
  setNav();
  renderSidebar();
  if (view === "cases") renderCase();
  else if (view === "coverage") renderCoverage();
  else renderCampaigns();
}

setStats();
render();
</script>
</body>
</html>
"""


__all__ = ["console_model", "render_console"]
