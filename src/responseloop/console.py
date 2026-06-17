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
<title>responseloop console</title>
<style>
:root {
  --bg: #0f1419; --panel: #171c24; --line: #273140; --muted: #8b97a7;
  --text: #e6edf3; --accent: #4ea1ff;
  --clean: #6b7785; --low: #2e7d32; --medium: #b88300; --high: #c5392f;
  --confirmed: #c5392f; --ruledout: #2e7d32; --unexpected: #8957e5;
}
* { box-sizing: border-box; }
body { margin: 0; font: 14px/1.5 system-ui, sans-serif; background: var(--bg); color: var(--text); }
header { display: flex; align-items: baseline; gap: 1rem; padding: .8rem 1.2rem;
  background: var(--panel); border-bottom: 1px solid var(--line); }
header h1 { font-size: 1.05rem; margin: 0; letter-spacing: .02em; }
header h1 b { color: var(--accent); }
header .stats { color: var(--muted); font-size: .85rem; }
nav { display: flex; gap: .4rem; margin-left: auto; }
nav button { background: transparent; color: var(--muted); border: 1px solid transparent;
  padding: .25rem .7rem; border-radius: 999px; cursor: pointer; font: inherit; }
nav button.active { color: var(--text); border-color: var(--line); background: var(--bg); }
.layout { display: flex; min-height: calc(100vh - 53px); }
aside { width: 17rem; flex: none; border-right: 1px solid var(--line); background: var(--panel);
  overflow-y: auto; }
aside .item { padding: .55rem .9rem; border-bottom: 1px solid var(--line); cursor: pointer; }
aside .item:hover { background: var(--bg); }
aside .item.active { background: var(--bg); border-left: 3px solid var(--accent);
  padding-left: calc(.9rem - 3px); }
aside .item .t { font-weight: 600; }
aside .item .m { color: var(--muted); font-size: .78rem; margin-top: .15rem;
  display: flex; gap: .4rem; align-items: center; }
main { flex: 1; padding: 1.4rem 1.8rem; overflow-y: auto; max-width: 64rem; }
.pill { display: inline-block; padding: .05rem .5rem; border-radius: 999px; font-size: .72rem;
  font-weight: 700; letter-spacing: .03em; color: #fff; }
.band-clean { background: var(--clean); } .band-low { background: var(--low); }
.band-medium { background: var(--medium); } .band-high { background: var(--high); }
.v-CONFIRMED { background: var(--confirmed); } .v-RULED { background: var(--ruledout); }
.v-UNEXPECTED { background: var(--unexpected); }
h2.case-title { margin: 0 0 .2rem; font-size: 1.4rem; }
.subtle { color: var(--muted); }
.chips { display: flex; flex-wrap: wrap; gap: .35rem; margin: .5rem 0; }
.chip { background: var(--bg); border: 1px solid var(--line); border-radius: 6px;
  padding: .1rem .5rem; font-size: .78rem; color: var(--muted); }
.card { background: var(--panel); border: 1px solid var(--line); border-radius: 10px;
  padding: 1rem 1.1rem; margin: 1rem 0; }
.card h3 { margin: 0 0 .7rem; font-size: .95rem; text-transform: uppercase;
  letter-spacing: .05em; color: var(--muted); }
table { border-collapse: collapse; width: 100%; }
th, td { text-align: left; padding: .4rem .55rem; border-bottom: 1px solid var(--line);
  vertical-align: top; }
th { color: var(--muted); font-weight: 600; font-size: .8rem; }
code { background: var(--bg); border: 1px solid var(--line); border-radius: 4px;
  padding: 0 .25rem; font-size: .85em; }
.plan-phase { margin-bottom: .9rem; }
.plan-phase h4 { margin: 0 0 .35rem; font-size: .9rem; }
.step { display: flex; gap: .5rem; padding: .25rem 0; }
.step .box { color: var(--accent); }
.step.skip { color: var(--muted); text-decoration: line-through; }
.step .for { color: var(--muted); font-size: .78rem; text-decoration: none; }
.gap { color: var(--high); font-weight: 600; }
.matrix td .b { font-size: .78rem; }
.empty { color: var(--muted); font-style: italic; }
</style>
</head>
<body>
<header>
  <h1><b>responseloop</b> console</h1>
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
const bandClass = b => "pill band-" + b;
const verdictClass = v => "pill v-" + v.split(" ")[0];
let view = "cases", current = 0;

function setStats() {
  const s = DATA.summary;
  document.getElementById("stats").textContent =
    s.cases + " cases · " + s.techniques + " ATT&CK techniques · " +
    s.confirmed + " confirmed findings · " + s.campaigns + " campaign(s)";
}

function setNav() {
  const nav = document.getElementById("nav");
  nav.textContent = "";
  const tabs = [["cases", "Cases"], ["coverage", "Coverage"], ["campaigns", "Campaigns"]];
  tabs.forEach(([k, label]) => {
    const b = el("button", view === k ? "active" : "", label);
    b.onclick = () => { view = k; render(); };
    nav.appendChild(b);
  });
}

function renderSidebar() {
  const aside = document.getElementById("aside");
  aside.textContent = "";
  if (view !== "cases") { aside.style.display = "none"; return; }
  aside.style.display = "";
  DATA.cases.forEach((c, i) => {
    const item = el("div", "item" + (i === current ? " active" : ""));
    item.appendChild(el("div", "t", c.title));
    const m = el("div", "m");
    m.appendChild(el("span", bandClass(c.severity_band), c.severity_band));
    m.appendChild(el("span", null, c.techniques.join(", ")));
    item.appendChild(m);
    item.onclick = () => { current = i; render(); };
    aside.appendChild(item);
  });
}

function section(title, node) {
  const card = el("div", "card");
  card.appendChild(el("h3", null, title));
  card.appendChild(node);
  return card;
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

function renderCase() {
  const m = document.getElementById("main");
  m.textContent = "";
  const c = DATA.cases[current];

  m.appendChild(el("h2", "case-title", c.title));
  const head = el("div");
  head.appendChild(el("span", bandClass(c.severity_band),
    c.severity_band + " · " + c.severity_score));
  head.appendChild(document.createTextNode(" "));
  head.appendChild(el("span", "subtle", " scenario " + c.scenario));
  m.appendChild(head);
  const chips = el("div", "chips");
  c.techniques.forEach(t => chips.appendChild(el("span", "chip", t)));
  m.appendChild(chips);

  m.appendChild(section("Summary", el("p", null, c.summary)));

  m.appendChild(section("Findings", tableFrom(
    ["Finding", "Severity", "Expected", "Verdict"],
    c.findings.map(f => [f.title, f.severity, f.expect,
      el("span", verdictClass(f.verdict), f.verdict)]))));

  m.appendChild(section("Timeline", tableFrom(
    ["Time (UTC)", "Source", "Event"],
    c.timeline.map(o => [o.ts, o.source, o.summary]))));

  if (c.iocs.length) {
    m.appendChild(section("Indicators of compromise", tableFrom(
      ["Type", "Value", "Context"],
      c.iocs.map(i => { const code = el("code", null, i.value);
        return [i.type, code, i.context]; }))));
  }

  const plan = el("div");
  if (c.plan.gaps.length) {
    plan.appendChild(el("p", "gap",
      "Unaddressed confirmed findings: " + c.plan.gaps.join(", ")));
  }
  c.plan.phases.forEach(ph => {
    const box = el("div", "plan-phase");
    box.appendChild(el("h4", null, ph.heading));
    if (!ph.steps.length) { box.appendChild(el("div", "empty", "None documented.")); }
    ph.steps.forEach(s => {
      const row = el("div", "step" + (s.required ? "" : " skip"));
      row.appendChild(el("span", "box", s.required ? "☐" : "☒"));
      const txt = el("span", null, s.text);
      if (s.required && s.addresses.length) {
        txt.appendChild(el("span", "for", "  (addresses " + s.addresses.join(", ") + ")"));
      } else if (!s.required) {
        txt.appendChild(el("span", "for", "  — " + s.reason));
      }
      row.appendChild(txt);
      box.appendChild(row);
    });
    plan.appendChild(box);
  });
  m.appendChild(section("Response action plan", plan));
}

function renderCoverage() {
  const m = document.getElementById("main");
  m.textContent = "";
  m.appendChild(el("h2", "case-title", "ATT&CK coverage"));
  m.appendChild(el("p", "subtle",
    DATA.coverage.length + " techniques across " + DATA.summary.cases + " cases"));
  m.appendChild(section("Techniques", tableFrom(
    ["Technique", "Investigated by"],
    DATA.coverage.map(r => [el("code", null, r.technique), r.cases.join(", ")]))));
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
    const chips = el("div", "chips");
    c.techniques.forEach(t => chips.appendChild(el("span", "chip", t)));
    body.appendChild(chips);
    const piv = el("p", "subtle", "Shared pivots: " +
      c.pivots.map(p => p.type + " " + p.value).join(", "));
    body.appendChild(piv);
    body.appendChild(tableFrom(["Time (UTC)", "Case", "Event"],
      c.timeline.map(e => [e.ts, e.case, e.summary])));
    m.appendChild(section("Campaign " + c.index + " — " + c.case_ids.length + " linked", body));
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
