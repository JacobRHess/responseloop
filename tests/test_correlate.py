"""Campaign correlation tests."""

from __future__ import annotations

from conftest import CASES_ROOT, REPO_ROOT
from responseloop.analyze import CaseResult, investigate
from responseloop.correlate import correlate, entities, render_campaigns
from responseloop.models import load_all_cases


def _all_results() -> list[CaseResult]:
    return [investigate(case) for case in load_all_cases(CASES_ROOT, repo_root=REPO_ROOT)]


def test_correlate_links_intrusion_into_one_campaign() -> None:
    campaigns = correlate(_all_results())
    assert len(campaigns) == 1
    members = set(campaigns[0].case_ids)
    expected = {
        "suricata-exploit",
        "data-exfil",
        "lateral-movement-ssh",
        "dns-c2",
        "linux-persistence",
        "linux-discovery",
        "linux-privesc",
    }
    assert expected <= members
    assert "benign-baseline" not in members  # a clean day is not part of the intrusion


def test_campaign_reports_shared_pivots() -> None:
    pivots = {p.value for p in correlate(_all_results())[0].pivots}
    assert "10.0.0.5" in pivots  # the compromised host that pivots internally
    assert "10.10.14.7" in pivots  # the attacker's SSH source
    assert "185.23.44.9" in pivots  # bridges the exploit to the host activity


def test_campaign_timeline_tracks_case_origin() -> None:
    campaign = correlate(_all_results())[0]
    assert len(campaign.timeline) > 0
    assert all(event.case_id in campaign.case_ids for event in campaign.timeline)


def test_render_campaigns_is_deterministic() -> None:
    results = _all_results()
    rendered = render_campaigns(correlate(results))
    assert "# Campaign 1" in rendered
    assert rendered == render_campaigns(correlate(results))


def test_entities_extract_ips_and_domains() -> None:
    by_id = {r.case.id: r for r in _all_results()}
    assert any(e.value == "203.0.113.9" for e in entities(by_id["data-exfil"]))
    assert any(e.type == "domain" for e in entities(by_id["dns-c2"]))


def test_render_empty_when_no_campaigns() -> None:
    # A single case in isolation cannot form a multi-case campaign.
    solo = [r for r in _all_results() if r.case.id == "benign-baseline"]
    assert "No multi-case campaigns" in render_campaigns(correlate(solo))
