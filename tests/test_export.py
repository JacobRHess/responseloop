"""Sigma export tests."""

from __future__ import annotations

import json

import yaml

from conftest import CASES_ROOT, REPO_ROOT
from responseloop.analyze import CaseResult, investigate
from responseloop.export import confirmed_iocs, sigma_rules, to_sigma, to_stix
from responseloop.models import load_case


def _result(name: str) -> CaseResult:
    return investigate(load_case(CASES_ROOT / name, repo_root=REPO_ROOT))


def test_persistence_exports_host_rule() -> None:
    docs = list(yaml.safe_load_all(to_sigma([_result("linux-persistence")])))
    assert len(docs) == 1
    rule = docs[0]
    assert rule["logsource"] == {"product": "linux", "category": "process_creation"}
    assert "/tmp/.sysupdate/payload.sh" in rule["detection"]["selection"]["CommandLine|contains"]
    assert "attack.t1053.003" in rule["tags"]
    assert rule["id"]


def test_export_is_deterministic() -> None:
    assert to_sigma([_result("linux-persistence")]) == to_sigma([_result("linux-persistence")])


def test_discovery_has_no_indicators() -> None:
    assert "No exportable indicators" in to_sigma([_result("linux-discovery")])


def test_exfil_exports_external_ip() -> None:
    rules = sigma_rules(_result("data-exfil"))
    assert rules[0]["logsource"] == {"product": "zeek"}
    assert rules[0]["detection"]["selection"]["dest_ip"] == ["203.0.113.9"]


def test_dns_exports_domain_rule_only() -> None:
    rules = sigma_rules(_result("dns-c2"))
    assert len(rules) == 1
    queries = rules[0]["detection"]["selection"]["query"]
    assert all("evil-beacon" in q for q in queries)


def test_confirmed_iocs_exclude_benign_and_unflagged() -> None:
    values = {ioc.value for ioc in confirmed_iocs(_result("linux-privesc"))}
    assert "/home/analyst/.cache/bash" in values
    assert "/usr/bin/sudo" not in values  # benign system suid binary, never exported


def test_lateral_is_behavioural_not_exported() -> None:
    # fan-out is a behavioural pattern, not an atomic IOC
    assert confirmed_iocs(_result("lateral-movement-ssh")) == ()


def test_stix_bundle_has_indicators() -> None:
    bundle = json.loads(to_stix([_result("linux-persistence"), _result("data-exfil")]))
    assert bundle["type"] == "bundle"
    assert bundle["id"].startswith("bundle--")
    assert all(obj["type"] == "indicator" for obj in bundle["objects"])
    patterns = [obj["pattern"] for obj in bundle["objects"]]
    assert any("/tmp/.sysupdate/payload.sh" in p for p in patterns)
    assert any("ipv4-addr:value = '203.0.113.9'" in p for p in patterns)


def test_stix_is_deterministic() -> None:
    results = [_result("dns-c2")]
    assert to_stix(results) == to_stix(results)


def test_stix_empty_when_no_iocs() -> None:
    bundle = json.loads(to_stix([_result("linux-discovery")]))
    assert bundle["objects"] == []
