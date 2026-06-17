# Changelog

## 0.13.0 (unreleased)

Volatility 3 memory forensics (P14).

- New `memory` command runs Volatility 3 over a memory image (e.g.
  `windows.pslist`) and parses the JSON output into typed process entries.
- Volatility is invoked as the external `vol` CLI (not a Python import), so it
  is not a dependency; like `acquire`, command building and parsing are unit
  tested while the live run (which needs a memory image) is documented.

## 0.12.0 (unreleased)

Plaso super-timeline engine (P13).

- New `supertimeline` command runs Plaso (log2timeline + psort) over a case's
  evidence in the official container and parses the JSON-line super-timeline.
- A dedicated CI job runs the real Plaso engine against committed evidence on
  every change. Command building and psort parsing are unit tested offline; the
  shared runner now captures stdout.

## 0.11.0 (unreleased)

Incident severity scoring (P12).

- Each case now carries a weighted severity score over its confirmed malicious
  findings and a triage band (clean / low / medium / high), surfaced in
  `investigate` (text + JSON) and the incident report header.

## 0.10.0 (unreleased)

More persistence/execution vectors (P11).

- New `ld_preload` and `at_jobs` analyzers.
- New cases `ld-preload-hijack` (T1574.006) and `at-job-persistence`
  (T1053.002).

14 cases / 12 analyzers / 13 ATT&CK techniques.

## 0.9.0 (unreleased)

Coverage beyond purpleloop (P10).

- New `systemd_unit` and `ssh_authorized_keys` analyzers.
- New cases `linux-persistence-systemd` (T1543.002) and `ssh-key-persistence`
  (T1098.004) — persistence techniques outside purpleloop's emulated set, showing
  responseloop investigates regardless of upstream emulation.

12 cases / 10 analyzers / 11 ATT&CK techniques.

## 0.8.0 (unreleased)

STIX 2.1 indicator export (P9).

- `export --format stix` renders the same confirmed indicators as a STIX 2.1
  bundle (deterministic ids via uuid5, fixed timestamps), with ATT&CK techniques
  as external references. Patterns map ip/domain/host indicators to
  `ipv4-addr` / `domain-name` / `process:command_line`.

## 0.7.0 (unreleased)

ATT&CK coverage dashboard (P8).

- New `coverage` command emits a MITRE ATT&CK Navigator layer (which techniques
  the suite investigates) and an HTML index linking every per-case report.
- CI now publishes the dashboard (`index.html`, `coverage.json`, `campaigns.md`)
  alongside the incident reports.

## 0.6.0 (unreleased)

Campaign correlation (P7).

- New `correlate` command links cases that share a network pivot (attacker or
  victim IP, C2 domain) into intrusion campaigns, with a merged cross-case
  timeline that tracks each event's case of origin.
- Correlation is evidence-driven: across the shipped suite, seven investigations
  collapse into a single intrusion while the benign baseline and self-contained
  cases stay separate.
- Factored the timeline sort key and timestamp formatter into `timeline.py`
  (shared by report and correlate).

## 0.5.0 (unreleased)

Complete purpleloop scenario parity (P6).

- New `suricata_eve` analyzer parses Suricata eve.json alerts.
- New `suricata-exploit` case (T1190) investigates an inbound exploit attempt.
- New `benign-baseline` case: confirms normal activity is seen while raising no
  malicious finding — the false-positive baseline for the suite.

responseloop now investigates all 10 purpleloop scenarios (9 attacks + benign):
10 cases, 8 analyzers, 9 ATT&CK techniques.

## 0.4.1 (unreleased)

Hardening and cleanup from a correctness/security/quality audit.

- Fix a ReDoS in the auth.log sudo parser: a colon-bearing line without
  `COMMAND=` no longer drives quadratic backtracking (gated on a substring
  check first).
- Reject non-finite JSON (`NaN`/`Infinity`) in Zeek evidence and coerce numbers
  through `as_number`, so a hostile log can neither break deterministic timeline
  ordering nor crash report rendering.
- Cap per-line length (`MAX_LINE_CHARS`) so a single huge line cannot amplify
  parsing cost.
- Reject empty-string matchers (`contains: ""`) that would silently always match.
- Accept string-typed `dest_port` in Zeek conn logs.
- Hoist the shared `PATH_TOKEN` regex and `as_number` helper into `base.py`
  (were duplicated); fix the stale `IOC.type` comment.

## 0.4.0 (unreleased)

Indicator export — close the loop back to detection (P4).

- New `export` command renders confirmed indicators as Sigma rules.
- Findings opt in with `ioc: true`; only confirmed `present` findings so flagged
  contribute, keeping the output curated (payload paths, exfil address, C2
  domains) rather than every observed artifact.
- Emitted `product: linux` / `product: zeek` logsources match purpleloop's
  Sigma-to-SPL pipeline. Deterministic rule ids via uuid5.

## 0.3.0 (unreleased)

Network-forensic coverage (P3).

- New `zeek_conn` and `zeek_dns` analyzers that parse Zeek JSON logs and emit
  aggregated observations: bulk outbound transfer, SSH lateral fan-out, and DNS
  beaconing.
- Three network cases coupled to purpleloop scenarios: `data-exfil` (T1048.003),
  `lateral-movement-ssh` (T1021.004), and `dns-c2` (T1071.004).
- Shared `read_json_lines` reader for newline-delimited JSON evidence.

Now 8 cases across 8 ATT&CK techniques, host and network.

## 0.2.0 (unreleased)

Broaden host-forensic coverage (P2).

- New `file_listing` analyzer for spotting staged data (large archives in
  working directories).
- Three more cases coupled to purpleloop scenarios: `linux-discovery`
  (T1087.001), `data-collection` (T1560.001), and `linux-defense-evasion`
  (T1070.002). The defense-evasion case detects tampering by the SSH login
  records that no longer survive in a cleared log.
- Parametrized test that runs every shipped case through the loop.

## 0.1.0

Initial release: the investigate-and-respond loop (P1).

- Case manifest format with defensive validation and path containment.
- Forensic analyzers for `auth.log`, `.bash_history`, user crontab, and setuid
  inventories, each treating evidence as hostile input.
- Investigation loop that judges findings against `present` / `absent`
  expectation, builds a deterministic incident timeline, and recovers IOCs.
- Deterministic Markdown and HTML incident reports.
- `acquire` command to pull evidence from a live purpleloop victim container.
- Two cases: `linux-persistence` (T1053.003) and `linux-privesc` (T1548.001).
- CI: ruff, mypy strict, bandit, pip-audit, pytest (80% gate), zizmor, gitleaks;
  a loop job that replays every case's evidence and fails on an unexpected finding.
