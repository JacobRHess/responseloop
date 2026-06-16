# Changelog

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
