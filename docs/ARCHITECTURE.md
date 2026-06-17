# Architecture

responseloop is a small pipeline: load a case, run analyzers over its evidence,
judge findings, and render a report. Every stage is pure and deterministic so
the whole investigation can be golden-tested.

```
case.yaml + evidence/  ->  models.load_case  ->  analyze.investigate  ->  report.render_*
                                                      |
                                           analyzers/ (one per artifact type)
                                                      |
                                              timeline.build_timeline
```

## Components

| Module | Responsibility |
| --- | --- |
| `models.py` | Load and fully validate a `case.yaml`; reject paths that escape the repo. |
| `analyzers/base.py` | `Observation`, `IOC`, the `Analyzer` protocol, and a size-bounded reader. |
| `analyzers/*.py` | One analyzer per artifact type: `at_jobs`, `auth_log`, `bash_history`, `crontab`, `file_listing`, `ld_preload`, `ssh_authorized_keys`, `suid`, `suricata_eve`, `systemd_unit`, `zeek_conn`, `zeek_dns`. |
| `analyze.py` | Run analyzers, judge findings against expectation, dedupe IOCs. |
| `timeline.py` | Merge observations into a deterministically ordered incident timeline. |
| `report.py` | Render a Markdown or HTML incident report (no wall-clock, fully deterministic). |
| `export.py` | Turn confirmed, `ioc`-flagged indicators into deterministic Sigma rules or a STIX 2.1 bundle. |
| `correlate.py` | Link cases that share a network pivot into intrusion campaigns. |
| `coverage.py` | ATT&CK Navigator layer and an HTML index linking every case report. |
| `plaso.py` | Run the Plaso super-timeline engine (log2timeline + psort) and parse its output. |
| `volatility.py` | Run the Volatility 3 `vol` CLI over a memory image and parse its JSON. |
| `acquire.py` | Copy evidence out of a live purpleloop victim container (the coupling seam). |
| `cli.py` | `list` / `investigate` / `report` / `export` / `correlate` / `coverage` / `supertimeline` / `memory` / `acquire`. |

## Case format

```yaml
id: linux-persistence          # must match the directory name
title: Linux cron persistence
evidence_year: 2026            # anchors syslog lines, which carry no year
summary: >- ...
attack:
  scenario: linux-persistence  # the purpleloop scenario this responds to
  techniques: [T1053.003]
evidence:
  - name: crontab
    analyzer: crontab          # must be a known analyzer
    path: evidence/crontab_analyst.txt
    source: /var/spool/cron/crontabs/analyst   # where it lived on the victim
findings:
  - id: cron-payload-entry
    title: Malicious cron entry installed
    analyzer: crontab          # optional: restrict to one analyzer's observations
    expect: present            # present | absent
    severity: high
    ioc: true                  # optional: this finding's match yields an exportable indicator
    match:                     # at least one of contains / equals / kind
      kind: cron_entry
      field: command
      contains: /tmp/.sysupdate/payload.sh
response:
  containment: [...]
  eradication: [...]
  recovery: [...]
  lessons: [...]
```

## Adding an analyzer

1. Add `analyzers/<type>.py` with a class exposing `name` and
   `analyze(artifact, evidence_name, ctx) -> list[Observation]`.
2. Register it in `analyzers/__init__.py`.
3. Reference it from a case's `evidence[].analyzer`.

Analyzers must stay pure (no network, no subprocess) and treat input as hostile.
Aggregating analyzers (the Zeek ones) compute a pattern across many records and
emit a single synthetic observation (`bulk_outbound`, `ssh_fanout`, `dns_beacon`)
so the finding matcher stays a simple presence check rather than an aggregation.

## Why findings, not just parsing

A finding is an assertion about the investigation: "the cron payload should be
recoverable from this evidence." Running it in CI turns the investigation into a
regression test, so a future change to a parser that silently stops recovering
the payload fails the build instead of going unnoticed.
