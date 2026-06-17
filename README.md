# responseloop

CI-validated DFIR. responseloop takes the wreckage left behind by an emulated
attack, runs a forensic investigation over the captured artifacts, and proves in
CI that the investigation recovers the attacker's footprint.

It is the investigate-and-respond counterpart to
[purpleloop](https://github.com/JacobRHess/purpleloop): purpleloop emulates a
technique and confirms a detection fires; responseloop reconstructs what
happened from the host artifacts and produces an incident report. Same loop,
different end of the kill chain.

```
emulate (purpleloop)  ->  detect (purpleloop)  ->  investigate + respond (responseloop)
```

## The loop

For each case, responseloop:

1. reads the evidence artifacts captured from the victim (shell history, auth
   log, crontab, setuid inventory, ...),
2. runs a typed forensic analyzer over each one to extract observations,
3. merges those into a single incident timeline and recovers indicators of
   compromise,
4. checks every declared finding against expectation (`present` or `absent`), and
5. renders a deterministic incident report.

CI replays the committed evidence through the analyzers and fails the build if
any finding does not match expectation. The investigation is regression-tested
the same way a detection rule is.

## Evidence is treated as hostile

Every artifact is attacker-controlled input. Analyzers parse defensively, never
execute artifact content, never interpolate it into a shell, and read with a
size ceiling and lenient decoding so a single malformed byte cannot abort an
investigation. Case manifests validate every referenced path stays inside the
repository.

## Usage

```bash
uv venv && uv pip install -e ".[dev]"

responseloop list                              # list investigation cases
responseloop investigate                       # run every case, exit non-zero on a surprise
responseloop investigate --case linux-privesc  # one case
responseloop report --case linux-privesc --format html --out report.html
responseloop respond                           # finding-conditioned IR action plans, exit non-zero on an unremediated finding
responseloop export --case linux-persistence   # confirmed indicators as Sigma rules
responseloop export --format stix               # ... or as a STIX 2.1 bundle
responseloop correlate                         # link cases into intrusion campaigns
responseloop coverage --html index.html        # ATT&CK coverage dashboard + report index
responseloop console --out console.html        # one self-contained HTML console for the whole suite
responseloop supertimeline --case linux-persistence  # Plaso super-timeline (needs Docker)
responseloop memory --image mem.raw            # process list from a memory image (needs Volatility 3)
```

## Super-timeline (Plaso)

The built-in timeline is a focused, deterministic reconstruction from the
analyzers. For a full forensic super-timeline, `supertimeline` runs the
industry-standard [Plaso](https://github.com/log2timeline/plaso) engine
(`log2timeline` + `psort`) over a case's evidence in the official Plaso
container and parses its JSON-line output. A dedicated CI job runs Plaso against
committed evidence on every change, so the integration is exercised by the real
engine — the same "replay through a real engine in CI" guarantee as the rest of
the suite.

## Memory forensics (Volatility 3)

`memory` runs [Volatility 3](https://github.com/volatilityfoundation/volatility3)
over a memory image to list processes (and other plugins). Memory images are too
large to commit, so — like `acquire` — the command building and JSON parsing are
unit tested while the live run is documented. Volatility is invoked as the
external `vol` CLI (not a Python import), so install it however you like (e.g.
`pipx install volatility3`) and point `memory` at an acquired image:

```bash
responseloop memory --image /path/to/mem.raw --plugin windows.pslist
```

## Correlating an intrusion

Each case is investigated alone, but real intrusions span several. `correlate`
links cases that share a network pivot (an attacker or victim IP, a C2 domain)
into campaigns and merges their events into one timeline, so the suite reads as
one story instead of ten unrelated incidents. The link is evidence-driven: it
exists only when two cases genuinely share an observed indicator, so the benign
baseline and self-contained cases stay separate.

## Responding: a finding-conditioned action plan

`investigate` says what happened; `respond` says what to do about it. Every case
carries containment / eradication / recovery / lessons steps, and a step can name
the finding(s) it remediates (`for: [<finding id>]`). `respond` then builds an
action plan driven by what the case actually confirmed: a step tied to a
confirmed finding is required, a step tied only to ruled-out findings is dropped
as not applicable, and a confirmed finding that no step remediates is a coverage
gap that exits non-zero. The CI loop runs `respond` over every case, so a new
finding added without a matching response step fails the build — the same "fails
on a surprise" guarantee the rest of the loop holds, now applied to the response.

## Closing the loop: indicator export

`export` turns the indicators a case *confirms* into Sigma rules, so an
investigation feeds detection content back into the pipeline. Only findings the
case marks `ioc: true` contribute, so the output is curated indicators (a payload
path, an exfiltration address, C2 domains) rather than every artifact touched.
The emitted `product: linux` / `product: zeek` logsources line up with
purpleloop's Sigma-to-SPL pipeline, so the rules convert directly. The same
indicators also export as a STIX 2.1 bundle (`--format stix`) for threat-intel
platforms. Behavioural patterns like SSH fan-out stay as purpleloop detections,
not atomic IOCs.

## Browsing the suite: the HTML console

`console` renders the whole suite into one self-contained HTML file — no server,
no runtime dependencies, opens straight from `file://`. A sidebar lists every
case with its severity band and ATT&CK ids; selecting one shows its summary,
findings (colour-coded CONFIRMED / RULED OUT / UNEXPECTED), timeline, recovered
IOCs and the finding-conditioned response action plan, with separate views for
the ATT&CK coverage matrix and the correlated campaigns. Every case, plan,
coverage entry and campaign is embedded as JSON and rendered client-side via
`textContent`, so a hostile string in a fixture is shown, never executed. The
CI loop publishes the console alongside the per-case reports.

## Coupling to purpleloop

Cases ship with small, sanitized evidence fixtures so the repository is
self-contained and CI needs nothing external. To regenerate evidence from a live
purpleloop victim:

```bash
responseloop acquire --case linux-persistence --container pl-victim
```

`acquire` copies each artifact named by the case's `source` paths out of the
running container so it can be sanitized and committed as a fixture.

## Cases

| Case | ATT&CK | Investigates |
| --- | --- | --- |
| `linux-discovery` | T1087.001 | local account enumeration over SSH |
| `linux-persistence` | T1053.003 | cron persistence installed over SSH |
| `linux-privesc` | T1548.001 | setuid shell dropped in a user cache directory |
| `data-collection` | T1560.001 | data staged in a hidden archive for exfiltration |
| `linux-defense-evasion` | T1070.002 | log clearing, detected by the records that no longer survive |
| `data-exfil` | T1048.003 | bulk outbound transfer reconstructed from Zeek conn logs |
| `lateral-movement-ssh` | T1021.004 | SSH fan-out to multiple internal hosts |
| `dns-c2` | T1071.004 | DNS beaconing in long, unique subdomain queries |
| `suricata-exploit` | T1190 | inbound exploit attempt flagged by Suricata |
| `benign-baseline` | T1087.001 | a clean day: confirms normal activity, raises no malicious finding |
| `linux-persistence-systemd` | T1543.002 | rogue systemd service running an implant from /dev/shm |
| `ssh-key-persistence` | T1098.004 | attacker key appended to authorized_keys |
| `ld-preload-hijack` | T1574.006 | malicious library registered in /etc/ld.so.preload |
| `at-job-persistence` | T1053.002 | one-shot at-job queued to run a payload |

The last two go beyond purpleloop's emulated scenarios — responseloop
investigates techniques even when no upstream emulation exists.

## Roadmap

- **P2** — Plaso super-timeline as a real engine in the CI validate job.
- **P3** — Volatility3 memory forensics over a regenerated victim image.
- **P4** — IOC export (STIX / Sigma) back into the detection portfolio.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the component layout.
