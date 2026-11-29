# extscan

External attack-surface scanner. Give it addresses; it runs nmap, checks each
open service with the right tool, follows up what it finds, and writes a
report.

```bash
extscan quick 203.0.113.10              # one address, 25 common ports, minutes
extscan standard 203.0.113.0/27         # a range, ~1100 ports, every check
extscan aggressive targets.txt          # every address in a file, all 65535 ports
```

The report lands in `runs/<run-id>/report.md`. That is the whole interface for
most uses. Nothing needs configuring first.

## Quick start

```bash
git clone <this repo> && cd external-scanning
uv sync                                  # or skip uv: python3 -m extscan ...
uv run extscan doctor                    # which scanners are installed, how to get the rest
uv run extscan --dry-run quick 203.0.113.10    # print every command, send nothing
uv run extscan quick 203.0.113.10
```

### Targets

A target is any of these, and you can give several:

| You type | Meaning |
|---|---|
| `203.0.113.10` | one address |
| `203.0.113.0/27` | a range |
| `targets.txt` | a text file of addresses and ranges, one per line, `#` for comments |
| `scope.json` | a JSON scope file, for the extras below |

```bash
extscan standard 203.0.113.0/27 198.51.100.14 --exclude 203.0.113.5
```

Host names are not targets. Give the addresses.

### How hard to scan

| Command | TCP ports | Depth | Time |
|---|---|---|---|
| `quick` | 25 common ports | medium+ severity web checks | minutes |
| `standard` | ~1100 ports | every check | tens of minutes per host |
| `aggressive` | all 65535 | every check, deeper follow-up | hours on a wide range |

`aggressive` means wider and deeper, not riskier. Every profile is read-only:
no denial of service, no credential testing, no exploitation.

### Options you might want

| Option | Does |
|---|---|
| `--exclude 203.0.113.5` | never touch this address or range (repeatable) |
| `--tcp-ports all\|top\|quick\|22,80,8000-8100` | pick the TCP ports, whatever the profile |
| `--allow-private` | permit internal and loopback targets, refused by default as a likely typo |
| `--max-hosts N` | allow a scope of more than 1024 hosts |
| `--name "edge review"` | label for the run and the report title |
| `--policy file.json` | change rates, tools or the model; see `examples/policy.gentle.json` |
| `--dry-run` | print every command, send no packets |

`extscan <command> --help` lists the rest.

### Scope file (optional)

Only needed for things a list of addresses cannot say. Only `targets` is
required:

```jsonc
{
  "targets": ["203.0.113.0/27", "198.51.100.14"],
  "exclude": ["203.0.113.5"],
  "allow_hostnames": ["www.acme.example"],   // names extscan may send requests to
  "domains": ["acme.example"],               // enumerate subdomains and check DNS
  "engagement": "ACME perimeter Q4",         // report title
  "client": "ACME Corporation",
  "max_hosts": 256
}
```

`extscan standard scope.json` uses it. See `examples/scope.example.json`.

Whatever the targets came from, they are checked before a packet is sent: a
malformed range fails, internal address space is refused without
`--allow-private`, and a scope over `max_hosts` is refused. Then every request
is checked against the targets again, so a redirect or an API spec that
points somewhere else is reported, not followed.

### After the scan

```bash
extscan findings latest --severity medium    # what was found
extscan gaps latest                          # what did NOT get checked
extscan log latest                           # every action taken, in order
extscan resume latest                        # carry on an interrupted run
```

`latest` is the newest run; a run id works too.

## How it works

```
targets → discover (nmap TCP+UDP) → probe (per-service) → chase (follow-ups) → triage → report
                                          ↑_______________________|  bounded loop
```

The port-by-port part of an assessment is mechanical: run the right tool at
the right service, read the output, decide whether to dig further. extscan
automates that half and is explicit about where the other half begins. Every
report ends with a **manual review queue**: the things automation proved are
exposed but cannot judge, each with the question a person needs to answer.

## Why it is built this way

**Stages are separate, state is on disk.** Each stage reads and writes a run
directory, so you can stop after discovery, look at what is open, change the
policy, and carry on. That is how audit work actually goes. It also means a
dropped SSH session costs you nothing.

**Findings are separate from judgement.** A tool can establish that Swagger UI
is published. It cannot decide whether that is acceptable for this client.
extscan records both: the finding, and the question for the auditor.

**Follow-ups are first-class.** Discovery says port 443 is open. A probe says
there is an OpenAPI document. Neither answers *what does that expose*. "Leads"
close that gap: a swagger hit raises an `openapi` lead, chasing it parses the
spec and raises `api_endpoint` leads for operations documented as needing no
authentication, and chasing those confirms whether the spec reflects reality.
Bounded by depth so it terminates.

**Stdlib only.** No pip install on the jump box. SNMP is implemented directly
(BER over UDP), so `snmpwalk` is optional rather than required.

## Install

No runtime dependencies beyond Python 3.10+. `uv sync` is for the dev tools.

Optional model-assisted analysis needs one extra:

```bash
uv pip install 'extscan[llm]'       # direct Claude API
uv pip install 'extscan[bedrock]'   # AWS Bedrock
uv run extscan providers            # check what is reachable
```

Screenshots of web services for the report need headless Chromium:

```bash
uv sync --extra screenshots && uv run playwright install chromium
```

Without it the screenshot stage records a coverage gap and the report
describes web services in text only.

External tools: **nmap** (required), **nuclei** (required for web checks),
`sslscan`, `testssl.sh`, `subfinder`/`amass` (all optional —
each degrades to a recorded coverage gap rather than a failure).
`extscan doctor` prints install commands for what is missing.

Lint with `uv run ruff check .`. The formatter is configured but not
enforced; `pyproject.toml` explains why and how to turn it on.

UDP scanning needs root. Run unprivileged, extscan says up front that the run
is TCP only, prints the command to add UDP afterwards, and records a coverage
gap, because "no SNMP findings" and "SNMP was never checked" must never look
the same in a report:

```bash
sudo .venv/bin/extscan discover <run> --udp-only   # clears the gap once UDP has run
```

## Try it on the lab

The repo ships a lab: deliberately exposed services on `127.0.0.2`. It shows a
full run, report and coverage gaps without touching anything real.

```bash
uv run python -m tests.lab                # terminal 1, Ctrl-C to stop
uv run extscan run examples/lab/scope.json --policy examples/lab/policy.json   # terminal 2
uv run extscan gaps latest
```

About 8 minutes with nuclei. `docs/LAB.md` lists what each service should
produce.

## Stage by stage

The one-line commands run every stage. To stop between stages, look at what
is open and decide what to do next, run them yourself:

```bash
extscan init 203.0.113.0/27          # create the run, scan nothing (--profile to change depth)
extscan recon latest                 # subdomains and DNS checks (needs `domains` in a scope file)
extscan discover latest              # nmap TCP + UDP, in checkpointed batches
extscan services latest              # what is open
extscan probe latest                 # nuclei + per-service probes
extscan leads latest                 # what is worth a closer look
extscan chase latest --rounds 2      # resolve the follow-ups
extscan screenshot latest            # headless Chromium, every request scope-checked
extscan report latest                # report.md, report.json, report/ (Obsidian vault)
```

`extscan run TARGET... --profile aggressive` is the same as
`extscan aggressive TARGET...`.

A run started from addresses keeps its target list in
`runs/<run-id>/scope.json`. Edit it mid-run (to exclude a host, say) and the
next stage follows the edit.

## Audit log

Every run keeps `runs/<run-id>/audit.jsonl`: one timestamped line per action,
so you can say exactly what was sent, to whom, and when.

| Action | Recorded |
|---|---|
| `cli.invoke` | the command line, OS user, machine, working directory, extscan version |
| `run.create` | targets, excludes, profile, ports |
| `stage.start`, `stage.end` | each stage, its duration, whether it failed |
| `command` | every external command (nmap, nuclei, sslscan...): argv, exit code, duration |
| `http.request` | every HTTP request extscan sends: method, URL, status or error, redirect target |
| `tls.inspect`, `snmp.query`, `dns.query`, `dns.resolve` | every TLS, SNMP and DNS exchange, with the server asked |
| `browser.request`, `browser.blocked` | each request the screenshot browser made or was refused |
| `llm.request` | each model call: provider, model, how much was sent |
| `scope.refused` | every target extscan declined to touch, and why it came up |

```bash
extscan log latest                           # the whole timeline
extscan log latest --action http --grep 203.0.113.10
extscan log latest --action scope.refused
extscan --json log latest --tail 50
```

The log is append-only and covers later commands on the same run (`resume`,
`note`, `resolve`). Commands that only read a run are not logged. A dry run
is logged too, with its commands marked as not executed. Requests made inside
nmap, nuclei and sslscan are not itemised: the log has their full command
lines, and their own output is under `raw/`.

`commands.jsonl` holds the same external commands with their output paths.

## What it checks

| Stage | Covers |
|---|---|
| `discover` | nmap TCP (SYN when privileged, connect otherwise) + UDP, service/version detection, `default,safe,vuln` NSE categories, OS fingerprint |
| `discover` → dns | the host names nmap reported for each live in-scope address, checked one by one for dangling CNAME and MX records, with findings on that address. Names under no scope domain are listed in one info finding, so the reviewer can add the client's domains and get the zone checks. Skip with `dns.skip: ["host-names"]` |
| `probe` → `nuclei` | templated web checks across every discovered HTTP service at once |
| `probe` → `http_fingerprint` | root page, fingerprint and security headers, ~23 disclosure paths with soft-404 filtering |
| `probe` → `tls` | certificate detail, expiry, self-signing, which TLS versions are actually offered |
| `probe` → `snmp` | default/guessable community strings, read-only, built-in SNMP client |
| `probe` → `exposure` | databases, management interfaces and legacy services that should not face the internet |
| `probe` → `ssh` | banner and exposure review |
| `probe` → `iis` | IIS/ASP.NET: `trace.axd`/`elmah.axd`, WebDAV verbs, 8.3 short-name oracle, verbose error pages, version headers, default content |
| `probe` → `sslscan` | cipher-level TLS audit — RC4/3DES/export suites, CRIME, insecure renegotiation (needs `sslscan`) |
| `recon` → subdomains | certificate transparency + `subfinder`/`amass`, resolved and split into in-scope (scannable) and out-of-scope (reported, never touched) |
| `recon` → dns | per scope domain, built-in DNS client: zone transfer (AXFR) against each nameserver, NSEC zone walking (NSEC3 recognised, not cracked), and takeover candidates from dangling CNAME, MX and NS records and lame delegations. Report only. Tune or skip checks with the policy's `dns` section (`resolvers`, `skip`, bounds). `subzones: true` also transfers and walks each delegated sub-zone, up to `max_subzones` |
| `chase` → `openapi` | finds the spec, enumerates operations, flags those declaring no authentication (writes especially), notes out-of-scope servers |
| `chase` → `graphql` | introspection, schema size, whether mutations are exposed |
| `chase` → `api_endpoint` | confirms one documented-as-open **GET** really is open |
| `chase` → `secret_file` | credential-bearing files, with the values shown for review |
| `chase` → `git_exposure` | readable `.git` metadata |
| `chase` → `snmp_walk` | interface and address tables, to show what the exposure actually discloses |

`extscan probes` lists what is registered. Adding a service family means adding
one function to `extscan/probes.py` with a match predicate — the pipeline does
not change.

## When things go wrong

Reduced coverage must never look like a clean result — a scan that silently
checked half of what it claimed is worse than one that failed outright,
because somebody signs a report based on it. So every failure ends in one of
three places: retried and succeeded, recorded as a named coverage gap, or a
loud abort. Never a silent pass.

| Failure | What happens |
|---|---|
| **nmap times out or is killed** | Partial XML is salvaged — completed hosts are recovered from the truncated file instead of the whole batch being lost. The gap names which hosts went unscanned. `-oA` output means `nmap --resume` also works. |
| **Scope is large** | Discovery runs in batches of `nmap.chunk_size` hosts, each checkpointed. A timeout costs one batch; `extscan resume` skips what finished. |
| **nmap/nuclei/sslscan not installed** | Recorded as a coverage gap naming what was not checked, and the run continues. `doctor` tells you up front. |
| **nuclei or a probe fails** | A killed, timed-out or crashing tool is a coverage gap naming the services it did not finish, and those services stay unmarked so `extscan probe <run> --only <probe>` retries them. |
| **UDP needs root** | A TCP-only notice before discovery starts, plus a *serious* coverage gap, because "no SNMP findings" and "SNMP was never checked" must never look alike. |
| **Model endpoint is down** | Retried with jittered backoff, then a circuit breaker opens and stops trying. 100 leads against a dead endpoint cost ~6 HTTP attempts, not 200. Findings keep their deterministic evidence and get a human-review flag. |
| **Model returns garbage** | Not retried — it answered, just not usefully. Counted separately from an outage. |
| **A lead keeps failing** | Retried up to `max_lead_attempts` *across runs*, then abandoned with its error recorded, so one unreachable host cannot block the stage on every resume. |
| **Nearly everything fails** | The abort threshold decides the fault is local (egress, VPN, DNS), stops, and says so — rather than producing a report saying the client's estate is dark. |
| **Process killed** | All state is on disk after every step. `extscan resume <run>` continues. |

`extscan gaps <run>` lists them; the report carries them in the summary *and*
their own section, above the inventory.

## Model-assisted analysis (optional)

Off by default. Enable per-engagement in a policy file:

```jsonc
{"llm": {"enabled": true, "provider": "bedrock",
         "model": "anthropic.claude-opus-5-5",
         "aws_region": "eu-west-2", "effort": "medium"}}
```

`provider` is `anthropic` (direct API) or `bedrock`. Bedrock model IDs carry an
`anthropic.` prefix, accept cross-region (`us.anthropic.…`) and
inference-profile ARNs, and are granted **per model per region** — a wrong
region is the usual first failure, so `extscan providers` reports it.

Three rules the implementation holds to, because everything it would send a
model was written by the target:

1. **Input is hostile.** Evidence is fenced, labelled as data, and the
   delimiter is stripped from the content so it cannot forge its own
   terminator. The system prompt says injected instructions are themselves a
   finding and must not be followed.
2. **Output is a suggestion, never an action.** Commentary becomes a separate
   finding sourced to `llm-analysis`, pinned to `info` severity regardless of
   the model's opinion, marked tentative and flagged for review. It cannot
   decide what to scan, widen scope, or move an item up the remediation queue.
3. **Secrets do not leave the engagement.** Evidence is redacted before it
   is sent to the model. An exposed `.env` proves credentials are reachable;
   it is not something to upload to an API. This is the only redaction in
   extscan: reports keep evidence as captured.

A run with no model produces the same findings minus the commentary, and says
so. Nothing depends on it — which is what makes it safe to use.

## Safety properties

Deliberate, tested, and not configurable away:

- **Read-only.** GET, connect, query. No credential testing (nuclei's
  `default-login` and `creds-stuffing` templates are excluded), no SNMP SET, no
  writes to discovered services, no exploitation. Where impact cannot be
  established without going further, the finding says so and asks a human.
- **Targets re-checked per request.** Leads come from scanner output, HTTP
  redirects and OpenAPI `servers` blocks — all controlled by the target. A host
  that redirects to `169.254.169.254` gets refused, recorded as a finding, and
  not followed.
- **No shell.** Every command runs as an argv list. Target-derived strings
  never reach a shell.
- **Disruptive and leaky NSE scripts excluded by default.** The `dos` and
  `external` categories and `http-slowloris-check` do not run. `external`
  covers scripts such as `vulners` and `dns-blacklist`, which send target
  details to third-party services. This is the one item here a policy can
  change (`nmap.exclude_scripts`), for an engagement that permits it.
- **Destructive nuclei templates excluded** (`dos`, `intrusive`, `fuzz`,
  `brute-force`), and out-of-band detection is off by default — public
  interactsh relays would see client traffic.
- **No system proxy.** `http_proxy` in the operator's shell would route client
  traffic through a third party and make results reflect the proxy, not the
  target.
- **Secrets are shown, for a human to judge.** extscan is a human-in-the-loop
  tool. Evidence keeps the values it found (an `.env`'s keys and values,
  cookies, community strings), and pages holding them are screenshotted, so
  the reviewer can tell a live credential from an expired one or a
  placeholder. Reports are working documents: review and sanitise them
  before they go to the client or anywhere else.
- **DNS queries stay on the scope's domains.** `Scope.assert_dns_name` in
  `extscan/scope.py` gates every DNS query: the name must be a `domains` entry
  or sit under one. Zone transfers and NSEC walks go only to the zone's own
  nameservers, which for a sub-zone are the ones its parent's referral names.
  A CNAME, MX or NS target outside the zone is only checked for existence,
  with an A query through the resolver. extscan never contacts it, never
  sends it HTTP and never tries to claim it. Only opcode QUERY is sent.
- **A host's name never opens its zone.** The one exception to that gate is
  a host name nmap reported for an in-scope address. The resolver is asked
  for its A and MX records and nothing else, so the nameservers of the zone
  it belongs to are never looked up, asked for a transfer or walked.
- **Screenshots stay in scope.** The browser's every request, subresources and
  each redirect hop included, is scope-checked before it is sent. Off-scope
  requests are blocked and listed in the caption.
- **Full audit trail.** Every command and every request in `audit.jsonl`
  (see [Audit log](#audit-log)), with the commands summarised in the report so
  any finding can be reproduced.

## Reports

`report.md` for people, `report.json` for tooling. Structure:

1. **Scope** — what was scanned and what was excluded
2. **Summary** — counts by severity
3. **Manual review queue** — the handover from automation to auditor, ordered,
   each item naming the decision required
4. **Systemic issues** — anything on 3+ hosts, as one remediation task rather
   than forty findings
5. **Findings** — by severity, with evidence and reproduction
6. **Service inventory**
7. **Methodology and limitations** — stages run, coverage gaps, tool versions,
   command log

`report/` is the same run as an Obsidian vault, written as a pentest
narrative. Open the folder in Obsidian and start at `00 Summary.md`:

- **00 Summary** tells the story in the order the work happened: scope,
  discovery (with the nmap commands as run), each service
  family with screenshots and a fenced proof block per finding, the
  follow-ups, and what was not covered. The manual review queue and coverage
  gaps are flagged before the story starts.
- **hosts/** has one note per host: services, the checks run on each,
  screenshots, findings.
- **findings/** has one note per finding: evidence, proof, a command to
  reproduce it, remediation.
- **Manual review queue**, **Coverage gaps** and **Methodology** (with the
  full command log) are notes of their own.

Notes have YAML frontmatter (severity, host, port, tags) for Dataview, and
link with `[[wikilinks]]`. Scanner text is escaped, so a hostile page title
cannot embed notes or make Obsidian fetch a URL. Re-rendering replaces the
notes extscan wrote and leaves your own notes and `.obsidian/` alone.

Findings are marked `tentative` when derived from a version banner or a
specification rather than observed behaviour. Keep that distinction when
writing up: one over-claimed finding costs more credibility than ten correct
ones earn.

## Driving it with Claude

`.claude/skills/extscan/SKILL.md` is a skill for Claude Code covering the
workflow, where model judgement adds value over the tooling, and the limits
that hold regardless of how a request is phrased.

The agent-facing design: every read command takes `--json`, and
`extscan note` records a finding from the model's own analysis with
`--source claude-analysis` so a reviewer can tell reasoning from tool output.
Reading an OpenAPI spec and concluding that unauthenticated invoice deletion
matters more than an open health check is exactly the judgement worth having in
the loop — the branching logic is not frozen into the tool.

## Tests

```bash
uv run python -m unittest discover -s tests -t .   # ~500 tests, ~25s, no network
```

Fixture-driven, so no scanners are needed: captured nmap/sslscan XML and
nuclei JSONL for the parsers, a fake SNMP agent over a real UDP socket for the
wire format, and local HTTP targets (one deliberately exposed, one IIS-flavoured,
one correctly hardened) for the probe → chase → report path.

`tests/fuzz_failures.py` fuzzes the failure paths with Hypothesis. Fake
`nmap`, `nuclei` and `sslscan` binaries exit with random codes and signals,
hang, or write truncated, random or bit-flipped output. Each run is checked
for a crash, a failed tool with no coverage gap, or a failed tool marked as
having checked a service. Past counterexamples in `tests/fuzz_corpus.json`
replay first on every run. It is opt-in because it takes several minutes:

```bash
uv run python -m unittest tests.fuzz_failures -v
```

`tests/fixtures/lab-run/` is a complete lab run with real nmap and nuclei
output, for working on reporting without running scanners.
`bash scripts/cloud-setup.sh` provisions a fresh Linux box (a cloud session,
CI) with nmap, sslscan and pinned nuclei and templates.

To exercise the real scanners too, `uv run python -m tests.lab` starts nine
exposed services on `127.0.0.2` (HTTP, HTTPS, IIS, SSH, Redis, MySQL,
Elasticsearch, Docker API, SNMP) with a matching scope file and policy in
`examples/lab/`. See `docs/LAB.md`.

The suite deliberately covers the things that cause false positives in client
reports — soft-404 filtering, OpenAPI base-path joining,
scope refusal of hostile redirects, SHA-1 signature detection — and the
failure paths: truncated-scan salvage, checkpoint resume, circuit breaking, and
a dead model endpoint costing bounded work. Tests pass with and without the
optional `anthropic` extra installed.

## Further work

`docs/ROADMAP.md` has a prioritised list of what else is worth adding, with
the catch for each. The top of it: virtual-host enumeration and run-to-run
diffing.

## Legal

Only scan systems you own or have permission to test. Scanning anything else
is illegal in most jurisdictions.
