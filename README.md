# extscan

extscan assesses hosts that face the internet. It is not a port scanner. A
port scanner tells you that port 8080 is open. extscan tells you that the
service on port 8080 publishes an API specification, that five of the nine
operations in it need no login, and that one of them returned the user list
when extscan asked for it. It then tells you what a person still has to decide
before the report goes out.

A run does four things.

1. **It scans.** nmap finds the open TCP and UDP ports on each target and
   identifies the service behind each port.
2. **It examines each service.** extscan picks the checks that fit the
   service. A web server gets nuclei templates and a search for exposed files.
   A TLS port gets a certificate and cipher review. An SNMP port gets a check
   for default community strings. A database port gets flagged as exposed.
3. **It follows up what it found.** A finding that raises a question becomes
   a lead, and extscan chases the lead with a further test. An AI model can
   take part in this step. It reads what the checks returned, picks out what
   matters, chooses what to chase next, and records its own findings.
4. **It writes a report for a person.** The report gives the evidence for each
   finding and a way to reproduce it. It starts with a manual review queue,
   which lists the decisions that only a person can make. It also lists every
   check that did not run, so a missing finding is never mistaken for a clean
   result.

```bash
extscan quick 203.0.113.10              # one address, 25 common ports
extscan standard 203.0.113.0/27         # a range, about 1100 ports
extscan aggressive scope.txt            # every address in a file, all 65535 ports
```

extscan writes the report to `runs/<run-id>/report.md`. You do not need to
configure anything first.

## What a run finds

This example comes from the lab in this repository, which runs nine exposed
services on one address. `tests/fixtures/lab-run/` holds the full run.

nmap reported nine open ports. One of them was an HTTP server on port 8080. A
port scan stops there. extscan continued.

1. The `http_fingerprint` probe requested about 23 paths that often disclose
   information. It found `/swagger.json`, `/.env`, `/graphql` and `/metrics`.
2. The Swagger hit raised an `openapi` lead. Chasing it parsed the
   specification. The API has nine operations. Five declare no
   authentication, and two of those five modify data.
3. Each open read operation raised an `api_endpoint` lead. Chasing those sent
   one GET to each. `/api/admin/users` answered without a login.
4. extscan did not call the two write operations, because a write changes the
   client's data. It put them in the manual review queue with the question an
   auditor must answer.
5. The `.env` file raised a `secret_file` lead. Chasing it confirmed that the
   file holds credentials. That became the first item in the queue.

The same run found a Docker API, Redis, Elasticsearch and MySQL open to the
network, two IIS diagnostic handlers, and SNMP that answers to a default
community string. The report had 168 findings, which extscan grouped into 97
distinct issues. It put 42 items in the manual review queue. It recorded one
coverage gap.

A lead is how extscan gets from "this port is open" to "this is what the port
exposes". Chasing a lead can raise more leads, up to a depth limit.

## Where AI takes part

The scanning and the tests are fixed code. They produce the same result on
every run. AI adds judgement on top of that result, in two ways.

**Claude Code drives the run.** `.claude/skills/extscan/SKILL.md` is a skill
for Claude Code. With it, Claude runs the stages one at a time and reads the
results between them. Every command that reads a run takes `--json` for this
purpose. Claude does the work that a fixed check cannot do.

- It reads the list of open services and tells you the important ones before
  the report exists, such as a database open to the internet.
- It reads the leads and chooses which ones to chase.
- It reads the artefacts extscan saved, such as an API specification. The
  tool counts the operations. Claude can tell that an unauthenticated
  `DELETE /invoices/{id}` on a billing API matters and that `GET /health`
  does not.
- It connects findings across hosts. One expired certificate on six hosts is
  one problem. An internal address range that appears in both an SNMP walk and
  a metrics page is a finding.
- It records each conclusion with `extscan note`. The finding carries the
  source `claude-analysis`, so a reviewer can tell the model's reasoning from
  tool output.

**A model reviews API specifications during the run.** This runs without
Claude Code and is off by default. When you enable it, the `chase` stage sends
each exposed OpenAPI specification to a model. The model's commentary becomes
a separate finding with the source `llm-analysis`. Enable it in a policy file.

```jsonc
{"llm": {"enabled": true, "provider": "bedrock",
         "model": "anthropic.claude-opus-5-5",
         "aws_region": "eu-west-2", "effort": "medium"}}
```

`provider` is `anthropic` for the Claude API, or `bedrock`. Bedrock model IDs
start with `anthropic.`. Bedrock also accepts cross-region IDs such as
`us.anthropic.claude-opus-5-5` and inference-profile ARNs. AWS grants access
per model and per region. A wrong region is the usual first failure, and
`extscan providers` reports it.

### Limits on the AI

The target wrote everything a model reads during a run. A page title or an
API description can contain text that tries to instruct the model. extscan
therefore limits what a model can do.

- **A model cannot add a target.** extscan checks every request against the
  targets, whoever asked for it. A host that a specification or a redirect
  names is reported and never contacted.
- **A model cannot write to a service.** extscan has no command that sends a
  POST, PUT or DELETE to a discovered API, tests a password or exploits a
  flaw.
- **extscan treats the model's input as hostile.** It fences the evidence and
  labels it as data. It strips the fence delimiter from the content, so the
  content cannot close the fence. The system prompt says that an injected
  instruction is a finding and the model must not follow it.
- **The model's output is a suggestion.** extscan sets the severity of an
  `llm-analysis` finding to `info` whatever the model says, marks the finding
  tentative and flags it for review. The model cannot reorder the remediation
  queue.
- **Secrets stay on your machine.** extscan redacts evidence before it sends
  it to the model. This is the only redaction in extscan. Reports keep the
  evidence as captured.

A run without AI finds the same exposures and writes the same report, without
the commentary. The report says which analyses did not happen.

## The stages

extscan runs these stages in order.

1. `recon` enumerates subdomains and checks DNS. It runs only when the scope
   file has a `domain:` line.
2. `discover` runs nmap over TCP and UDP.
3. `probe` runs the checks that match each open service.
4. `chase` resolves the leads that the probes raised.
5. `screenshot` captures each web service.
6. `report` triages the findings and writes the report.

## Quick start

```bash
git clone <this repo> && cd external-scanning
uv sync
uv run extscan doctor
uv run extscan --dry-run quick 203.0.113.10
uv run extscan quick 203.0.113.10
```

`extscan doctor` lists the scanners that are installed and prints install
commands for the missing ones. `--dry-run` prints every command and sends
nothing. Without uv, run `python3 -m extscan` in place of `uv run extscan`.

### Targets

A target is one of the three things below. You can give several in one command.

| You type | Meaning |
|---|---|
| `203.0.113.10` | One address. |
| `203.0.113.0/27` | A range of addresses. |
| `scope.txt` | A scope file, which is a text file with one address or range per line. |

```bash
extscan standard 203.0.113.0/27 198.51.100.14 --exclude 203.0.113.5
```

extscan does not accept host names as targets. Give the addresses. A scope
file can hold more than addresses, and the section "Scope file" below
describes it.

### Profiles

The command you choose sets the profile.

| Command | TCP ports | Checks | Time |
|---|---|---|---|
| `quick` | 25 common ports | Web checks of medium severity and above. | Minutes. |
| `standard` | About 1100 ports | Every check. | Tens of minutes per host. |
| `aggressive` | All 65535 ports | Every check, with one more level of leads. | Hours on a wide range. |

`aggressive` scans more ports and follows leads further. It carries no more
risk for the target than `standard`. Every profile is read-only. No profile
runs denial-of-service checks, tests credentials or exploits anything.

### Options

| Option | Effect |
|---|---|
| `--exclude 203.0.113.5` | extscan never touches this address or range. You can repeat the option. |
| `--tcp-ports all\|top\|quick\|22,80,8000-8100` | Sets the TCP ports and overrides the profile's list. |
| `--allow-private` | Permits internal and loopback targets. extscan refuses them by default because they are usually a typo. |
| `--max-hosts N` | Permits a target list of more than 1024 hosts. |
| `--name "edge review"` | Sets the label for the run and the report title. |
| `--policy file.json` | Changes rates, tools or the model. `examples/policy.gentle.json` is an example. |
| `--dry-run` | Prints every command and sends no packets. |

`extscan <command> --help` lists the remaining options.

### Scope file

A scope file is a text file. Each bare line is a target. You can add settings
as `key: value` lines. `#` starts a comment.

```text
# ACME perimeter
name: ACME perimeter Q4

203.0.113.0/27
198.51.100.14

exclude: 203.0.113.5
hostname: www.acme.example
domain: acme.example
```

```bash
extscan standard scope.txt
```

Every setting is optional.

| Setting | Effect |
|---|---|
| `name:` | Sets the label for the run and the report title. |
| `client:` | Adds the client's name to the report. |
| `exclude:` | extscan never touches this address or range. |
| `hostname:` | Names a host extscan may send requests to. Its address must be a target. |
| `domain:` | Names a domain to enumerate subdomains of and check in DNS. |
| `max-hosts:` | Permits a target list of up to this many hosts. The default is 1024. |
| `allow-private: yes` | Permits internal and loopback targets. |

You can repeat `exclude:`, `hostname:` and `domain:`, or put several values on
one line. `examples/scope.example.txt` is a fuller example.

extscan checks the targets before it sends a packet. It rejects a malformed
range. It refuses internal addresses unless you pass `--allow-private`. It
refuses a target list larger than `max-hosts`. During the run it checks every
request against the targets again. If a redirect or an API specification
points at another host, extscan reports that host and does not contact it.

### After the scan

```bash
extscan findings latest --severity medium    # the findings
extscan gaps latest                          # the checks that did not run
extscan log latest                           # every action, in order
extscan resume latest                        # continue an interrupted run
```

`latest` is the newest run. A run id works in its place.

## Design

**Each stage saves its state to disk.** A stage reads and writes a run
directory. You can stop after `discover`, look at the open ports, change the
policy and continue. A dropped SSH session loses nothing.

**extscan records findings and leaves the judgement to you.** A tool can
establish that Swagger UI is published. It cannot decide whether the client
accepts that. extscan records the finding and the question for the auditor.

**The runtime uses only the Python standard library.** You install no
packages on the machine you scan from. extscan implements SNMP itself, so
`snmpwalk` is optional.

## Install

extscan needs Python 3.10 or later and has no runtime dependencies. `uv sync`
installs the development tools.

Model-assisted analysis is optional and needs one extra package.

```bash
uv pip install 'extscan[llm]'       # the Claude API
uv pip install 'extscan[bedrock]'   # AWS Bedrock
uv run extscan providers            # shows which providers are reachable
```

Screenshots of web services need headless Chromium.

```bash
uv sync --extra screenshots && uv run playwright install chromium
```

Without Chromium, the `screenshot` stage records a coverage gap and the
report describes web services in text.

extscan needs nmap. It needs nuclei for the web checks. `sslscan`,
`testssl.sh`, `subfinder` and `amass` are optional. When an optional tool is
missing, extscan records a coverage gap and continues.

Lint with `uv run ruff check .`. The formatter is configured and not enforced.
`pyproject.toml` explains why.

UDP scanning needs root. When you run extscan without root, it scans TCP
only. It says so before `discover` starts, prints the command that adds UDP,
and records a coverage gap. The gap stops a reader from taking "SNMP was
never checked" for "no SNMP findings". This command runs the UDP scan and
clears the gap.

```bash
sudo .venv/bin/extscan discover <run> --udp-only
```

## The lab

The repository includes a lab. It starts nine deliberately exposed services on
`127.0.0.2`. Use it to see a full run, a report and coverage gaps without
scanning a real host.

```bash
uv run python -m tests.lab                # terminal 1, Ctrl-C stops it
uv run extscan run examples/lab/scope.txt --policy examples/lab/policy.json   # terminal 2
uv run extscan gaps latest
```

A lab run takes about 8 minutes with nuclei. `docs/LAB.md` lists the findings
each service should produce.

## Running one stage at a time

`quick`, `standard` and `aggressive` run every stage. To inspect the results
between stages, run the stages yourself.

```bash
extscan init 203.0.113.0/27          # creates the run and scans nothing
extscan recon latest                 # subdomains and DNS checks
extscan discover latest              # nmap over TCP and UDP
extscan services latest              # lists the open services
extscan probe latest                 # nuclei and the per-service probes
extscan leads latest                 # lists the open leads
extscan chase latest --rounds 2      # resolves the leads
extscan screenshot latest            # captures each web service
extscan report latest                # writes report.md, report.json and report/
```

`extscan init` takes `--profile`. `extscan run TARGET... --profile aggressive`
does the same as `extscan aggressive TARGET...`.

When you start a run from addresses, extscan saves the targets to
`runs/<run-id>/scope.txt`. You can edit that file during the run, for example
to exclude a host. The next stage reads the edited file.

## Audit log

Every run has an audit log at `runs/<run-id>/audit.jsonl`. extscan appends one
timestamped line for each action. The log shows what extscan sent, to which
host, and when.

| Action | What the line records |
|---|---|
| `cli.invoke` | The command line, the operating system user, the machine, the working directory and the extscan version. |
| `run.create` | The targets, the excluded addresses, the profile and the ports. |
| `stage.start`, `stage.end` | Each stage, its duration and whether it failed. |
| `command` | Each external command, such as nmap, nuclei or sslscan, with its arguments, exit code and duration. |
| `http.request` | Each HTTP request extscan sends, with the method, the URL, the status or error, and any redirect target. |
| `tls.inspect`, `snmp.query`, `dns.query`, `dns.resolve` | Each TLS, SNMP and DNS exchange, with the server extscan asked. |
| `browser.request`, `browser.blocked` | Each request the screenshot browser sent, and each request extscan blocked. |
| `llm.request` | Each model call, with the provider, the model and the number of characters sent. |
| `scope.refused` | Each host extscan refused to contact, and the check that came across it. |

```bash
extscan log latest
extscan log latest --action http --grep 203.0.113.10
extscan log latest --action scope.refused
extscan --json log latest --tail 50
```

The audit log also covers later commands on the same run, such as `resume`,
`note` and `resolve`. extscan does not log commands that only read a run. It
logs a dry run and marks each command as not executed.

The audit log does not list the individual requests that nmap, nuclei and
sslscan send. It records their full command lines. Their own output is in the
run's `raw/` directory. `commands.jsonl` holds the same external commands with
the paths of their output files.

## What it checks

| Stage and check | What it covers |
|---|---|
| `discover` | nmap over TCP and UDP. It uses a SYN scan with root and a connect scan without. It detects services and versions, runs the `default`, `safe` and `vuln` script categories, and fingerprints the operating system. |
| `discover`, host names | The host names nmap reported for each live target. extscan checks each one for dangling CNAME and MX records. It lists names under no `domain:` line in one informational finding. Skip the check with `dns.skip: ["host-names"]`. |
| `probe`, `nuclei` | Templated web checks against every HTTP service found. |
| `probe`, `http_fingerprint` | The root page, the server fingerprint, the security headers and about 23 disclosure paths. It filters out soft 404 pages. |
| `probe`, `tls` | The certificate, its expiry, whether it is self-signed, and the TLS versions the server offers. |
| `probe`, `snmp` | Default and guessable community strings. The built-in client only reads. |
| `probe`, `exposure` | Databases, management interfaces and legacy services that should not face the internet. |
| `probe`, `ssh` | The banner and whether SSH should be exposed. |
| `probe`, `iis` | IIS and ASP.NET. It checks `trace.axd` and `elmah.axd`, WebDAV verbs, the 8.3 short-name oracle, verbose error pages, version headers and default content. |
| `probe`, `sslscan` | TLS cipher suites. It flags RC4, 3DES and export suites, CRIME, and insecure renegotiation. It needs `sslscan`. |
| `recon`, subdomains | Certificate transparency logs, `subfinder` and `amass`. extscan resolves each name. It scans a name that resolves to a target. It reports any other name and never contacts it. |
| `recon`, DNS | For each `domain:` line, the built-in DNS client tries a zone transfer against each nameserver and walks NSEC records. It recognises NSEC3 and does not crack it. It flags takeover candidates from dangling CNAME, MX and NS records and from lame delegations. It only reports. The policy's `dns` section tunes or skips these checks. `subzones: true` also covers each delegated sub-zone, up to `max_subzones`. |
| `chase`, `openapi` | Finds the specification and lists its operations. It flags operations that declare no authentication, and write operations first. It notes servers that are not targets. |
| `chase`, `graphql` | Introspection, the schema size and whether mutations are exposed. |
| `chase`, `api_endpoint` | Sends one GET to an operation documented as open and confirms that it is. |
| `chase`, `secret_file` | Files that hold credentials. The finding shows the values for review. |
| `chase`, `git_exposure` | Readable `.git` metadata. |
| `chase`, `snmp_walk` | The interface and address tables, which show what the SNMP exposure discloses. |

`extscan probes` lists the registered probes. To add a service family, add one
function with a match predicate to `extscan/probes.py`. The pipeline needs no
change.

## Failures

A scan that checked half of its targets must not look like a clean result,
because someone signs a report based on it. extscan handles every failure in
one of three ways. It retries and succeeds, it records a named coverage gap,
or it aborts with a message.

| Failure | What extscan does |
|---|---|
| nmap times out or is killed. | extscan recovers the completed hosts from the truncated XML. The coverage gap names the hosts that were not scanned. nmap writes `-oA` output, so `nmap --resume` also works. |
| The target list is large. | `discover` runs in batches of `nmap.chunk_size` hosts and checkpoints each batch. A timeout loses one batch. `extscan resume` skips the finished batches. |
| nmap, nuclei or sslscan is not installed. | extscan records a coverage gap that names the missing checks and continues. `extscan doctor` reports the missing tool before the run. |
| nuclei or a probe fails. | A tool that is killed, times out or crashes becomes a coverage gap that names the services it did not finish. Those services stay unmarked, so `extscan probe <run> --only <probe>` retries them. |
| UDP needs root. | extscan prints a notice before `discover` starts and records a serious coverage gap. |
| The model endpoint is down. | extscan retries with jittered backoff. A circuit breaker then stops further calls. 100 leads against a dead endpoint cost about 6 HTTP attempts. Findings keep their evidence and get a review flag. |
| The model returns an unusable answer. | extscan does not retry, because the endpoint answered. It counts this apart from an outage. |
| A lead keeps failing. | extscan retries it up to `max_lead_attempts` times across runs. It then abandons the lead and records the error, so one unreachable host cannot block every resume. |
| Almost every request fails. | extscan concludes that the fault is local, such as egress, VPN or DNS. It stops and says so. It does not write a report that shows the targets as closed. |
| The process is killed. | extscan saves state to disk after every step. `extscan resume <run>` continues. |

`extscan gaps <run>` lists the coverage gaps. The report shows them in the
summary and in a section of their own above the service inventory.

## Safety properties

Tests in `tests/test_safety_invariants.py` cover these properties. A policy
file can change only the one that says so.

- **extscan only reads.** It sends GET requests, opens connections and sends
  queries. It tests no credentials, and it excludes nuclei's `default-login`
  and `creds-stuffing` templates. It sends no SNMP SET, writes nothing to a
  service and exploits nothing. When it cannot establish the impact without
  going further, the finding says so and asks a person.
- **extscan checks every request against the targets.** Leads come from
  scanner output, HTTP redirects and OpenAPI `servers` blocks, and the target
  controls all of them. When a host redirects to `169.254.169.254`, extscan
  refuses the request, records a finding and does not follow the redirect.
- **extscan never uses a shell.** It runs every command as an argument list,
  so a string from the target cannot reach a shell.
- **extscan excludes disruptive NSE scripts and scripts that send data to
  third parties.** The `dos` and `external` categories and
  `http-slowloris-check` do not run. `external` covers scripts such as
  `vulners` and `dns-blacklist`, which send target details to third-party
  services. A policy file can change this list with `nmap.exclude_scripts`.
- **extscan excludes destructive nuclei templates.** These are the `dos`,
  `intrusive`, `fuzz` and `brute-force` tags. Out-of-band detection is off by
  default, because a public interactsh relay would see the client's traffic.
- **extscan ignores the system proxy.** An `http_proxy` variable in your
  shell would route the client's traffic through a third party, and the
  results would describe the proxy.
- **Reports show secrets.** Evidence keeps the values extscan found, such as
  the keys and values of an `.env` file, cookies and community strings.
  extscan also screenshots the pages that hold them. The reviewer can then
  tell a live credential from an expired one or a placeholder. Review and
  sanitise a report before you send it to anyone.
- **DNS queries stay on the scope file's domains.** `Scope.assert_dns_name`
  in `extscan/scope.py` checks every DNS query. The name must be on a `domain:`
  line or sit under one. extscan sends zone transfers and NSEC walks only to
  the zone's own nameservers. For a sub-zone, those are the nameservers its
  parent's referral names. When a CNAME, MX or NS record points outside the
  zone, extscan sends one A query through the resolver to see whether the
  name exists. It never contacts that name, never sends it HTTP and never
  tries to claim it. It sends only the QUERY opcode.
- **A host name does not add its zone.** One kind of name passes that check
  without a `domain:` line. It is a host name that nmap reported for a
  target. extscan asks the resolver for its A and MX records and nothing
  else. It never looks up the zone's nameservers, asks them for a transfer or
  walks the zone.
- **Screenshots stay on the targets.** extscan checks every request the
  browser sends, including subresources and each redirect hop. It blocks a
  request to any other host and lists it in the screenshot's caption.
- **Every action is logged.** The audit log records every command and every
  request. The report summarises the commands, so you can reproduce a finding.

## Reports

`report.md` is for people and `report.json` is for tools. The report has seven
sections.

1. Scope lists what extscan scanned and what it excluded.
2. Summary counts the findings by severity.
3. Manual review queue lists the items that need a person, in order. Each
   item names the decision required.
4. Systemic issues groups a finding that appears on three or more hosts into
   one remediation task.
5. Findings lists each finding by severity, with its evidence and a way to
   reproduce it.
6. Service inventory lists the open services.
7. Methodology and limitations lists the stages run, the coverage gaps, the
   tool versions and the command log.

`report/` holds the same run as an Obsidian vault. Open the folder in Obsidian
and start at `00 Summary.md`.

- `00 Summary` describes the work in the order it happened. It covers the
  scope, the nmap commands as run, each service family with screenshots and a
  proof block per finding, the leads, and the checks that did not run. It
  flags the manual review queue and the coverage gaps at the top.
- `hosts/` has one note per host. A note lists the host's services, the
  checks run on each, the screenshots and the findings.
- `findings/` has one note per finding. A note holds the evidence, the proof,
  a command to reproduce the finding, and the remediation.
- `Manual review queue`, `Coverage gaps` and `Methodology` are notes of their
  own. `Methodology` holds the full command log.

Each note has YAML frontmatter with the severity, host, port and tags, for
Dataview. Notes link to each other with `[[wikilinks]]`. extscan escapes
scanner text, so a hostile page title cannot embed a note or make Obsidian
fetch a URL. When extscan renders the vault again, it replaces the notes it
wrote and leaves your notes and `.obsidian/` alone.

extscan marks a finding `tentative` when it comes from a version banner or a
specification and extscan did not observe the behaviour. Keep that mark when
you write up the finding.

## Tests

```bash
uv run python -m unittest discover -s tests -t .
```

The suite has about 500 tests, takes about 25 seconds and uses no network. It
needs no scanners, because it runs on fixtures. The parser tests read
captured nmap and sslscan XML and nuclei JSONL. The SNMP tests talk to a fake
agent over a real UDP socket. The tests for `probe`, `chase` and `report` use
three local HTTP servers. One is deliberately exposed, one imitates IIS and
one is hardened.

`tests/fuzz_failures.py` fuzzes the failure paths with Hypothesis. Fake
`nmap`, `nuclei` and `sslscan` binaries exit with random codes and signals,
hang, or write truncated, random or bit-flipped output. The fuzzer fails a
run that crashes, that has a failed tool with no coverage gap, or that marks
a service as checked by a failed tool. It first replays the past
counterexamples in `tests/fuzz_corpus.json`. The fuzzer takes several minutes,
so you run it yourself.

```bash
uv run python -m unittest tests.fuzz_failures -v
```

`tests/fixtures/lab-run/` is a complete lab run with real nmap and nuclei
output. Use it to work on reports without running scanners.
`bash scripts/cloud-setup.sh` installs nmap, sslscan, and pinned versions of
nuclei and its templates on a fresh Linux machine.

To test with the real scanners, start the lab with
`uv run python -m tests.lab`. Its nine services are HTTP, HTTPS, IIS, SSH,
Redis, MySQL, Elasticsearch, the Docker API and SNMP. `examples/lab/` holds
the matching scope file and policy.

The suite covers the cases that cause false positives in a report. These are
soft 404 filtering, OpenAPI base-path joining, refusal of redirects to hosts
that are not targets, and SHA-1 signature detection. It also covers the
failure paths. These are recovery of a truncated scan, resuming from a
checkpoint, the circuit breaker, and the bounded cost of a dead model
endpoint. The tests pass with and without the optional `anthropic` package.

## Further work

`docs/ROADMAP.md` lists the features worth adding in priority order, with the
drawback of each. The first two are virtual-host enumeration and a diff
between two runs.

## Legal

Only scan systems you own or have permission to test. Scanning any other
system is illegal in most jurisdictions.
