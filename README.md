# extscan

extscan is an AI-driven external penetration test in one command. You give it
addresses. It scans them, tests every service it finds, and hands the results
to an AI model. The model reads them, decides what else to look at, and
extscan goes and looks. You get a report with the evidence for every finding,
the model's reading of what matters, and a list of the decisions that are
yours to make.

```bash
export ANTHROPIC_API_KEY=...
extscan quick 203.0.113.10              # one address, 25 common ports
extscan standard 203.0.113.0/27         # a range, about 1100 ports
extscan aggressive scope.txt            # every address in a file, all 65535 ports
```

The report is at `runs/<run-id>/report.md` when the command finishes. AI runs
in every scan. `--no-llm` switches it off.

## How a run works

1. **Scan.** nmap finds the open ports and identifies the service behind each
   one.
2. **Test each service.** extscan picks the checks that fit. A web server
   gets nuclei templates and a search for exposed files. A TLS port gets a
   certificate review. An SNMP port gets a check for default community
   strings.
3. **Follow the leads.** A finding that raises a question becomes a lead, and
   extscan chases it. A published API specification is a lead: extscan reads
   it, lists the operations that need no login, and calls the read-only ones
   to see whether they answer.
4. **Let the model investigate.** The model reads everything found on each
   web service and names further pages worth requesting. extscan checks each
   request against its safety rules and sends it. The model then reviews
   every serious finding and writes what it means for the client.
5. **Report.** extscan writes the findings, the evidence and the model's
   commentary, and puts the decisions that need a person at the top.

## What the AI does

Three things in every run.

- **It chooses further tests.** After the standard checks, the model sees
  what each web service returned. If the home page links to `/console`, or a
  header names a framework with a known status page, the model asks for that
  path. extscan sends one GET for each path and records the response. You can
  list the model's requests with `extscan leads latest --status all`.
- **It reviews the serious findings.** For every finding of high or critical
  severity, the model writes what the evidence proves, what it only
  suggests, and what you should check to settle the difference. It is told
  that "this looks benign" is a valid answer.
- **It reads API specifications.** When a service publishes one, the model
  picks out the operations that would matter most if they are open. extscan
  can count five unauthenticated operations. The model can say that the one
  that deletes invoices is the problem and the health check is not.

Everything the model writes appears in the report as a separate finding
labelled `llm-analysis`, so you can always tell its reasoning from tool
output.

### What the AI cannot do

Everything the model reads was written by the system under test. A page title
or an API description can carry text that tries to give the model orders. So
the model only ever makes suggestions, and extscan decides what happens.

- **It cannot pick a new target.** The model names a path, never a host.
  extscan builds the URL from a service it already found, and checks every
  request against your targets.
- **It cannot change anything.** extscan sends only GET requests for the
  model. It drops any path with a query string, and any path that hints at a
  change, such as `/logout` or `/users/delete`.
- **It cannot raise a severity.** Every `llm-analysis` finding is set to
  `info`, marked `tentative` and flagged for your review.
- **It never sees a secret.** extscan redacts passwords, keys and tokens
  before it sends evidence to the model. The report keeps them as captured.
- **It cannot act out of sight.** Each model call and each request made for
  the model is in the audit log.

### When the AI is off or unreachable

A report written without AI must not pass for one written with it.

- **No API key, or the model is down.** The scan still runs. extscan warns
  you at the start, and the report carries a serious coverage gap that says
  no model read the results. Fix the key and run `extscan investigate latest`
  to add the AI stage to the finished run.
- **You pass `--no-llm`.** The scan runs without AI and the report says that
  it was switched off. Use this when the engagement does not allow a
  third-party API to see the target's responses.

### Setting up the model

extscan picks a provider from your environment.

| You have | extscan uses |
|---|---|
| `ANTHROPIC_API_KEY` | The Claude API. |
| `AWS_REGION` and AWS credentials | AWS Bedrock. |

Install the SDK once with `uv sync --extra llm`. `extscan providers` shows
what is configured and reachable without making a call. To choose the model
or the region yourself, use a policy file.

```jsonc
{"llm": {"provider": "bedrock", "model": "anthropic.claude-opus-5-5",
         "aws_region": "eu-west-2"}}
```

AWS grants access to each model in each region separately, so a wrong region
is the usual first failure.

## More than a port scan

Here is one port from the lab that ships with this repository. The scan data
is real and is in `tests/fixtures/lab-run/`.

1. nmap found a web server on port 8080. A port scan stops here.
2. extscan requested about 23 paths that web servers often expose by mistake.
   Four answered, including `/swagger.json` and `/.env`.
3. extscan read the Swagger file. The API has nine operations. Five need no
   login, and two of those five change data.
4. extscan called the read-only operations. `/api/admin/users` answered an
   anonymous request.
5. extscan did not call the two operations that change data, because a test
   should not alter a client's system. It put them in the review queue.
6. extscan fetched the `.env` file and found credentials in it.

The same run found a Docker API, Redis, Elasticsearch and MySQL open to the
network, two IIS debug pages, and an SNMP agent that answers to the community
string `public`. It produced 168 findings covering 97 distinct issues, with
42 marked for review. That lab run was recorded without a model, so it shows
the scanning and testing half of the workflow.

## What the report gives you

The report is written for the person who has to sign it.

- **A manual review queue comes first.** A scanner can prove that Swagger UI
  is public. It cannot know whether the client meant it to be. Each item in
  the queue names something that was proved and the question you must answer
  about it.
- **Every finding has its evidence.** You get the response that proves the
  finding and a command that reproduces it.
- **Every finding names its source.** A finding from nmap, from nuclei or
  from the model is labelled as such. The model's findings are always marked
  `tentative`.
- **Every gap is listed.** If nuclei was missing, a scan timed out, UDP
  needed root or the model was unreachable, the report says what did not run
  and on which hosts. An empty section never means "we did not look".
- **Repeated problems are grouped.** One expired certificate on forty hosts
  is one task for the client, and the report presents it as one.

You also get `report.json` for other tools, and a `report/` folder that opens
in Obsidian with a note for each host and each finding. The section "Reports"
below has the details.

## Quick start

You need Python 3.10 or later, nmap, and a Claude API key or AWS Bedrock
access.

```bash
git clone <this repo> && cd external-scanning
uv sync --extra llm
export ANTHROPIC_API_KEY=...
uv run extscan doctor
uv run extscan providers
uv run extscan --dry-run quick 203.0.113.10
uv run extscan quick 203.0.113.10
```

`extscan doctor` shows which scanners are installed and how to install the
others. `extscan providers` shows whether the model is reachable. `--dry-run`
prints every command and sends nothing, to the target or to the model.

### Driving it from Claude Code

You can also let Claude Code run the assessment. The skill in
`.claude/skills/extscan/` teaches it the workflow. Claude runs the stages one
at a time, tells you about serious results as they appear, and records its
own conclusions with `extscan note`. Open the repository in Claude Code and
ask in plain words.

```text
Run an aggressive extscan assessment of the hosts in scope.txt. Leave out 203.0.113.5.
```

### Targets

A target is an address, a range or a scope file. You can give several.

| You type | Meaning |
|---|---|
| `203.0.113.10` | One address. |
| `203.0.113.0/27` | A range of addresses. |
| `scope.txt` | A scope file, which is a text file with one address or range per line. |

```bash
extscan standard 203.0.113.0/27 198.51.100.14 --exclude 203.0.113.5
```

extscan takes addresses, not host names.

### Profiles

The profile sets how thorough the scan is. Name it when you ask Claude, or
use it as the command.

| Profile | TCP ports | Checks | Time |
|---|---|---|---|
| `quick` | 25 common ports | Web checks of medium severity and above. | Minutes. |
| `standard` | About 1100 ports | Every check. | Tens of minutes per host. |
| `aggressive` | All 65535 ports | Every check, and leads are chased one level deeper. | Hours on a wide range. |

`aggressive` looks at more ports and chases leads further. It is no harder
on the target than `standard`. All three profiles are read-only. None of them
runs a denial-of-service check, tries a password or exploits anything.

### Options

| Option | Effect |
|---|---|
| `--exclude 203.0.113.5` | extscan never touches this address or range. You can repeat the option. |
| `--tcp-ports all\|top\|quick\|22,80,8000-8100` | Scans these TCP ports in place of the profile's list. |
| `--allow-private` | Allows internal and loopback targets. extscan refuses them by default, because on an external scan they are usually a typo. |
| `--max-hosts N` | Allows more than 1024 hosts in one run. |
| `--name "edge review"` | Names the run and titles the report. |
| `--policy file.json` | Changes scan rates, tools or the model. See `examples/policy.gentle.json`. |
| `--no-llm` | Runs without AI. The report records that it was switched off. |
| `--dry-run` | Prints every command and sends no packets. |

`extscan <command> --help` lists the rest.

### Scope file

A scope file is a plain text file. Put one target on each line. Add settings
as `key: value` lines if you need them. `#` starts a comment.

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
| `name:` | Names the run and titles the report. |
| `client:` | Adds the client's name to the report. |
| `exclude:` | extscan never touches this address or range. |
| `hostname:` | A host name extscan may send requests to. Its address must be a target. |
| `domain:` | A domain to search for subdomains and check in DNS. |
| `max-hosts:` | Allows up to this many hosts in one run. The default is 1024. |
| `allow-private: yes` | Allows internal and loopback targets. |

You can repeat `exclude:`, `hostname:` and `domain:`, or put several values
on one line. `examples/scope.example.txt` is a longer example.

extscan checks your targets before it sends a packet. It rejects a malformed
range, an internal address you did not allow, and a list longer than
`max-hosts`. During the run it checks every single request against the
targets again. When a redirect or an API specification points at some other
host, extscan reports that host and leaves it alone.

### After the scan

```bash
extscan findings latest --severity medium    # the findings
extscan gaps latest                          # the checks that did not run
extscan log latest                           # every action, in order
extscan resume latest                        # continue an interrupted run
```

`latest` means the newest run. You can use a run id in its place.

## The stages

A run goes through seven stages.

1. `recon` searches for subdomains and checks DNS. It runs only when your
   scope file has a `domain:` line.
2. `discover` runs nmap over TCP and UDP.
3. `probe` runs the checks that fit each open service.
4. `chase` works through the leads. Chasing one lead can raise another, up to
   a depth limit.
5. `investigate` is the AI stage. The model picks further requests on each
   web service and reviews the serious findings.
6. `screenshot` captures each web service.
7. `report` sorts the findings and writes the report.

Each stage saves its results to the run directory before the next one starts.
You can stop after any stage, look at what it found, change the policy and
carry on. If your SSH session drops, you lose nothing.

### Running one stage at a time

These are the commands Claude runs during an assessment. You can run them
yourself to look at the results between stages.

```bash
extscan init 203.0.113.0/27          # creates the run and scans nothing
extscan recon latest                 # subdomains and DNS checks
extscan discover latest              # nmap over TCP and UDP
extscan services latest              # lists the open services
extscan probe latest                 # nuclei and the per-service checks
extscan leads latest                 # lists the open leads
extscan chase latest --rounds 2      # works through the leads
extscan investigate latest           # the model picks further requests and reviews findings
extscan screenshot latest            # captures each web service
extscan report latest                # writes report.md, report.json and report/
```

`extscan init` takes `--profile`. `extscan run TARGET... --profile aggressive`
does the same as `extscan aggressive TARGET...`.

When you start a run from addresses, extscan saves them to
`runs/<run-id>/scope.txt`. You can edit that file during the run, for example
to exclude a host the client has asked you to leave alone. The next stage
uses the edited file.

## What it checks

| Stage and check | What it covers |
|---|---|
| `discover` | nmap over TCP and UDP. It uses a SYN scan with root and a connect scan without. It identifies services and versions, runs the `default`, `safe` and `vuln` script categories, and fingerprints the operating system. |
| `discover`, host names | The host names nmap reported for each live target. extscan checks each one for CNAME and MX records that point at nothing. It lists the names that fall under no `domain:` line in one informational finding. Skip this check with `dns.skip: ["host-names"]`. |
| `probe`, `nuclei` | Templated web checks against every HTTP service. |
| `probe`, `http_fingerprint` | The home page, the server fingerprint, the security headers and about 23 paths that often disclose information. It recognises a custom "not found" page that returns status 200. |
| `probe`, `tls` | The certificate, its expiry date, whether it is self-signed, and the TLS versions the server accepts. |
| `probe`, `snmp` | Default and guessable community strings. The built-in SNMP client only reads. |
| `probe`, `exposure` | Databases, management interfaces and legacy services that should not face the internet. |
| `probe`, `ssh` | The banner, and whether SSH should be exposed at all. |
| `probe`, `iis` | IIS and ASP.NET. It checks `trace.axd` and `elmah.axd`, WebDAV verbs, the 8.3 short-name oracle, verbose error pages, version headers and default content. |
| `probe`, `sslscan` | TLS cipher suites. It flags RC4, 3DES and export suites, CRIME, and insecure renegotiation. It needs `sslscan`. |
| `recon`, subdomains | Certificate transparency logs, `subfinder` and `amass`. extscan resolves each name it finds. It scans a name whose address is a target. It reports every other name and never contacts it. |
| `recon`, DNS | For each `domain:` line, extscan attempts a zone transfer from each nameserver and walks the zone's NSEC records. It recognises NSEC3 and does not try to crack it. It flags records that an attacker could take over, which are CNAME, MX and NS records that point at nothing, and delegations to nameservers that do not answer for the zone. It reports these and acts on none of them. The policy's `dns` section tunes or skips the checks. `subzones: true` extends them to each delegated sub-zone, up to `max_subzones`. |
| `chase`, `openapi` | Finds the API specification and lists its operations. It flags the operations that declare no authentication, and the ones that write first. It notes any server the specification names that is not a target. |
| `chase`, `graphql` | Whether introspection is on, how large the schema is, and whether it exposes mutations. |
| `chase`, `api_endpoint` | Sends one GET to an operation that the specification says is open, and confirms whether it is. |
| `chase`, `secret_file` | Files that hold credentials. The finding shows the values so that you can judge them. |
| `chase`, `git_exposure` | Readable `.git` metadata. |
| `investigate` | The AI stage. For each web service, the model reads the findings and names up to 8 further paths. extscan sends one GET for each. The model then reviews up to 20 findings of high or critical severity. The policy's `llm` section changes both limits. |
| `chase`, `snmp_walk` | The interface and address tables, to show what the SNMP agent gives away. |

`extscan probes` lists the registered probes. To cover a new kind of service,
add one function to `extscan/probes.py` with a rule for which services it
matches. Nothing else changes.

## When something fails

A scan that quietly checked half its targets is worse than one that failed
outright, because someone will sign a report that rests on it. So extscan
never lets a failure pass in silence. It retries until the check succeeds,
or it records a coverage gap that names what was missed, or it stops and
tells you why.

| What goes wrong | What extscan does |
|---|---|
| nmap times out or is killed. | extscan recovers the hosts that nmap had finished from the partial output file. The coverage gap names the hosts it missed. |
| The target list is large. | `discover` scans in batches of `nmap.chunk_size` hosts and saves each batch as it finishes. A timeout costs one batch, and `extscan resume` skips the batches that are done. |
| nmap, nuclei or sslscan is not installed. | extscan records a coverage gap naming the checks it could not run, and carries on. `extscan doctor` warns you before you start. |
| nuclei or a probe fails. | extscan records a coverage gap naming the services the tool did not finish. It leaves those services unmarked, so `extscan probe <run> --only <probe>` tries them again. |
| UDP needs root. | extscan tells you before `discover` starts that the run is TCP only, and records a serious coverage gap. |
| No model is configured. | extscan warns you before the scan and records a serious coverage gap. The scan runs without AI. `extscan investigate <run>` adds the AI stage later. |
| The model endpoint is down. | extscan retries a few times and then stops calling the endpoint for the rest of the stage. A hundred leads against a dead endpoint cost about six attempts. extscan records a coverage gap naming the services and findings the model did not review, and `extscan investigate <run>` retries them. |
| The model returns an unusable answer. | extscan does not retry, because the endpoint did answer. It counts this separately from an outage. |
| A lead keeps failing. | extscan tries it up to `max_lead_attempts` times across runs, then gives up on it and records the error. One unreachable host cannot stall every resume. |
| Almost every request fails. | extscan concludes that the problem is on your side, such as your network, VPN or DNS. It stops and says so. It does not write a report claiming that the client has nothing exposed. |
| The process is killed. | Nothing is lost, because every step is saved to disk. `extscan resume <run>` carries on. |

`extscan gaps <run>` lists the coverage gaps. The report shows them in its
summary and again in a section of their own.

## Audit log

Every run keeps an audit log at `runs/<run-id>/audit.jsonl`. extscan adds one
timestamped line for each thing it does. If the owner of a system asks what
hit it, the log has the answer.

| Action | What the line records |
|---|---|
| `cli.invoke` | The command line, the user who ran it, the machine, the working directory and the extscan version. |
| `run.create` | The targets, the excluded addresses, the profile and the ports. |
| `stage.start`, `stage.end` | Each stage, how long it took and whether it failed. |
| `command` | Each external command, such as nmap or nuclei, with its arguments, exit code and duration. |
| `http.request` | Each HTTP request extscan sends, with the method, the URL, the status or error, and any redirect target. |
| `tls.inspect`, `snmp.query`, `dns.query`, `dns.resolve` | Each TLS, SNMP and DNS exchange, with the server extscan asked. |
| `browser.request`, `browser.blocked` | Each request the screenshot browser sent, and each one extscan blocked. |
| `llm.request` | Each model call, with the provider, the model and the number of characters sent. |
| `scope.refused` | Each host extscan refused to contact, and the check that came across it. |

```bash
extscan log latest
extscan log latest --action http --grep 203.0.113.10
extscan log latest --action scope.refused
extscan --json log latest --tail 50
```

Later commands on the same run, such as `resume` and `note`, add to the same
log. Commands that only read a run are not logged. A dry run is logged, with
each command marked as not executed.

The log does not list the individual packets that nmap, nuclei and sslscan
send. It records their full command lines, and their own output is in the
run's `raw/` directory.

## Safety properties

The tests in `tests/test_safety_invariants.py` check these properties. A
policy file can change only the one that says so.

- **The model only suggests.** It can name a path on a service extscan
  already found. extscan sends a GET if the path passes its checks, and
  drops it otherwise. The model cannot name a host, send a write or change a
  severity.
- **extscan only reads.** It sends GET requests, opens connections and sends
  queries. It never tries a password, and it leaves out nuclei's
  `default-login` and `creds-stuffing` templates. It never sends an SNMP SET,
  writes to a service or exploits a flaw. When it cannot tell how serious a
  finding is without going further, it says so and asks you.
- **Every request is checked against your targets.** Leads come from scanner
  output, HTTP redirects and API specifications, and the system under test
  controls all three. When a host redirects to `169.254.169.254`, extscan
  refuses the request and records the redirect as a finding.
- **No command passes through a shell.** extscan runs each command as a list
  of arguments, so text taken from a target cannot become a shell command.
- **Disruptive nmap scripts are left out.** The `dos` category and
  `http-slowloris-check` do not run. Nor does the `external` category, whose
  scripts send details of the target to third-party services. This is the
  one property a policy file can change, with `nmap.exclude_scripts`.
- **Destructive nuclei templates are left out.** These are the templates
  tagged `dos`, `intrusive`, `fuzz` or `brute-force`. Out-of-band detection
  is off by default, because it would route the client's traffic through a
  public relay.
- **The system proxy is ignored.** An `http_proxy` variable in your shell
  would send the client's traffic through a third party, and the results
  would describe the proxy.
- **Reports show secrets.** The evidence keeps what extscan found, including
  the contents of an `.env` file, cookies and community strings, and extscan
  screenshots the pages that hold them. You need the real value to tell a
  live credential from an expired one. Remove the secrets before you send a
  report to anyone.
- **DNS queries stay inside your domains.** extscan only queries a name that
  is on a `domain:` line or under one. It sends zone transfers and NSEC walks
  only to that zone's own nameservers. When a record points outside the zone,
  extscan asks a resolver whether the name exists. It never contacts that
  name and never tries to claim it.
- **A host name does not open its zone.** A host name that nmap reported for
  a target is the one exception to the rule above. extscan asks a resolver
  for that name's A and MX records and nothing more. It never looks up the
  zone's nameservers or asks them for a transfer.
- **Screenshots stay on your targets.** extscan checks every request the
  browser makes, including images, scripts and each step of a redirect. It
  blocks a request to any other host and names it in the screenshot's
  caption.
- **Everything is logged.** The audit log records every command and every
  request.

## Reports

`report.md` is for people and `report.json` is for tools. The report has
seven sections.

1. Scope lists what extscan scanned and what it left out.
2. Summary counts the findings by severity.
3. Manual review queue lists the items that need you, most serious first.
   Each one names the decision to make.
4. Systemic issues presents a problem found on three or more hosts as one
   task.
5. Findings gives each finding with its evidence and a way to reproduce it.
6. Service inventory lists every open service.
7. Methodology and limitations lists the stages that ran, the coverage gaps,
   the tool versions and the commands.

`report/` holds the same run as an Obsidian vault. Open the folder in Obsidian
and start at `00 Summary.md`.

- `00 Summary` tells the run in the order it happened. It covers the scope,
  the nmap commands, each kind of service with its screenshots and proof, the
  leads, and the checks that did not run. The manual review queue and the
  coverage gaps are flagged at the top.
- `hosts/` has one note for each host, with its services, the checks run on
  each, the screenshots and the findings.
- `findings/` has one note for each finding, with the evidence, the proof, a
  command to reproduce it and the fix.
- `Manual review queue`, `Coverage gaps` and `Methodology` are notes of their
  own.

Each note has YAML frontmatter with the severity, host, port and tags, so
Dataview can query the vault. extscan escapes any text that came from a
scanner, so a hostile page title cannot embed a note or make Obsidian fetch a
URL. When extscan writes the vault again, it replaces its own notes and
leaves yours alone.

## Install

extscan needs Python 3.10 or later. The scanner itself uses no other Python
packages. `uv sync` installs the development tools.

It needs nmap, and it needs nuclei for the web checks. `sslscan`,
`testssl.sh`, `subfinder` and `amass` are optional. When an optional tool is
missing, extscan records a coverage gap and carries on.

The AI needs one extra package, the Anthropic SDK.

```bash
uv pip install 'extscan[llm]'       # the Claude API
uv pip install 'extscan[bedrock]'   # AWS Bedrock
uv run extscan providers            # shows which providers are reachable
```

Screenshots need headless Chromium. Without it, the report describes web
services in text and records a coverage gap.

```bash
uv sync --extra screenshots && uv run playwright install chromium
```

UDP scanning needs root. Without root, extscan scans TCP only, tells you so
before it starts, and records a coverage gap. That gap stops anyone reading
"SNMP was never checked" as "SNMP is fine". This command adds the UDP scan
afterwards and clears the gap.

```bash
sudo .venv/bin/extscan discover <run> --udp-only
```

Apart from the Anthropic SDK, extscan uses only the Python standard library.
It has its own SNMP client, so you do not need `snmpwalk`.

## The lab

The repository includes a lab that starts nine deliberately exposed services
on `127.0.0.2`. Use it to see a full run and a real report without scanning
anything that matters.

```bash
uv run python -m tests.lab                # terminal 1, Ctrl-C stops it
uv run extscan run examples/lab/scope.txt --policy examples/lab/policy.json   # terminal 2
uv run extscan gaps latest
```

A lab run takes about 8 minutes with nuclei. `docs/LAB.md` lists what each
service should produce.

## Tests

```bash
uv run python -m unittest discover -s tests -t .
uv run ruff check .
```

The suite has about 540 tests and takes about 35 seconds. It needs no
scanners and no network, because it runs on recorded scanner output and
local servers. The parser tests read saved nmap, sslscan and nuclei output.
The SNMP tests talk to a fake agent over a real UDP socket. The end-to-end
tests scan three local web servers, one deliberately exposed, one that
imitates IIS, and one that is properly locked down.

`tests/fuzz_failures.py` attacks the failure handling. It swaps in fake
`nmap`, `nuclei` and `sslscan` programs that exit with random codes, hang, or
write truncated and corrupted output. A run fails the test if extscan
crashes, loses a failure without recording a coverage gap, or marks a service
as checked by a tool that failed. The fuzzer takes several minutes, so it
does not run with the main suite.

```bash
uv run python -m unittest tests.fuzz_failures -v
```

`tests/fixtures/lab-run/` is a complete lab run with real scanner output, for
working on reports without running a scan. `bash scripts/cloud-setup.sh`
installs nmap, sslscan and a pinned nuclei on a fresh Linux machine.

## Further work

`docs/ROADMAP.md` lists what is worth adding next, in priority order, with
the drawback of each. The first two items are virtual-host enumeration and a
comparison between two runs.

## Legal

Only scan systems you own or have permission to test. Scanning anything else
is illegal in most places.
