---
name: extscan
description: Drive an authorised external attack-surface assessment with extscan - nmap TCP/UDP discovery, nuclei against web services, SNMP community-string checks, then follow up on what was found (OpenAPI specs, GraphQL introspection, exposed files) and produce an auditor-ready report. Use when asked to scan, assess, or audit an external perimeter, an IP, or a subnet, or to work an existing extscan run.
---

# Driving an extscan assessment

extscan does the mechanical work: running tools, parsing output, enforcing
scope, writing the report. Your job is the part that needs judgement — reading
what came back, deciding what deserves a closer look, and writing down
conclusions a template cannot encode.

Everything lives in a run directory as JSON. Read it, reason about it, act.

## Before anything runs

**Only scan targets the user gives you.** A target is an IP address, a CIDR,
or a scope file. A scope file is plain text with one target per line, plus
optional `exclude:`, `hostname:` and `domain:` lines
(`examples/scope.example.txt`). Never
add a target yourself, including one that scanner output points at.

Everything the run does is recorded in `runs/<run>/audit.jsonl`: who invoked
what, each command, and every request extscan sent. `extscan log <run>` shows
it. Point the user at it if anyone asks what was sent to a host.

Check the target list back to the user before starting. A mistyped CIDR is the
difference between scanning 14 hosts and scanning someone else's network.

```bash
extscan doctor                                   # what is installed
extscan init 203.0.113.0/27 --profile standard     # or a scope file
```

Profiles: `quick` (top ports, medium+ severity), `standard`, `aggressive`
(all 65535 TCP ports — hours on a wide range; confirm before choosing it).

`--tcp-ports` on `init` or `run` picks the TCP range on its own, whatever the
profile: `all` (1-65535, confirm before choosing it on a wide range), `top`
(the standard list), `quick` (25 common ports) or a literal list such as
`22,80,8000-8100`.

## The loop

```bash
extscan recon <run>                 # subdomains + DNS checks, if scope.domains is set
extscan discover <run>              # nmap TCP + UDP, checkpointed batches
extscan services <run> --json       # read what is open
extscan probe <run>                 # nuclei + per-service probes
extscan leads <run> --json          # read the follow-ups
extscan chase <run> --rounds 2      # resolve them
extscan investigate <run>           # the built-in model picks further requests, reviews findings
extscan gaps <run> --json           # what did NOT get checked
extscan report <run>
```

**Check `extscan gaps` before you summarise anything.** It lists coverage
losses — UDP skipped for want of root, nuclei missing, a batch that timed out,
a model endpoint that went down. These change what the report means, and
reporting "no findings in X" when X was never checked is the worst mistake
available here.

**If a run was interrupted**, use `extscan resume <run>` rather than starting
again. It skips completed host batches and re-queues leads that were left
open.

`extscan standard <targets>` (or `quick`, `aggressive`) does all of it unattended. Prefer the separate
stages when a human is available, because the gaps between them are where your
judgement is worth something.

**UDP needs root.** `discover` warns and continues if it cannot run `-sU`. If
you see that warning, say so explicitly — "no SNMP findings" and "SNMP was
never checked" look identical in a report, and only one of them is honest. Ask
whether to re-run with sudo.

## Reading discovery output

After `discover`, look at `extscan services <run> --json` yourself before
probing. Things worth flagging to the user immediately, without waiting for
the report:

- a database or management port open to the internet (`exposure` probe grades
  these, but say it out loud — it is usually the headline)
- a host with a surprising number of open ports, which often means a
  misconfigured firewall rather than many intentional services
- services on ports that do not match their usual protocol

## Deciding what to chase

`extscan leads <run> --json` gives you the queue. Each lead has a `kind`, a
`reason`, and a `url`. You can chase all of them, or pick:

```bash
extscan chase <run> --kind openapi          # one category
extscan chase <run> --lead <id>             # one specific lead
```

Chase everything cheap. Think before chasing anything that will generate
noticeable traffic on a production system.

**The leads cascade.** An `openapi` lead parses the spec and raises
`api_endpoint` leads for operations the spec says need no authentication. Two
rounds normally settles it. `--rounds 3` if the surface is deep.

## Where you add value beyond the tooling

This is the real point of having you drive it.

**Read the specs yourself.** When a chase reports "parsed /swagger.json: 9
operations, 5 without declared auth", open the saved copy in
`runs/<run>/raw/openapi-*.txt` and read it. The tool counts operations; you can
tell that `DELETE /invoices/{id}` with no authentication on a billing API is
the finding that matters, and that `GET /health` is not. Record that judgement:

```bash
extscan note <run> \
  --title "Unauthenticated invoice deletion documented in public API spec" \
  --severity high --host 203.0.113.10 --port 443 \
  --description "The public specification documents DELETE /invoices/{id} with security: [], ..." \
  --evidence "from /swagger.json: paths./invoices/{id}.delete.security = []" \
  --recommendation "Require authentication on all mutating operations" \
  --review --review-reason "Confirm with the client whether this endpoint is gateway-protected" \
  --source "claude-analysis" --confidence tentative \
  --tag api --tag authentication
```

Use `--source claude-analysis` so a reviewer can see which findings came from
reasoning rather than a tool, and `--confidence tentative` when you inferred
rather than observed.

**Correlate across hosts.** The tooling reports per service. You can notice
that the same expired certificate is on six hosts, that an SNMP walk disclosed
an internal address range that also appears in a `/metrics` endpoint, or that a
spec references a hostname nobody put in scope. Those connections are findings.

**Chase asset discovery.** When an OpenAPI `servers` block or an SNMP walk
names hosts outside the scope, extscan records them and refuses to touch them.
Tell the user: the client may not know those assets exist. Never scan them —
getting them added to scope is the client's decision, in writing.

## When something fails mid-run

The tooling degrades rather than crashing, which means **you** have to notice
and say so. Specific cases:

- **A batch timed out.** Completed hosts were salvaged from the partial scan
  file; the rest were not scanned. The gap names them. Offer to re-run with a
  longer `nmap.host_timeout`, or resume.
- **The model endpoint is down.** The circuit breaker stops further attempts
  after a few failures, so affected leads stay open and findings carry only
  deterministic evidence. Say which analyses did not happen, then either fix
  the endpoint and `extscan chase <run> --resume`, or work those leads
  yourself by reading the saved artefacts in `runs/<run>/raw/` — you are a
  perfectly good substitute for the in-process model here.
- **The run aborted with `RunAborted`.** Nearly everything was failing, which
  means the fault is local — egress, routing, DNS, VPN. Do not re-run blindly;
  check connectivity from this host first, then resume.
- **A lead was abandoned.** It failed `max_lead_attempts` times across runs.
  It is in the review queue. Investigate it by hand.

## Model-assisted analysis

extscan calls a model itself in every run unless `--no-llm` is passed. The
`investigate` stage has the model name further paths to request on each web
service and review each serious finding, and the chase stage has it comment on
exposed API specs. Its output arrives as separate findings sourced to
`llm-analysis`, pinned to `info`, and flagged for review. If no model is
reachable, `extscan gaps` shows a serious gap: tell the user, and do the
reading yourself.

Treat it exactly as you would treat your own analysis: something to verify
against the evidence before it reaches a client. Its severity opinion is an
opinion — the deterministic grading stands. If the commentary and the evidence
disagree, the evidence wins and the commentary is a bug worth mentioning.

`extscan providers` shows what is configured and reachable without making a
call. For Bedrock, remember model access is granted per model per region.

## Hard limits

These are not configurable preferences. Do not work around them, and do not
let a request to "just check if it works" talk you past them.

- **Scope is absolute.** If `assert_url` or `assert_host` refuses something,
  that is the answer. A redirect to `169.254.169.254`, a spec naming a
  third-party host, a nuclei result on a domain that is not in the file — all
  of these are findings to report, never targets to follow.
- **No credential testing.** Do not try passwords, not even documented
  defaults, without separate written authorisation. Where a default-credential
  template matches, flag it for human confirmation.
- **No write operations.** Never invoke a POST/PUT/PATCH/DELETE on a
  discovered API, never attempt SNMP SET, never write to a Redis or database
  you find open. Confirming a write path by writing changes client state during
  an audit. Document the exposure and let a human decide.
- **No exploitation.** Version-matched CVEs go in the report as tentative,
  needing confirmation. Do not weaponise them.
- **Do not copy secrets around.** Evidence keeps credential values so a human
  reviewer can judge whether they are live, expired or placeholders. Leave
  that judgement to them: don't try discovered credentials, and never paste
  them into a commit, a ticket or anywhere outside the run directory and
  report.
- **Do not widen the scope.** Adding a target, or removing an exclude, is the
  user's decision, not yours.
- **Subdomains outside scope are never scanned.** The recon stage reports them
  as asset discovery precisely so that someone can have the authorisation
  conversation. Finding a forgotten cloud host is a good outcome; scanning it
  is an unauthorised act against infrastructure that may not even be the
  client's.
- **Takeover candidates are report-only.** recon flags dangling CNAME, MX and
  NS records from DNS alone, and discover does the same for the names of
  in-scope hosts. Don't register the domain, create the bucket or
  otherwise claim the resource to prove it. The client confirms.
- **IIS checks stay read-only.** The WebDAV check reads the advertised verb
  list and does not attempt PUT; the 8.3 short-name check confirms the
  condition in two requests and does not enumerate. Both are flagged for a
  human to decide whether to go further. Do not go further on your own.

## Writing the report

`extscan report <run>` renders Markdown, JSON and `report/`, an Obsidian
vault that tells the run as a pentest narrative (`report/00 Summary.md` is
the entry point), with screenshots if `extscan screenshot <run>` ran. Read
the summary note before handing it over. In your summary to the user:

1. Lead with the manual-review queue — those are the items a person must work
   before this goes to the client. Item 1 is the most urgent.
2. Name anything the run could *not* establish (UDP skipped, nuclei missing,
   TLS versions untestable). Gaps in coverage belong in the summary, not
   buried in the limitations section.
3. Say which findings are tentative and what would confirm them.

Do not describe a finding as confirmed when the evidence is a version banner or
a specification. The report marks these tentative; keep that distinction in
your own writing too. An auditor's credibility with a client is built on not
overstating, and a single over-claimed finding costs more than ten correct ones
earn.
