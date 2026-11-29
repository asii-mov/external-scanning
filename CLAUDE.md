# extscan

External attack-surface scanner for authorised assessments. `README.md` is
the full description. This file is what a fresh session needs to work here.

`AGENTS.md` maps where everything lives: plans, docs, code, test data and
Claude's local notes.

@AGENTS.md

## Setup

```bash
bash scripts/cloud-setup.sh   # nmap, sslscan, uv, pinned nuclei + templates, uv sync
```

Idempotent. On a machine that already has the tools, `uv sync` is enough.
Screenshots need `uv sync --extra screenshots && uv run playwright install
chromium`; without them the browser scope test skips.

## Commands

```bash
uv run python -m unittest discover -s tests -t .    # ~540 tests, ~35s, no network
uv run ruff check .
uv run python -m unittest tests.fuzz_failures -v    # fuzzer, several minutes
FUZZ_EXAMPLES=1 uv run python -m unittest tests.fuzz_failures   # corpus replay only, ~1 min
uv run python -m tests.lab                          # lab on 127.0.0.2, Ctrl-C to stop
uv run extscan run examples/lab/scope.txt --policy examples/lab/policy.json
uv run extscan --dry-run aggressive 203.0.113.10    # print the plan, send nothing
```

A full lab scan takes about 8 minutes with nuclei, or 70 seconds with
`extscan probe --skip-nuclei` (recorded as a nuclei coverage gap). Without root it is TCP only, which is expected.

## Data in the repo

- `tests/fixtures/` holds captured scanner output for the parser tests.
- `tests/fixtures/lab-run/` is a complete lab run (real nmap TCP and UDP,
  nuclei, sslscan, run as root): state files, `report.md`, raw tool output.
  Use it to work on reporting without running scanners. Regenerate it with
  `bash scripts/capture-lab-run.sh`, which needs Docker.
- `tests/fuzz_corpus.json` holds minimized fuzzer counterexamples, replayed
  on every fuzz run. When the fuzzer finds a new failure, pin it there and
  as a unit test in `tests/test_coverage_gaps.py`.

## Rules

- Only scan the lab (`127.0.0.2`) or targets the user gives you (addresses
  or a scope file). Never point extscan at anything else, including from a cloud
  environment, where the traffic leaves from shared infrastructure.
- Reduced coverage must never look clean. A failed or missing tool is a
  `Degradation`, and the service stays unmarked so `resume` retries it.
- Every action goes in the run's `audit.jsonl`. New code that sends anything
  (a request, a query, a command) calls `audit.log` first; `extscan/audit.py`
  lists the event names.
- AI is on in every run unless `--no-llm` or the policy turns it off. A run
  without it records a `Degradation`. The model only suggests: it names
  paths, `safe_paths` in `extscan/llm/analyst.py` vets them, and extscan
  sends a GET. Never let model output choose a host, a method or a severity.
- No credential testing and no disruptive checks. This holds in every
  profile, `aggressive` included. The excluded nuclei tags
  and NSE scripts in `extscan/policy.py` are safety properties with tests in
  `tests/test_safety_invariants.py`.
- Stdlib only at runtime, apart from the `anthropic` SDK in the `llm` extra. Dev tools (ruff, pytest, hypothesis) go in the
  `dev` dependency group.
- Open work is in `todo.md` and `docs/ROADMAP.md`.
