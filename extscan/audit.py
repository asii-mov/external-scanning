"""Audit log: one line per action, so a run can be accounted for afterwards.

`<run>/audit.jsonl` records who invoked extscan and how, each stage, every
external command, and every request extscan itself sends: HTTP, TLS, SNMP,
DNS, browser and model calls, plus every target the scope check refused. It
answers "what exactly did this tool send, to whom, and when", which is the
question a target's owner asks.

The log is append-only JSON lines. `commands.jsonl` keeps the fuller record
of external commands (output paths, stderr); this file is the timeline that
ties everything together.

The network code has no handle on the run directory, so the sink is a module
global: the CLI and each pipeline stage `attach()` the run they are working
on. With nothing attached, `log()` does nothing, which is what unit tests of
a single adapter want.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import functools
import getpass
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path

FILENAME = "audit.jsonl"

_lock = threading.Lock()
_sink: Path | None = None
_warned = False


def attach(run_dir: str | Path | None) -> Path | None:
    """Send events to this run directory. Returns the previous one."""
    global _sink
    previous, _sink = _sink, (Path(run_dir) if run_dir else None)
    return previous


def log_to(run_dir: str | Path, action: str, **fields) -> None:
    """Append one event to a run's audit log. Never raises: losing the scan
    to a logging error would be worse, so a write failure is reported once."""
    global _warned
    if not Path(run_dir).is_dir():      # the run was deleted; nothing to account for
        return
    now = time.time()
    stamp = dt.datetime.fromtimestamp(now, dt.timezone.utc).isoformat(timespec="milliseconds")
    record = {"ts": stamp.replace("+00:00", "Z"), "action": action,
              **{k: v for k, v in fields.items() if v not in (None, "", [], {})}}
    try:
        line = json.dumps(record, default=str)
        with _lock, (Path(run_dir) / FILENAME).open("a") as fh:
            fh.write(line + "\n")
    except (OSError, ValueError) as exc:
        if not _warned:
            _warned = True
            print(f"  ! audit log not written: {exc}", file=sys.stderr)


def log(action: str, **fields) -> None:
    """Append one event to the attached run's audit log, if there is one."""
    if _sink is not None:
        log_to(_sink, action, **fields)


def invocation(run_dir: str | Path, argv: list[str], version: str) -> None:
    """Record who ran which command line, and make this run the sink."""
    attach(run_dir)
    user = "unknown"
    with contextlib.suppress(Exception):
        user = getpass.getuser()
    log("cli.invoke", argv=["extscan", *argv], user=user, uid=getattr(os, "geteuid", int)(),
        host=socket.gethostname(), pid=os.getpid(), cwd=str(Path.cwd()), extscan_version=version)


def stage(name: str):
    """Decorate a pipeline stage `f(store, ...)`: its start, end and outcome
    are logged, and everything it sends is attributed to its run."""
    def wrap(fn):
        @functools.wraps(fn)
        def inner(store, *args, **kwargs):
            previous = attach(store.path)
            started = time.time()
            log("stage.start", stage=name)
            try:
                result = fn(store, *args, **kwargs)
            except BaseException as exc:
                log("stage.end", stage=name, outcome="failed",
                    error=f"{type(exc).__name__}: {exc}"[:300],
                    duration=round(time.time() - started, 3))
                raise
            else:
                log("stage.end", stage=name, outcome="ok",
                    duration=round(time.time() - started, 3))
                return result
            finally:
                # Hand back to whoever was attached (the CLI, or nothing in a
                # test), so a finished run's directory is not written to later.
                attach(previous)
        return inner
    return wrap


def read(run_dir: str | Path) -> list[dict]:
    path = Path(run_dir) / FILENAME
    if not path.exists():
        return []
    out = []
    for line in path.read_text().splitlines():
        with contextlib.suppress(json.JSONDecodeError):
            if line.strip():
                out.append(json.loads(line))
    return out
