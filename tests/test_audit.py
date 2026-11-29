"""The audit log: every action extscan takes in a run is on record."""

import contextlib
import io
import json
import shutil
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from extscan import audit, cli, pipeline
from extscan.policy import HttpPolicy, Policy
from extscan.scope import Scope, ScopeError
from extscan.store import Store
from extscan.tools import net


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/away":
            self.send_response(302)
            self.send_header("Location", "http://203.0.113.99/elsewhere")
            self.end_headers()
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


class AuditTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.addCleanup(audit.attach, None)
        self.runs = self.tmp / "runs"

    def cli(self, *argv: str) -> int:
        with contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            return cli.main(["--runs-dir", str(self.runs), *argv])

    def events(self, run: str = "r") -> list[dict]:
        return audit.read(self.runs / run)

    def actions(self, run: str = "r") -> list[str]:
        return [e["action"] for e in self.events(run)]


class TestRunIsOnRecord(AuditTestCase):
    def test_dry_run_records_who_what_and_each_stage(self):
        self.assertEqual(self.cli("--dry-run", "quick", "203.0.113.10", "--id", "r"), 0)
        events = self.events()
        self.assertEqual([e["action"] for e in events[:2]], ["cli.invoke", "run.create"])
        created = next(e for e in events if e["action"] == "run.create")
        self.assertEqual(created["targets"], ["203.0.113.10"])
        self.assertEqual(created["profile"], "quick")
        invoke = next(e for e in events if e["action"] == "cli.invoke")
        self.assertEqual(invoke["argv"][:3], ["extscan", "--runs-dir", str(self.runs)])
        self.assertIn("user", invoke)
        self.assertIn("host", invoke)
        for stage in ("discover", "probe", "chase", "screenshot", "report"):
            self.assertIn({"stage.start": stage},
                          [{e["action"]: e.get("stage")} for e in events], stage)
        ends = [e for e in events if e["action"] == "stage.end"]
        self.assertTrue(all(e["outcome"] == "ok" for e in ends))

    def test_commands_are_in_the_timeline(self):
        self.cli("--dry-run", "quick", "203.0.113.10", "--id", "r")
        commands = [e for e in self.events() if e["action"] == "command"]
        self.assertTrue(commands)
        self.assertEqual(commands[0]["argv"][0], "nmap")
        self.assertIn("203.0.113.10", commands[0]["argv"])
        self.assertEqual(commands[0]["error"], "dry-run: not executed")

    def test_events_are_timestamped_and_ordered(self):
        self.cli("--dry-run", "quick", "203.0.113.10", "--id", "r")
        stamps = [e["ts"] for e in self.events()]
        self.assertTrue(all(s.endswith("Z") for s in stamps))
        self.assertEqual(stamps, sorted(stamps))

    def test_later_invocations_append(self):
        self.cli("init", "203.0.113.10", "--id", "r")
        self.cli("note", "r", "--title", "seen by hand")
        invokes = [e for e in self.events() if e["action"] == "cli.invoke"]
        self.assertEqual(len(invokes), 2)
        self.assertIn("note", invokes[1]["argv"])

    def test_reading_a_run_is_not_an_action(self):
        self.cli("init", "203.0.113.10", "--id", "r")
        before = len(self.events())
        for command in ("status", "findings", "gaps", "log"):
            self.cli(command, "r")
        self.assertEqual(len(self.events()), before)

    def test_failed_stage_is_recorded(self):
        store = Store.create(self.runs, "x", run_id="r")

        @audit.stage("probe")
        def boom(store):
            raise RuntimeError("tool fell over")

        with self.assertRaises(RuntimeError):
            boom(store)
        end = self.events()[-1]
        self.assertEqual((end["action"], end["outcome"]), ("stage.end", "failed"))
        self.assertIn("tool fell over", end["error"])

    def test_log_command_filters(self):
        self.cli("--dry-run", "quick", "203.0.113.10", "--id", "r")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.main(["--runs-dir", str(self.runs), "--json", "log", "r", "--action", "command"])
        rows = json.loads(out.getvalue())
        self.assertTrue(rows)
        self.assertEqual({r["action"] for r in rows}, {"command"})


class TestRequestsAreOnRecord(AuditTestCase):
    def setUp(self):
        super().setUp()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        self.scope = Scope.from_specs(["127.0.0.1"], allow_private=True)
        self.store = pipeline.init_run(str(self.runs), self.scope, Policy(), run_id="r")
        audit.attach(self.store.path)

    def test_http_request_and_status(self):
        net.fetch(f"{self.base}/", self.scope, HttpPolicy())
        event = self.events()[-1]
        self.assertEqual(event["action"], "http.request")
        self.assertEqual((event["method"], event["url"], event["status"]),
                         ("GET", f"{self.base}/", 200))

    def test_off_scope_redirect_is_recorded_as_refused(self):
        response = net.fetch(f"{self.base}/away", self.scope, HttpPolicy())
        self.assertIn("scope refusal", response.error)
        hop, refused = self.events()[-2:]
        self.assertEqual((hop["action"], hop["status"]), ("http.request", 302))
        self.assertEqual(hop["location"], "http://203.0.113.99/elsewhere")
        self.assertEqual((refused["action"], refused["target"]),
                         ("scope.refused", "203.0.113.99"))

    def test_unreachable_target_is_still_recorded(self):
        self.server.shutdown()
        self.server.server_close()
        net.fetch(f"{self.base}/", self.scope, HttpPolicy(timeout_sec=2))
        event = self.events()[-1]
        self.assertEqual(event["action"], "http.request")
        self.assertIn("error", event)

    def test_dns_refusal_is_recorded(self):
        with self.assertRaises(ScopeError):
            self.scope.assert_dns_name("other.example")
        self.assertEqual(self.events()[-1]["target"], "other.example")


class TestSinkIsQuietWhenUnattached(AuditTestCase):
    def test_no_run_no_file(self):
        audit.attach(None)
        audit.log("http.request", url="http://203.0.113.1/")
        self.assertEqual(list(self.tmp.rglob(audit.FILENAME)), [])

    def test_deleted_run_does_not_raise(self):
        audit.attach(self.tmp / "gone")
        audit.log("http.request", url="http://203.0.113.1/")

    def test_stage_restores_the_previous_sink(self):
        store = Store.create(self.runs, "x", run_id="r")
        audit.attach(None)
        audit.stage("probe")(lambda store: None)(store)
        audit.log("http.request", url="http://203.0.113.1/")
        self.assertEqual(self.actions(), ["stage.start", "stage.end"])


if __name__ == "__main__":
    unittest.main()
