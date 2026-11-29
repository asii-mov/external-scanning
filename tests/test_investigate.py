"""The AI stage: the model reads the results, picks further requests, reviews findings.

AI runs in every scan unless it is switched off, and a run without it must say so.
"""

import contextlib
import io
import json
import os
import shutil
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar
from unittest import mock

from extscan import audit, cli, pipeline
from extscan.llm import LLMClient, LLMUnavailable
from extscan.llm.analyst import LLM_SOURCE, safe_paths
from extscan.llm.providers import build_provider
from extscan.models import Finding, Service
from extscan.policy import LLMPolicy, Policy
from extscan.resilience import CircuitBreaker, RetryPolicy
from extscan.runner import Runner
from extscan.scope import Scope
from tests.test_llm import FakeProvider


def reply(*paths: str, summary: str = "An admin console is exposed.") -> str:
    return json.dumps({"summary": summary, "severity_opinion": "high",
                       "reasoning": "r", "suggested_followups": list(paths)})


class _Handler(BaseHTTPRequestHandler):
    hits: ClassVar[list[str]] = []

    def do_GET(self):
        type(self).hits.append(self.path)
        self.send_response(200 if self.path == "/admin" else 404)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<title>Admin</title>console")

    def log_message(self, *args):
        pass


class TestSafePaths(unittest.TestCase):
    def test_plain_paths_pass(self):
        self.assertEqual(safe_paths(["/admin", "/api/v1/status", "/backup.zip"], set(), 8),
                         ["/admin", "/api/v1/status", "/backup.zip"])

    def test_takes_the_path_and_drops_commentary(self):
        self.assertEqual(safe_paths(["`/admin` - the console linked from the home page"],
                                    set(), 8), ["/admin"])

    def test_anything_that_is_not_a_bare_path_is_dropped(self):
        hostile = ["http://203.0.113.9/x", "//203.0.113.9/x", "/a?id=1", "/a#frag",
                   "/a/../../etc/passwd", "/a%2e%2e/b", "/a\\b", "admin", "", "/",
                   "/" + "a" * 200, "/a b", "/a;rm"]
        self.assertEqual(safe_paths(hostile, set(), 20), ["/a"])   # from "/a b"

    def test_state_changing_paths_are_dropped(self):
        risky = ["/logout", "/api/users/delete", "/admin/reset-password", "/cmd",
                 "/api/v1/shutdown", "/install.php", "/user/3/remove"]
        self.assertEqual(safe_paths(risky, set(), 20), [])

    def test_known_and_duplicate_paths_are_dropped(self):
        self.assertEqual(safe_paths(["/.env", "/admin", "/admin", "/robots.txt/"],
                                    {"/.env", "/robots.txt"}, 8), ["/admin"])

    def test_limit_applies(self):
        self.assertEqual(len(safe_paths([f"/p{i}" for i in range(30)], set(), 8)), 8)


class InvestigateTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.addCleanup(audit.attach, None)
        _Handler.hits = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.port = self.server.server_port
        self.scope = Scope.from_specs(["127.0.0.1"], allow_private=True)
        self.policy = Policy()
        self.store = pipeline.init_run(str(self.tmp / "runs"), self.scope, self.policy,
                                       run_id="r")
        self.store.save_services([Service(host="127.0.0.1", port=self.port, proto="tcp",
                                          name="http")])
        self.store.add_findings([
            Finding(title="Exposed /.env", severity="high", host="127.0.0.1",
                    port=self.port, source="extscan:http", evidence="DB_PASSWORD=hunter2"),
            Finding(title="Server header", severity="info", host="127.0.0.1",
                    port=self.port, source="extscan:http", evidence="nginx"),
        ])
        self.runner = Runner(self.store)

    def client(self, script) -> LLMClient:
        self.provider = FakeProvider(script)
        return LLMClient(
            provider=self.provider,
            breaker=CircuitBreaker(name="t", failure_threshold=2, cooldown=600),
            retry_policy=RetryPolicy(attempts=1, base_delay=0.0, jitter=0.0, total_budget=1.0))

    def run_stage(self, llm):
        with contextlib.redirect_stdout(io.StringIO()):
            return pipeline.investigate(self.store, self.scope, self.policy, self.runner,
                                        llm=llm)

    def sources(self) -> list[str]:
        return [f.source for f in self.store.findings()]


class TestInvestigate(InvestigateTestCase):
    def test_model_chosen_path_is_requested_and_recorded(self):
        out = self.run_stage(self.client([reply("/admin")]))
        self.assertEqual(_Handler.hits, ["/admin"])
        self.assertEqual(out["paths_requested"], 1)
        fetched = [f for f in self.store.findings() if f.source == "extscan:web_paths"]
        self.assertEqual(len(fetched), 1)
        self.assertTrue(fetched[0].review_required)
        lead = self.store.leads("done")[0]
        self.assertEqual((lead.origin, lead.url),
                         ("llm-analysis", f"http://127.0.0.1:{self.port}/admin"))

    def test_model_cannot_send_a_request_off_the_service(self):
        self.run_stage(self.client([reply("http://203.0.113.9/x", "//203.0.113.9/",
                                          "/logout", "/users/delete", "/a?b=1")]))
        self.assertEqual(_Handler.hits, [])
        self.assertEqual(self.store.leads(), [])

    def test_model_sees_findings_with_secrets_redacted(self):
        self.run_stage(self.client([reply()]))
        prompt = self.provider.calls[0][1]
        self.assertIn("Exposed /.env", prompt)
        self.assertNotIn("hunter2", prompt)

    def test_serious_findings_are_reviewed(self):
        out = self.run_stage(self.client([reply(), reply(summary="Credentials are public.")]))
        self.assertEqual(out["findings_unreviewed"], 0)
        notes = [f for f in self.store.findings() if f.source == LLM_SOURCE]
        self.assertEqual({f.severity for f in notes}, {"info"})
        self.assertTrue(any("Exposed /.env" in f.title for f in notes))
        self.assertFalse(any("Server header" in f.title for f in notes))   # info: not reviewed

    def test_rerun_does_not_ask_again(self):
        llm = self.client([reply("/admin"), reply()])
        self.run_stage(llm)
        calls, hits = len(self.provider.calls), list(_Handler.hits)
        self.run_stage(llm)
        self.assertEqual((len(self.provider.calls), _Handler.hits), (calls, hits))

    def test_dead_model_is_a_coverage_gap_and_is_retried(self):
        out = self.run_stage(self.client([LLMUnavailable("down"), LLMUnavailable("down")]))
        self.assertEqual((out["services_missed"], out["findings_unreviewed"]), (1, 1))
        gaps = [d for d in self.store.degradations() if d.stage == "investigate"]
        self.assertEqual(len(gaps), 1)
        self.assertIn("1 web service(s) and 1 serious finding(s)", gaps[0].impact)
        # Nothing was marked done, so a working model picks it all up.
        out = self.run_stage(self.client([reply("/admin"), reply()]))
        self.assertEqual((out["services_missed"], out["findings_unreviewed"]), (0, 0))
        self.assertEqual([d for d in self.store.degradations() if d.stage == "investigate"], [])
        self.assertEqual(_Handler.hits, ["/admin"])

    def test_no_model_does_nothing(self):
        self.assertEqual(self.run_stage(None), {"skipped": "no model"})
        self.assertEqual(_Handler.hits, [])

    def test_dry_run_sends_nothing_to_the_model(self):
        self.runner = Runner(self.store, dry_run=True)
        self.run_stage(self.client([reply("/admin")]))
        self.assertEqual((self.provider.calls, _Handler.hits), ([], []))

    def test_requests_and_model_calls_are_in_the_audit_log(self):
        self.run_stage(self.client([reply("/admin"), reply()]))
        actions = [e["action"] for e in audit.read(self.store.path)]
        self.assertIn("llm.request", actions)
        self.assertIn("http.request", actions)
        self.assertEqual(actions.count("stage.start"), 1)


class TestAiIsOnUnlessSwitchedOff(InvestigateTestCase):
    def cli(self, *argv: str) -> str:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            cli.main(["--runs-dir", str(self.tmp / "runs"), *argv])
        return out.getvalue()

    def llm_gaps(self):
        return [d for d in self.store.degradations() if d.stage == "llm"]

    def test_no_credentials_is_a_serious_gap_not_a_quiet_skip(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            out = self.cli("investigate", "r")
        self.assertIn("AI analysis cannot run", out)
        gap, = self.llm_gaps()
        self.assertEqual(gap.severity, "serious")
        self.assertIn("ANTHROPIC_API_KEY", gap.reason + gap.remedy)

    def test_no_llm_flag_is_recorded(self):
        out = self.cli("--no-llm", "investigate", "r")
        self.assertIn("AI analysis is off", out)
        gap, = self.llm_gaps()
        self.assertIn("--no-llm", gap.reason)

    def test_working_model_clears_the_gap(self):
        self.cli("--no-llm", "investigate", "r")
        with mock.patch("extscan.llm.build_client",
                        return_value=self.client([reply("/admin"), reply()])):
            self.cli("investigate", "r")
        self.assertEqual(self.llm_gaps(), [])
        self.assertEqual(_Handler.hits, ["/admin"])

    def test_dry_run_records_no_gap(self):
        self.cli("--dry-run", "investigate", "r")
        self.assertEqual(self.llm_gaps(), [])


class TestAutoProvider(unittest.TestCase):
    def pick(self, env: dict, **policy) -> str:
        with mock.patch.dict(os.environ, env, clear=True):
            return build_provider(LLMPolicy(**policy)).name

    def test_api_key_selects_the_claude_api(self):
        self.assertEqual(self.pick({"ANTHROPIC_API_KEY": "k"}), "anthropic")

    def test_aws_region_and_identity_select_bedrock(self):
        self.assertEqual(self.pick({"AWS_REGION": "eu-west-2", "AWS_PROFILE": "p"}), "bedrock")

    def test_nothing_configured_says_how_to_fix_it(self):
        with mock.patch.dict(os.environ, {}, clear=True), \
                self.assertRaises(LLMUnavailable) as cm:
            build_provider(LLMPolicy())
        self.assertIn("ANTHROPIC_API_KEY", str(cm.exception))
        self.assertIn("--no-llm", str(cm.exception))

    def test_switched_off_yields_no_provider(self):
        self.assertIsNone(build_provider(LLMPolicy(enabled=False)))


if __name__ == "__main__":
    unittest.main()
