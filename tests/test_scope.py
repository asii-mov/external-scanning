"""Scope and authorisation enforcement.

These are the tests that matter most: a bug here means scanning something
nobody authorised.
"""

import json
import tempfile
import unittest
from pathlib import Path

from extscan.scope import Scope, ScopeError

BASE = {
    "engagement": "test",
    "client": "Test Client",
    "targets": ["203.0.113.0/29"],
}


def write_scope(**overrides) -> str:
    data = {**BASE, **overrides}
    path = Path(tempfile.mkdtemp()) / "scope.json"
    path.write_text(json.dumps(data))
    return str(path)


class TestScopeLoading(unittest.TestCase):
    def test_loads_valid_scope(self):
        scope = Scope.load(write_scope())
        self.assertEqual(scope.engagement, "test")

    def test_targets_are_the_only_required_key(self):
        path = Path(tempfile.mkdtemp()) / "perimeter.json"
        path.write_text(json.dumps({"targets": ["203.0.113.7"]}))
        scope = Scope.load(path)
        self.assertEqual(scope.hosts(), ["203.0.113.7"])
        self.assertEqual(scope.engagement, "perimeter")   # named after the file

    def test_old_authorization_block_is_ignored(self):
        scope = Scope.load(write_scope(authorization={
            "reference": "T", "window_end": "2020-01-01T00:00:00Z"}))
        self.assertTrue(scope.contains("203.0.113.1"))

    def test_unknown_key_is_reported(self):
        with self.assertRaises(ScopeError) as cm:
            Scope.load(write_scope(exclued=["203.0.113.5"]))
        self.assertIn("exclued", str(cm.exception))

    def test_refuses_empty_targets(self):
        with self.assertRaises(ScopeError):
            Scope.load(write_scope(targets=[]))

    def test_refuses_malformed_cidr(self):
        with self.assertRaises(ScopeError) as cm:
            Scope.load(write_scope(targets=["203.0.113.0/99"]))
        self.assertIn("bad target", str(cm.exception))

    def test_refuses_private_range_unless_opted_in(self):
        with self.assertRaises(ScopeError) as cm:
            Scope.load(write_scope(targets=["10.0.0.0/24"]))
        self.assertIn("allow-private", str(cm.exception))
        # Explicit opt-in is honoured.
        scope = Scope.load(write_scope(targets=["10.0.0.0/30"], allow_private=True))
        self.assertTrue(scope.contains("10.0.0.1"))

    def test_refuses_scope_larger_than_max_hosts(self):
        with self.assertRaises(ScopeError) as cm:
            Scope.load(write_scope(targets=["203.0.113.0/24"], max_hosts=10))
        self.assertIn("max_hosts", str(cm.exception))

    def test_missing_file(self):
        with self.assertRaises(ScopeError):
            Scope.load("/nonexistent/scope.json")


class TestScopeMembership(unittest.TestCase):
    def setUp(self):
        self.scope = Scope.load(write_scope(
            targets=["203.0.113.0/29", "198.51.100.14/32"],
            exclude=["203.0.113.5"],
            allow_hostnames=["www.example-client.test"],
        ))

    def test_in_scope_addresses(self):
        for ip in ("203.0.113.1", "203.0.113.6", "198.51.100.14"):
            self.assertTrue(self.scope.contains(ip), ip)

    def test_out_of_scope_addresses(self):
        for ip in ("203.0.113.9", "198.51.100.15", "192.0.2.1", "8.8.8.8"):
            self.assertFalse(self.scope.contains(ip), ip)

    def test_exclusion_wins_over_target_range(self):
        self.assertFalse(self.scope.contains("203.0.113.5"))
        self.assertNotIn("203.0.113.5", self.scope.hosts())

    def test_hostnames_only_when_allowlisted(self):
        self.assertTrue(self.scope.contains("www.example-client.test"))
        self.assertTrue(self.scope.contains("WWW.EXAMPLE-CLIENT.TEST"))
        self.assertFalse(self.scope.contains("api.example-client.test"))

    def test_garbage_is_not_in_scope(self):
        for junk in ("", "   ", "not-a-host", "999.999.999.999", None):
            self.assertFalse(self.scope.contains(junk), repr(junk))

    def test_assert_host_raises_with_guidance(self):
        with self.assertRaises(ScopeError) as cm:
            self.scope.assert_host("8.8.8.8", context="redirect target")
        message = str(cm.exception)
        self.assertIn("8.8.8.8", message)
        self.assertIn("redirect target", message)

    def test_nmap_target_args_include_exclusions(self):
        args = self.scope.nmap_target_args()
        self.assertIn("--exclude", args)
        self.assertIn("203.0.113.5", args)


class TestUrlScoping(unittest.TestCase):
    """The SSRF guard for URLs derived from scanner output."""

    def setUp(self):
        self.scope = Scope.load(write_scope(targets=["203.0.113.0/29"]))

    def test_accepts_in_scope_url(self):
        host = self.scope.assert_url("https://203.0.113.2:8443/swagger.json")
        self.assertEqual(host, "203.0.113.2")

    def test_rejects_cloud_metadata_endpoint(self):
        # The canonical hostile redirect target.
        with self.assertRaises(ScopeError):
            self.scope.assert_url("http://169.254.169.254/latest/meta-data/")

    def test_rejects_localhost_and_offscope(self):
        for url in ("http://127.0.0.1:8080/", "https://evil.test/x",
                    "http://[::1]/", "https://203.0.113.99/"):
            with self.assertRaises(ScopeError, msg=url):
                self.scope.assert_url(url)

    def test_rejects_non_http_schemes(self):
        for url in ("file:///etc/passwd", "gopher://203.0.113.2/",
                    "ftp://203.0.113.2/", "203.0.113.2/no-scheme"):
            with self.assertRaises(ScopeError, msg=url):
                self.scope.assert_url(url)

    def test_rejects_url_with_no_host(self):
        with self.assertRaises(ScopeError):
            self.scope.assert_url("http:///just-a-path")


class TestScopeFromCommandLine(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def test_single_address(self):
        scope = Scope.from_specs(["203.0.113.10"])
        self.assertEqual(scope.hosts(), ["203.0.113.10"])
        self.assertEqual(scope.source_path, "")

    def test_cidr_and_exclude(self):
        scope = Scope.from_specs(["203.0.113.8/30"], exclude=["203.0.113.9"])
        self.assertEqual(scope.hosts(), ["203.0.113.10"])
        self.assertFalse(scope.contains("203.0.113.9"))

    def test_scope_file_with_comments(self):
        path = self.tmp / "targets.txt"
        path.write_text("# perimeter\n203.0.113.10  # web\n\n198.51.100.14, 198.51.100.15\n")
        scope = Scope.from_specs([str(path)])
        self.assertEqual(scope.targets, ["203.0.113.10", "198.51.100.14", "198.51.100.15"])

    def test_file_and_address_combine(self):
        path = self.tmp / "targets.txt"
        path.write_text("203.0.113.10\n")
        scope = Scope.from_specs([str(path), "198.51.100.14", "203.0.113.10"])
        self.assertEqual(scope.targets, ["203.0.113.10", "198.51.100.14"])

    def test_lone_json_scope_file_stays_the_source(self):
        path = write_scope()
        self.assertEqual(Scope.from_specs([path]).source_path, path)

    def test_json_scope_file_plus_exclude_keeps_its_fields(self):
        path = write_scope(allow_hostnames=["www.test"], max_hosts=300,
                           exclude=["203.0.113.5"])
        scope = Scope.from_specs([path], exclude=["203.0.113.77"])
        self.assertEqual(scope.source_path, "")
        self.assertEqual(scope.allow_hostnames, ["www.test"])
        self.assertEqual(scope.max_hosts, 300)
        self.assertFalse(scope.contains("203.0.113.77"))
        self.assertFalse(scope.contains("203.0.113.5"))   # the file's own exclude

    def test_host_name_is_refused(self):
        with self.assertRaises(ScopeError) as cm:
            Scope.from_specs(["example.com"])
        self.assertIn("not an IP address", str(cm.exception))

    def test_no_targets_is_refused(self):
        with self.assertRaises(ScopeError):
            Scope.from_specs([])

    def test_empty_targets_file_is_refused(self):
        path = self.tmp / "targets.txt"
        path.write_text("# nothing yet\n")
        with self.assertRaises(ScopeError):
            Scope.from_specs([str(path)])

    def test_internal_target_needs_allow_private(self):
        with self.assertRaises(ScopeError) as cm:
            Scope.from_specs(["192.168.1.1"])
        self.assertIn("--allow-private", str(cm.exception))
        self.assertTrue(Scope.from_specs(["192.168.1.1"], allow_private=True)
                        .contains("192.168.1.1"))

    def test_max_hosts_still_applies(self):
        with self.assertRaises(ScopeError):
            Scope.from_specs(["203.0.0.0/16"])
        self.assertEqual(Scope.from_specs(["203.0.113.0/24"], max_hosts=254).host_count(), 254)

    def test_saved_scope_round_trips(self):
        scope = Scope.from_specs(["203.0.113.8/30"], exclude=["203.0.113.9"], name="edge")
        scope.save(self.tmp / "scope.txt")
        again = Scope.load(scope.source_path)
        self.assertEqual(again.to_text(), scope.to_text())
        self.assertEqual((again.engagement, again.targets, again.exclude),
                         ("edge", ["203.0.113.8/30"], ["203.0.113.9"]))


class TestScopeTextFile(unittest.TestCase):
    def load(self, text: str, name: str = "scope.txt") -> Scope:
        path = Path(tempfile.mkdtemp()) / name
        path.write_text(text)
        return Scope.load(path)

    def test_targets_and_settings(self):
        scope = self.load("""
            # ACME
            name: ACME perimeter Q4
            client: ACME Corporation

            203.0.113.0/27
            198.51.100.14

            exclude: 203.0.113.5, 203.0.113.6
            Hostname: WWW.acme.example
            domain: acme.example.   # trailing dot is dropped
            max-hosts: 256
        """)
        self.assertEqual(scope.engagement, "ACME perimeter Q4")
        self.assertEqual(scope.client, "ACME Corporation")
        self.assertEqual(scope.targets, ["203.0.113.0/27", "198.51.100.14"])
        self.assertEqual(scope.exclude, ["203.0.113.5", "203.0.113.6"])
        self.assertEqual(scope.allow_hostnames, ["www.acme.example"])
        self.assertEqual(scope.domains, ["acme.example"])
        self.assertEqual(scope.max_hosts, 256)
        self.assertFalse(scope.contains("203.0.113.5"))

    def test_only_targets_are_required(self):
        scope = self.load("203.0.113.7\n", name="perimeter.txt")
        self.assertEqual(scope.hosts(), ["203.0.113.7"])
        self.assertEqual(scope.engagement, "perimeter")   # named after the file

    def test_ipv6_target_is_not_taken_for_a_setting(self):
        scope = self.load("2001:db8::1\nfe80::1\nallow-private: yes\n")
        self.assertEqual(scope.targets, ["2001:db8::1", "fe80::1"])

    def test_allow_private_setting(self):
        self.assertTrue(self.load("127.0.0.2\nallow-private: yes\n").contains("127.0.0.2"))
        with self.assertRaises(ScopeError):
            self.load("127.0.0.2\nallow-private: no\n")

    def test_unknown_setting_names_the_line(self):
        with self.assertRaises(ScopeError) as cm:
            self.load("203.0.113.7\nexclued: 203.0.113.5\n")
        self.assertIn("line 2", str(cm.exception))
        self.assertIn("exclude", str(cm.exception))     # lists the real settings

    def test_host_name_as_target_is_refused(self):
        with self.assertRaises(ScopeError) as cm:
            self.load("www.acme.example\n")
        self.assertIn("hostname:", str(cm.exception))

    def test_bad_setting_values_are_refused(self):
        for line in ("max-hosts: lots", "allow-private: maybe", "exclude: nonsense"):
            with self.assertRaises(ScopeError, msg=line):
                self.load(f"203.0.113.7\n{line}\n")

    def test_example_files_load(self):
        root = Path(__file__).resolve().parent.parent / "examples"
        example = Scope.load(root / "scope.example.txt")
        self.assertEqual(example.domains, ["acme.example"])
        self.assertEqual(example.max_hosts, 256)
        self.assertEqual(Scope.load(root / "lab" / "scope.txt").hosts(), ["127.0.0.2"])

    def test_json_scope_file_still_loads(self):
        self.assertEqual(Scope.load(write_scope()).targets, ["203.0.113.0/29"])



class TestHostExpansion(unittest.TestCase):
    def test_expands_cidr_without_network_and_broadcast(self):
        scope = Scope.load(write_scope(targets=["203.0.113.0/29"]))
        hosts = scope.hosts()
        self.assertNotIn("203.0.113.0", hosts)
        self.assertNotIn("203.0.113.7", hosts)
        self.assertIn("203.0.113.1", hosts)

    def test_single_host_target(self):
        scope = Scope.load(write_scope(targets=["198.51.100.14/32"]))
        self.assertEqual(scope.hosts(), ["198.51.100.14"])

    def test_overlapping_targets_deduplicate(self):
        scope = Scope.load(write_scope(targets=["203.0.113.0/29", "203.0.113.0/30"]))
        hosts = scope.hosts()
        self.assertEqual(len(hosts), len(set(hosts)))


if __name__ == "__main__":
    unittest.main()
