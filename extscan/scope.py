"""Scan scope: what may be touched, what may not.

Two jobs here, and the second is the one that matters once the pipeline starts
looping. First, turn what the operator typed (addresses, CIDRs, a targets
file, a scope file) into a checked target list. Second, re-check every
single target immediately before it is touched -- including targets derived
from tool output.

That second check is not paranoia. Leads come from scanner results, HTTP
redirects and OpenAPI `servers` blocks, all of which are controlled by the
thing being scanned. A host that redirects to 169.254.169.254 or to a
competitor's netblock must not drag the scan along with it.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from . import audit


class ScopeError(Exception):
    """Raised when something would be touched that is not in scope."""


# Listed explicitly rather than using ipaddress' .is_private, which also covers
# the RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24,
# 203.0.113.0/24) and RFC 2544 benchmarking space. Those are not internal
# space, and rejecting them would reject the example scope files and every
# write-up that uses documentation addresses.
_INTERNAL_NETS = [
    ipaddress.ip_network(n) for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
]


def _is_internal(net: ipaddress._BaseNetwork) -> bool:
    return any(
        net.version == internal.version and net.overlaps(internal)
        for internal in _INTERNAL_NETS
    )


def is_internal_address(address: str) -> bool:
    try:
        return _is_internal(ipaddress.ip_network(address))
    except ValueError:
        return False


DEFAULT_MAX_HOSTS = 1024

# A scope file is plain text. A bare line is a target; a `key: value` line is
# a setting. These are the settings, with the spellings accepted for each.
_LIST_SETTINGS = {
    "exclude": "exclude", "excludes": "exclude",
    "hostname": "allow_hostnames", "hostnames": "allow_hostnames",
    "domain": "domains", "domains": "domains",
}
_VALUE_SETTINGS = {
    "name": "engagement", "engagement": "engagement", "client": "client",
    "max-hosts": "max_hosts", "max_hosts": "max_hosts",
    "allow-private": "allow_private", "allow_private": "allow_private",
}
SETTINGS_HELP = "name, client, exclude, hostname, domain, max-hosts, allow-private"

# Scope files used to be JSON. A `.json` file still loads, with these keys.
# `//comment` keys and the old `authorization` block are ignored.
_JSON_KEYS = {"engagement", "client", "targets", "exclude", "allow_hostnames",
              "domains", "max_hosts", "allow_private"}
_JSON_IGNORED = {"authorization"}


def _words(value: str) -> list[str]:
    return value.replace(",", " ").split()


def _is_network(text: str) -> bool:
    try:
        ipaddress.ip_network(text, strict=False)
    except ValueError:
        return False
    return True


def _parse_scope_text(text: str, where: str) -> dict:
    """Parse a scope file into the fields of a Scope.

        # ACME perimeter
        name: ACME perimeter Q4
        203.0.113.0/27
        198.51.100.14
        exclude: 203.0.113.5
        domain: acme.example

    `#` starts a comment. Several values may share a line, separated by
    spaces or commas. An IPv6 address has colons too, so a line is read as a
    setting only when it starts with a known setting name.
    """
    data: dict = {"targets": [], "exclude": [], "allow_hostnames": [], "domains": []}
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        key, colon, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if colon and key in _LIST_SETTINGS:
            data[_LIST_SETTINGS[key]] += _words(value)
        elif colon and key in _VALUE_SETTINGS:
            field_name = _VALUE_SETTINGS[key]
            if field_name == "max_hosts":
                if not value.isdigit():
                    raise ScopeError(f"{where} line {number}: max-hosts needs a number, "
                                     f"not {value!r}")
                data[field_name] = int(value)
            elif field_name == "allow_private":
                if value.lower() not in ("yes", "no", "true", "false"):
                    raise ScopeError(f"{where} line {number}: allow-private is yes or no, "
                                     f"not {value!r}")
                data[field_name] = value.lower() in ("yes", "true")
            else:
                data[field_name] = value
        else:
            for word in _words(line):
                if not _is_network(word):
                    raise ScopeError(
                        f"{where} line {number}: {word!r} is not an IP address, a CIDR "
                        f"or a setting. Settings are `key: value` lines: {SETTINGS_HELP}. "
                        "A host name goes on a `hostname:` or `domain:` line.")
                data["targets"].append(word)
    return data


def _load_json(text: str, p: Path) -> dict:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ScopeError(f"scope file {p} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ScopeError(f"scope file {p} must be a JSON object with a `targets` list")
    unknown = sorted(k for k in data
                     if k not in _JSON_KEYS | _JSON_IGNORED and not k.startswith("//"))
    if unknown:
        raise ScopeError(f"{p} has unknown key(s): {', '.join(unknown)}. "
                         f"Known keys: {', '.join(sorted(_JSON_KEYS))}")
    return data


@dataclass
class Scope:
    engagement: str = ""
    client: str = ""
    targets: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)
    allow_hostnames: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    max_hosts: int = DEFAULT_MAX_HOSTS
    allow_private: bool = False
    source_path: str = ""

    @classmethod
    def load(cls, path: str | Path) -> Scope:
        """Load a scope file: targets one per line, plus `key: value` settings."""
        p = Path(path)
        if not p.exists():
            raise ScopeError(f"scope file not found: {p}")
        try:
            text = p.read_text()
        except UnicodeDecodeError as exc:
            raise ScopeError(f"scope file {p} is not text: {exc}") from exc
        data = _load_json(text, p) if p.suffix.lower() == ".json" else \
            _parse_scope_text(text, str(p))
        if not data.get("targets"):
            raise ScopeError(f"{p} lists no targets")
        scope = cls(
            engagement=str(data.get("engagement", "")) or p.stem,
            client=str(data.get("client", "")),
            targets=[str(t) for t in data["targets"]],
            exclude=[str(t) for t in data.get("exclude", [])],
            allow_hostnames=[h.lower() for h in data.get("allow_hostnames", [])],
            domains=[d.lower().strip().rstrip(".") for d in data.get("domains", [])],
            max_hosts=int(data.get("max_hosts", DEFAULT_MAX_HOSTS)),
            allow_private=bool(data.get("allow_private", False)),
            source_path=str(p),
        )
        scope.validate()
        return scope

    @classmethod
    def from_specs(cls, specs: list[str], *, exclude: list[str] | None = None,
                   name: str = "", allow_private: bool = False,
                   max_hosts: int | None = None) -> Scope:
        """Build a scope from what was typed on the command line.

        Each spec is an address (`203.0.113.10`), a CIDR (`203.0.113.0/27`)
        or a scope file. They combine. A single scope file with nothing added
        keeps its `source_path`, so later stages re-read it and follow edits;
        anything else has no file until the run directory saves one.
        """
        if not specs:
            raise ScopeError("no targets given: pass an address, a CIDR, or a scope file")
        scope = cls()
        loaded: list[Scope] = []
        for spec in specs:
            path = Path(spec)
            if path.is_file():
                other = Scope.load(path)
                loaded.append(other)
                scope.targets += other.targets
                scope.exclude += other.exclude
                scope.allow_hostnames += other.allow_hostnames
                scope.domains += other.domains
                scope.allow_private = scope.allow_private or other.allow_private
                continue
            try:
                ipaddress.ip_network(spec, strict=False)
            except ValueError:
                raise ScopeError(
                    f"{spec!r} is not an IP address, a CIDR, or a file that exists. "
                    "Host names are not scan targets: give the addresses, and put "
                    "names on `hostname:` or `domain:` lines in a scope file."
                ) from None
            scope.targets.append(spec)
        untouched = (len(specs) == 1 and len(loaded) == 1 and not exclude and not name
                     and max_hosts is None and (loaded[0].allow_private or not allow_private))
        if untouched:
            return loaded[0]
        scope.targets = list(dict.fromkeys(scope.targets))
        scope.exclude = list(dict.fromkeys(scope.exclude + list(exclude or [])))
        scope.allow_hostnames = list(dict.fromkeys(scope.allow_hostnames))
        scope.domains = list(dict.fromkeys(scope.domains))
        scope.allow_private = scope.allow_private or allow_private
        if max_hosts is not None:
            scope.max_hosts = max_hosts
        elif loaded:
            scope.max_hosts = max(s.max_hosts for s in loaded)
        scope.client = next((s.client for s in loaded if s.client), "")
        scope.engagement = (name or next((s.engagement for s in loaded), "")
                            or scope.targets[0] + (f" +{len(scope.targets) - 1}"
                                                   if len(scope.targets) > 1 else ""))
        scope.validate()
        return scope

    def to_text(self) -> str:
        """This scope as a scope file."""
        lines = ["# extscan scope file. A bare line is a target. `key: value` lines are",
                 f"# settings: {SETTINGS_HELP}.", ""]
        if self.engagement:
            lines.append(f"name: {self.engagement}")
        if self.client:
            lines.append(f"client: {self.client}")
        lines += ["", *self.targets, ""]
        lines += [f"exclude: {t}" for t in self.exclude]
        lines += [f"hostname: {h}" for h in self.allow_hostnames]
        lines += [f"domain: {d}" for d in self.domains]
        if self.max_hosts != DEFAULT_MAX_HOSTS:
            lines.append(f"max-hosts: {self.max_hosts}")
        if self.allow_private:
            lines.append("allow-private: yes")
        return "\n".join(lines).rstrip() + "\n"

    def save(self, path: str | Path) -> None:
        """Write this scope as a scope file and make it the source."""
        Path(path).write_text(self.to_text())
        self.source_path = str(path)

    def validate(self) -> None:
        """Parse every network now, so a typo fails before any packet is sent."""
        for spec in self.targets + self.exclude:
            try:
                ipaddress.ip_network(spec, strict=False)
            except ValueError as exc:
                raise ScopeError(f"bad target/exclude entry {spec!r}: {exc}") from exc
        if not self.allow_private:
            for net in self._networks(self.targets):
                if _is_internal(net):
                    raise ScopeError(
                        f"target {net} is internal/loopback address space. On an "
                        "external scan that usually means a typo. If you mean it, "
                        "pass --allow-private (or put `allow-private: yes` in the scope file)."
                    )
        n = self.host_count()
        if n > self.max_hosts:
            raise ScopeError(
                f"scope expands to {n} hosts, over max_hosts={self.max_hosts}. "
                "Pass --max-hosts (or put `max-hosts: N` in the scope file) "
                "to raise it deliberately, or narrow the targets."
            )

    @staticmethod
    def _networks(specs: list[str]) -> list[ipaddress._BaseNetwork]:
        return [ipaddress.ip_network(s, strict=False) for s in specs]

    def host_count(self) -> int:
        return sum(1 for _ in self._iter_hosts())

    def _iter_hosts(self):
        seen: set[str] = set()
        for net in self._networks(self.targets):
            for addr in net.hosts():
                s = str(addr)
                if s in seen or self.is_excluded(s):
                    continue
                seen.add(s)
                yield s

    def hosts(self) -> list[str]:
        return list(self._iter_hosts())

    def nmap_target_args(self) -> list[str]:
        """Hand nmap the CIDRs plus --exclude, rather than a huge host list."""
        args = list(self.targets)
        if self.exclude:
            args += ["--exclude", ",".join(self.exclude)]
        return args

    def is_excluded(self, host: str) -> bool:
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            return False
        return any(addr in net for net in self._networks(self.exclude))

    def contains(self, host: str) -> bool:
        """True if `host` is an in-scope IP, or an explicitly allowed hostname."""
        host = (host or "").strip().strip("[]")
        if not host:
            return False
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            return host.lower() in self.allow_hostnames
        if self.is_excluded(host):
            return False
        return any(addr in net for net in self._networks(self.targets))

    def assert_host(self, host: str, context: str = "") -> None:
        if not self.contains(host):
            where = f" ({context})" if context else ""
            audit.log("scope.refused", target=host, context=context)
            raise ScopeError(
                f"refusing to touch {host!r}{where}: not in scope. "
                "If this came from scanner output or a redirect, treat it as a "
                "finding to report, not a target to follow."
            )

    def assert_dns_name(self, name: str, context: str = "") -> str:
        """Gate a DNS query name. Returns the name normalised, or raises.

        A name passes when it is a `domains` entry or sits under one at a
        label boundary, so `evilexample.com` is not under `example.com`.
        This is consent to enumerate names only. It never makes the
        addresses those names resolve to scannable.
        """
        normal = (name or "").strip().lower()
        if normal.endswith("."):
            normal = normal[:-1]
        if normal and any(normal == d or normal.endswith("." + d) for d in self.domains):
            return normal
        where = f" ({context})" if context else ""
        audit.log("scope.refused", target=name, context=context or "dns query")
        raise ScopeError(
            f"refusing DNS query for {name!r}{where}: not under any scope domain. "
            "A name found in a DNS answer is a finding to report, not a zone to query."
        )

    def assert_url(self, url: str, context: str = "") -> str:
        """Scope-check a URL before fetching it. Returns the host on success."""
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise ScopeError(f"refusing non-HTTP(S) URL {url!r} ({parts.scheme or 'no scheme'})")
        host = (parts.hostname or "").strip()
        if not host:
            raise ScopeError(f"refusing URL with no host: {url!r}")
        self.assert_host(host, context or f"url {url}")
        return host

    def summary(self) -> dict:
        return {
            "engagement": self.engagement,
            "client": self.client,
            "targets": self.targets,
            "exclude": self.exclude,
            "domains": self.domains,
            "host_count": self.host_count(),
            "source_path": self.source_path,
        }
