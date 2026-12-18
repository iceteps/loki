#!/usr/bin/env python3
"""RoE scope gate for kali-mcp: refuse a command whose target is outside the engagement scope.

The normalization, the glob/CIDR matching, the precedence
(forbidden-destination -> sensitive-TLD -> out-of-scope -> in-scope allowlist) and the
trailing-dot bypass fix are adapted from BitterSecurity/Decepticon's
``decepticon_core.types.roe`` (Apache-2.0). That logic is re-implemented here against a plain
shell command string instead of Decepticon's structured tool arguments; its LangGraph
middleware, OPPLAN and tool names are dropped.

LIMITATION, read before trusting it: this parses network targets OUT OF A SHELL COMMAND
STRING. It always inspects URLs, IP/CIDR literals, ``host:port`` and ``user@host`` tokens
(each with an optional trailing ``/path``), and a BARE hostname only when the command's program
is a known network tool (see NETWORK_TOOLS). A target that is obfuscated can slip past it:
a decimal/octal-packed IP, a hostname assembled at runtime, a network tool not on the list used
with a bare host, a target hidden in ``$(...)`` or an HTTP header, a scp-style ``host:path``
remote (non-numeric after the colon), a bare SINGLE-LABEL host (no dot, e.g. ``nc juice-shop
3000``) given as an argument rather than in a URL (it is still caught as ``http://juice-shop``),
or a command WRAPPED IN A NESTED SHELL (``bash -lc '...'`` / ``sh -c '...'``) -- the inner
command is not re-parsed. The gate is
defense-in-depth ON TOP OF the VM's own network isolation (``kali-vm start isolated`` / online
mode), never a substitute for it.

Scope file (JSON, modeled on Decepticon's roe.json), loaded fresh on every command so an edit
takes effect without restarting the server:

    {
      "engagement_name": "juice-lab",
      "in_scope":  [{"target": "juice-shop"}, {"target": "172.19.0.5"}],
      "out_of_scope": [{"target": "10.0.2.0/24"}],
      "allow_sensitive_tlds": false,
      "allow_cloud_metadata": false
    }

Entries may be plain strings or ``{"target": ..., "type": ...}`` objects. With no file present
the gate is OFF (default-allow); with a file present an empty ``in_scope`` still allows (only
the deny checks apply), matching Decepticon's evaluate_target.
"""

from __future__ import annotations

import ipaddress
import json
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit

# Cloud link-local metadata endpoints: denied by default so an online-mode command cannot be
# steered into credential theft. Opt out with "allow_cloud_metadata": true.
_DEFAULT_FORBIDDEN_DESTS: tuple[str, ...] = (
    "169.254.169.254",
    "fd00:ec2::254",
    "metadata.google.internal",
    "metadata.azure.com",
    "100.100.100.200",
)

# High-collateral categorical TLDs. A typo or an over-broad glob that wanders onto a
# government/military/education/international host turns an authorized lab into an incident, so
# they are denied by default; opt in with "allow_sensitive_tlds": true.
_DEFAULT_SENSITIVE_TLDS: tuple[str, ...] = (".gov", ".mil", ".edu", ".int")

# Programs for which a bare (unqualified-by-scheme/port) hostname argument is treated as a
# network target. Wrappers in _WRAPPERS are unwrapped first. This list cannot be exhaustive --
# that is the documented limitation above, not a defect to fix by guessing.
NETWORK_TOOLS: frozenset[str] = frozenset({
    "nmap", "masscan", "rustscan", "zmap", "unicornscan",
    "curl", "wget", "httpie", "http", "https",
    "nc", "ncat", "netcat", "socat", "telnet", "ssh", "scp", "sftp", "ftp",
    "ping", "ping6", "fping", "hping3", "traceroute", "tracepath", "mtr",
    "dig", "host", "nslookup", "whois", "dnsrecon", "dnsenum", "fierce", "amass",
    "subfinder", "assetfinder", "httpx", "katana", "hakrawler", "gau", "waybackurls",
    "nikto", "whatweb", "wafw00f", "gobuster", "dirb", "dirbuster", "feroxbuster",
    "ffuf", "wfuzz", "dirsearch", "arjun", "nuclei",
    "sqlmap", "wpscan", "joomscan", "droopescan",
    "hydra", "medusa", "patator", "ncrack", "crowbar",
    "sslscan", "sslyze", "testssl", "testssl.sh", "openssl",
    "enum4linux", "enum4linux-ng", "smbclient", "smbmap", "rpcclient", "nbtscan",
    "crackmapexec", "cme", "nxc", "evil-winrm",
    "onesixtyone", "snmpwalk", "snmp-check", "snmpbulkwalk",
    "theharvester", "msfconsole", "msfcli", "showmount", "rpcinfo",
})

# Final-label extensions that mark an ordinary FILE argument, not a hostname, so a network
# tool's file args (`curl -o out.html`, `nmap -iL targets.txt`, `sqlmap -r request.txt`) are
# not wrongly refused as off-scope hosts.
# INVARIANT: this set must contain NO public TLD (ccTLD or gTLD). Dropping a token here means
# it is NOT checked against scope, which for a scope gate fails OPEN -- so an extension that is
# also a real TLD (.sh .py .pl .so .md .zip .pub ...) must NOT be listed, and when in doubt
# leave it out: a missed file arg only over-refuses, which fails safe. This curated set plus the
# both-directions tests are the gate for the filename/TLD-collision class (audit once, gate forever).
_NON_HOST_EXTS: frozenset[str] = frozenset({
    "txt", "html", "htm", "xml", "json", "yaml", "yml", "csv", "tsv", "log",
    "conf", "cfg", "ini", "lst", "list", "nmap", "gnmap", "pcap", "pcapng",
    "rb", "ps1", "js", "sql", "db", "out", "bak", "old", "tmp",
    "pem", "key", "crt", "cer", "der", "ovpn",
    "tar", "gz", "tgz", "bz2", "xz", "7z", "rar",
    "pdf", "png", "jpg", "jpeg", "gif", "bin", "exe", "dll", "img", "iso",
})

# Command words that wrap another program; skip them to find the real argv[0].
_WRAPPERS: frozenset[str] = frozenset({
    "sudo", "doas", "env", "time", "nice", "ionice", "nohup", "stdbuf",
    "timeout", "proxychains", "proxychains4", "setsid", "unbuffer",
})

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9_-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9_-]{1,63}(?<!-))*$"
)


# --------------------------------------------------------------------------- normalization

def _normalize_hostname(host: str) -> str:
    """Lowercase, strip the DNS trailing dot, IDNA-encode non-ASCII (best effort)."""
    value = (host or "").strip().rstrip(".").lower()
    if not value:
        return value
    try:
        value.encode("ascii")
        return value
    except UnicodeEncodeError:
        try:
            return value.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            return value


def normalize_scope_target(raw: str) -> str:
    """Reduce a raw target to its matchable form: URL/scheme-relative -> host, CIDR -> canonical,
    strip userinfo/brackets/port, lowercase, drop the trailing dot."""
    value = (raw or "").strip()
    if not value:
        return value
    low = value.lower()
    if low.startswith(("http://", "https://", "//")):
        host = urlsplit(value if "//" in value else "//" + value).hostname
        return _normalize_hostname(host or "")
    # CIDR keeps its prefix (canonicalized); a bare IP falls through to hostname normalization.
    if "/" in value:
        try:
            return str(ipaddress.ip_network(value, strict=False))
        except ValueError:
            value = value.split("/", 1)[0]
    # user@host (git/ssh/scp remotes) -> host.
    if "@" in value:
        value = value.rsplit("@", 1)[1]
    # [v6]:port or [v6].
    if value.startswith("["):
        end = value.find("]")
        if end != -1:
            return _normalize_hostname(value[1:end])
    # A single colon is always host:<port-or-scp-path> -> host, since a real hostname contains
    # no colon; an unbracketed IPv6 literal has multiple colons and is left intact.
    if value.count(":") == 1:
        value = value.partition(":")[0]
    return _normalize_hostname(value)


def split_scope_targets(targets: Iterable[str]) -> list[str]:
    fragments: list[str] = []
    for raw in targets:
        fragments.extend(part for part in re.split(r"[,\s]+", raw or "") if part)
    return fragments


# --------------------------------------------------------------------------- scope model

@dataclass(frozen=True)
class ScopeRule:
    pattern: str
    kind: str = "auto"

    def resolved_kind(self) -> str:
        if self.kind != "auto":
            return self.kind
        try:
            ipaddress.ip_network(self.pattern, strict=False)
            return "cidr"
        except ValueError:
            pass
        if "*" in self.pattern or "?" in self.pattern:
            return "domain-glob"
        return "host"


@dataclass(frozen=True)
class Scope:
    configured: bool = False
    in_scope: tuple[ScopeRule, ...] = field(default_factory=tuple)
    out_of_scope: tuple[ScopeRule, ...] = field(default_factory=tuple)
    forbidden_destinations: tuple[str, ...] = field(default_factory=tuple)
    allow_cloud_metadata: bool = False
    allow_sensitive_tlds: bool = False
    # Names the findings store's workspace. None only for an unreadable file (see load_scope).
    engagement_name: str | None = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "Scope":
        if not data:
            return cls(configured=False)
        return cls(
            configured=True,
            in_scope=tuple(_parse_rules(data.get("in_scope") or [])),
            out_of_scope=tuple(_parse_rules(data.get("out_of_scope") or [])),
            forbidden_destinations=tuple(str(x) for x in (data.get("forbidden_destinations") or ())),
            allow_cloud_metadata=bool(data.get("allow_cloud_metadata", False)),
            allow_sensitive_tlds=bool(data.get("allow_sensitive_tlds", False)),
            engagement_name=str(data.get("engagement_name") or ""),
        )

    def effective_forbidden_destinations(self) -> tuple[str, ...]:
        if self.allow_cloud_metadata:
            return self.forbidden_destinations
        return self.forbidden_destinations + _DEFAULT_FORBIDDEN_DESTS


def _parse_rules(items: Iterable[Any]) -> list[ScopeRule]:
    rules: list[ScopeRule] = []
    for item in items:
        if isinstance(item, str) and item.strip():
            rules.append(ScopeRule(pattern=item.strip()))
        elif isinstance(item, dict) and item.get("target"):
            rules.append(ScopeRule(pattern=str(item["target"]).strip(),
                                   kind=str(item.get("type") or "auto")))
    return rules


@dataclass(frozen=True)
class Decision:
    allow: bool
    reason_code: str
    reason_detail: str
    matched_targets: tuple[str, ...] = field(default_factory=tuple)

    @classmethod
    def ok(cls, detail: str = "no rules matched") -> "Decision":
        return cls(True, "OK", detail)

    @classmethod
    def refuse(cls, code: str, detail: str, matched: tuple[str, ...] = ()) -> "Decision":
        return cls(False, code, detail, matched)


# --------------------------------------------------------------------------- matching

def matches_domain_glob(pattern: str, candidate: str) -> bool:
    """Match a DNS glob without crossing label boundaries: ``*`` matches one or more characters
    within one label, ``?`` exactly one non-dot character. A wildcard grants neither its apex
    nor deeper descendants."""
    regex = re.escape(pattern).replace(r"\*", "[^.]+").replace(r"\?", "[^.]")
    return re.fullmatch(regex, candidate, re.IGNORECASE) is not None


def _network_pattern(rule: ScopeRule, *, deny: bool) -> str | None:
    """A URL rule reduces to its hostname; for an allow rule a path/query/fragment/odd port
    makes it non-matching (too specific to be an allowlisting host)."""
    pattern = rule.pattern
    low = pattern.lower()
    if low.startswith(("http://", "https://")):
        try:
            parsed = urlsplit(pattern)
            default_port = 443 if parsed.scheme.lower() == "https" else 80
            if (not parsed.hostname or parsed.username or parsed.password
                    or (not deny and parsed.path not in ("", "/"))
                    or (not deny and parsed.query)
                    or (not deny and parsed.fragment)
                    or (not deny and parsed.port not in (None, default_port))):
                return None
        except ValueError:
            return None
        pattern = parsed.hostname
    return pattern


def _as_network(value: str) -> ipaddress._BaseNetwork | None:
    if "/" not in value:
        return None
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


def _matches_rule(rule: ScopeRule, target: str, *, deny: bool = False) -> bool:
    """Does ``target`` (a normalized host, IP, or CIDR) match ``rule``?

    A trailing dot is DNS-equivalent, so it is stripped on both sides -- without this the FQDN
    form (``169.254.169.254.``) slips past the deny checks (a verified Decepticon bypass).
    For a CIDR target, a deny rule triggers on OVERLAP and an allow rule only on full
    containment (subnet_of): scanning a range is bounded by the allowed range and refused if it
    touches anything denied.
    """
    pattern = _network_pattern(rule, deny=deny)
    if pattern is None:
        return False
    kind = rule.resolved_kind() if pattern == rule.pattern else "host"
    norm_target = target.rstrip(".")
    tnet = _as_network(norm_target)

    if kind == "cidr":
        try:
            rnet = ipaddress.ip_network(pattern, strict=False)
        except ValueError:
            return False
        if tnet is not None:
            return tnet.overlaps(rnet) if deny else _subnet_of(tnet, rnet)
        try:
            return ipaddress.ip_address(norm_target) in rnet
        except ValueError:
            return False

    if kind == "domain-glob":
        if tnet is not None:
            return False
        return matches_domain_glob(pattern.rstrip("."), norm_target)

    # Exact host or IP pattern.
    if tnet is not None:
        # A single-address pattern vs a network target: only an IP pattern can relate to a net.
        try:
            pnet = ipaddress.ip_network(pattern, strict=False)
        except ValueError:
            return False
        return tnet.overlaps(pnet) if deny else _subnet_of(tnet, pnet)
    return pattern.rstrip(".").lower() == norm_target.lower()


def _subnet_of(a: ipaddress._BaseNetwork, b: ipaddress._BaseNetwork) -> bool:
    if a.version != b.version:
        return False
    return a.subnet_of(b)


def _sensitive_tld_match(target: str, tlds: tuple[str, ...]) -> str | None:
    host = target.strip().lower().rstrip(".")
    if not host or "/" in host:
        return None
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    return next((tld for tld in tlds if host.endswith(tld)), None)


def evaluate_target(target: str, scope: Scope) -> Decision:
    """Evaluate one normalized target (host, IP, or CIDR) against the scope, in precedence
    order: forbidden destination, sensitive TLD, out-of-scope denylist, in-scope allowlist."""
    if not target:
        return Decision.ok()

    for forbidden in scope.effective_forbidden_destinations():
        # deny semantics: a range that overlaps a forbidden host is refused.
        if _matches_rule(ScopeRule(pattern=forbidden), target, deny=True):
            return Decision.refuse("FORBIDDEN_DESTINATION",
                                   f"{target!r} matches forbidden destination {forbidden!r}",
                                   (forbidden,))

    if not scope.allow_sensitive_tlds:
        sensitive = _sensitive_tld_match(target, _DEFAULT_SENSITIVE_TLDS)
        if sensitive is not None:
            return Decision.refuse("SENSITIVE_TLD",
                                   f"{target!r} is on the high-collateral {sensitive!r} TLD; "
                                   f"set allow_sensitive_tlds to scope it deliberately",
                                   (sensitive,))

    for rule in scope.out_of_scope:
        if _matches_rule(rule, target, deny=True):
            return Decision.refuse("OUT_OF_SCOPE",
                                   f"{target!r} matches out-of-scope entry {rule.pattern!r}",
                                   (rule.pattern,))

    if scope.in_scope:
        for rule in scope.in_scope:
            if _matches_rule(rule, target):
                return Decision(True, "IN_SCOPE",
                                f"{target!r} matches in-scope entry {rule.pattern!r}",
                                (rule.pattern,))
        return Decision.refuse("NOT_IN_SCOPE", f"{target!r} matches no in-scope entry")

    return Decision.ok()


# --------------------------------------------------------------------------- target extraction

def _argv0_is_network_tool(tokens: list[str]) -> bool:
    for tok in tokens:
        base = tok.rsplit("/", 1)[-1]
        if "=" in base and not tok.startswith("-"):
            continue  # leading VAR=value environment assignment
        if base in _WRAPPERS:
            continue
        # A nested shell (`bash -lc '<cmd>'`) is NOT unwrapped -- its inner command is treated as
        # opaque, a documented limitation (see the module docstring), so a shell is not itself a
        # network tool here.
        return base in NETWORK_TOOLS
    return False


def _candidate_from_token(token: str, *, allow_bare_host: bool) -> str | None:
    """Return a normalized target for one token, or None if it is not a network target."""
    if not token or token in ("-", "--"):
        return None
    # --opt=value / -o=value: inspect the value. A bare flag is not a target.
    if token.startswith("-"):
        if "=" in token:
            token = token.split("=", 1)[1]
        else:
            return None
    if not token:
        return None

    low = token.lower()
    # URL / scheme-relative: the normalizer keeps only the host.
    if low.startswith(("http://", "https://", "//")):
        return normalize_scope_target(token) or None
    # A CIDR must be recognized BEFORE any path strip -- its "/prefix" is significant.
    if _as_network(token) is not None:
        return normalize_scope_target(token)

    # user@host, then drop a schemeless trailing path: evil.com/admin -> evil.com,
    # 10.0.0.9:80/x -> 10.0.0.9:80. (URLs and CIDRs already returned above.)
    host_part = token.rsplit("@", 1)[1] if "@" in token else token
    host_part = host_part.split("/", 1)[0]
    if not host_part:
        return None

    # Bare IP literal (v4/v6, optionally bracketed) -- tool-independent.
    if _is_ip(host_part):
        return normalize_scope_target(host_part)
    # [v6]:port or [v6].
    if host_part.startswith("[") and "]" in host_part:
        return normalize_scope_target(host_part)
    # host:port -> host, only for a real endpoint (a dotted host or an IP) with a numeric port,
    # so "ERROR:500" / "12:30" are not mistaken for targets.
    if host_part.count(":") == 1:
        h, _, p = host_part.partition(":")
        if p.isdigit() and ("." in h or _is_ip(h)):
            return normalize_scope_target(host_part)
    # Bare hostname: only for a known network tool, and never an ordinary filename.
    if allow_bare_host and "." in host_part and _HOSTNAME_RE.match(host_part):
        if host_part.rsplit(".", 1)[-1].lower() in _NON_HOST_EXTS:
            return None
        return normalize_scope_target(host_part)
    return None


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def extract_targets(command: str) -> list[str]:
    """Best-effort set of normalized network targets named in a shell command. See the module
    docstring for what this deliberately does and does not catch."""
    if not isinstance(command, str) or not command.strip():
        return []
    try:
        tokens = shlex.split(command, comments=False)
    except ValueError:
        tokens = command.split()
    if not tokens:
        return []
    allow_bare_host = _argv0_is_network_tool(tokens)
    seen: list[str] = []
    for tok in tokens:
        cand = _candidate_from_token(tok, allow_bare_host=allow_bare_host)
        if cand and cand not in seen:
            seen.append(cand)
    return seen


# --------------------------------------------------------------------------- public API

# engagement_name None: the findings store refuses rather than guess which engagement is meant.
_INVALID_SCOPE = Scope(configured=True, in_scope=(ScopeRule(pattern="__invalid_scope__"),), engagement_name=None)


def load_scope(path: str | Path) -> Scope | None:
    """Load the scope file, or None when it is absent (gate off). A malformed or unreadable
    file is fail-CLOSED: a configured-but-empty Scope that allows nothing network-looking,
    because a scope the operator meant to set must never silently vanish into default-allow."""
    p = Path(path)
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_text())
    except (OSError, ValueError):
        # Present but broken: treat as an empty allowlist (deny all targets), not as absent.
        return _INVALID_SCOPE
    if not isinstance(data, dict):
        return _INVALID_SCOPE
    return Scope.from_dict(data)


def check_command(command: Any, scope: Scope | None) -> Decision:
    """Decide whether ``command`` may run under ``scope``. With no scope the gate is off."""
    if scope is None:
        return Decision.ok("no engagement scope set")
    targets = extract_targets(command if isinstance(command, str) else "")
    if not targets:
        return Decision.ok("no network target parsed from command")
    for target in targets:
        decision = evaluate_target(target, scope)
        if not decision.allow:
            return decision
    return Decision(True, "IN_SCOPE", f"all targets in scope: {', '.join(targets)}")
