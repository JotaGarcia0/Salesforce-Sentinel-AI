"""Content-Security-Policy parsing and the level inference used by the Experience Cloud posture checks.

The Salesforce documentation (Select a Security Level in Experience Builder Sites) defines three levels:
Strict CSP (no inline scripts, only allowed hosts), Relaxed CSP (inline scripts allowed, only allowed hosts) and a
legacy level that blocks nothing. We only *infer* the level from the policy actually served; the Builder setting
itself is not visible from outside.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import StrEnum

_SF_OWNED = re.compile(
    r"(^|\.)(force\.com|salesforce\.com|salesforce-sites\.com|my\.site\.com|sfdcstatic\.com|salesforce-scrt\.com|"
    r"visualforce\.com|documentforce\.com|content\.force\.com|lightning\.com)$",
    re.I,
)
_NONCE_OR_HASH = re.compile(r"^'(nonce-|sha(256|384|512)-)", re.I)
_SCRIPT_FETCH = ("script-src", "script-src-elem")
OTHER_FETCH_DIRECTIVES = ("img-src", "style-src", "font-src", "connect-src", "frame-src", "media-src", "object-src", "form-action")


class ScriptLevel(StrEnum):
    NONE = "none"  # no script restriction at all (no policy, or no script-src/default-src)
    PERMISSIVE = "permissive"  # any host AND inline: the legacy "blocks nothing" shape
    RELAXED = "relaxed"  # inline scripts allowed, hosts restricted
    WIDE_HOSTS = "wide_hosts"  # inline blocked but any host allowed
    STRICT = "strict"  # inline blocked, hosts restricted


@dataclass(frozen=True)
class CspPolicy:
    raw: str
    directives: dict[str, list[str]] = field(default_factory=dict)

    def sources(self, directive: str) -> list[str] | None:
        """Effective source list for a fetch directive (falls back to default-src)."""
        if directive in self.directives:
            return self.directives[directive]
        if directive in OTHER_FETCH_DIRECTIVES + _SCRIPT_FETCH and "default-src" in self.directives:
            return self.directives["default-src"]
        return None

    def script_sources(self) -> list[str] | None:
        for d in _SCRIPT_FETCH:
            if d in self.directives:
                return self.directives[d]
        return self.directives.get("default-src")


def parse_csp(header_value: str) -> list[CspPolicy]:
    """Parse a header value that may hold several policies (several headers joined by newline, or comma-separated)."""
    policies: list[CspPolicy] = []
    for chunk in re.split(r"[\n,]", header_value or ""):
        chunk = chunk.strip()
        if not chunk:
            continue
        directives: dict[str, list[str]] = {}
        for part in chunk.split(";"):
            tokens = part.strip().split()
            if not tokens:
                continue
            name = tokens[0].lower()
            directives.setdefault(name, [t for t in tokens[1:]])  # first occurrence wins (CSP spec)
        policies.append(CspPolicy(raw=chunk, directives=directives))
    return policies


def is_salesforce_owned(source: str) -> bool:
    host = _host_of_source(source)
    return bool(host) and bool(_SF_OWNED.search(host.lstrip("*.")))


def _host_of_source(source: str) -> str:
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", source.strip("'"), flags=re.I)
    return s.split("/")[0].split(":")[0]


def _policy_level(p: CspPolicy) -> ScriptLevel:
    src = p.script_sources()
    if src is None:
        return ScriptLevel.NONE
    low = [s.lower() for s in src]
    if low == ["'none'"]:
        return ScriptLevel.STRICT
    any_host = "*" in low or any(s in ("https:", "http:") for s in low)
    has_protection = any(_NONCE_OR_HASH.match(s) for s in low) or "'strict-dynamic'" in low
    inline = "'unsafe-inline'" in low and not has_protection
    if any_host and inline:
        return ScriptLevel.PERMISSIVE
    if inline:
        return ScriptLevel.RELAXED
    if any_host:
        return ScriptLevel.WIDE_HOSTS
    return ScriptLevel.STRICT


_RANK = {ScriptLevel.NONE: 0, ScriptLevel.PERMISSIVE: 1, ScriptLevel.WIDE_HOSTS: 2, ScriptLevel.RELAXED: 3, ScriptLevel.STRICT: 4}


def script_level(policies: list[CspPolicy]) -> ScriptLevel:
    """Several policies are all enforced, so the effective level is the most restrictive one."""
    if not policies:
        return ScriptLevel.NONE
    return max((_policy_level(p) for p in policies), key=lambda lv: _RANK[lv])


def weak_script_sources(p: CspPolicy) -> list[str]:
    """Tokens that make the script policy wide: ``*``, ``http:``, ``data:``, ``blob:`` and bare ``https:``."""
    src = p.script_sources() or []
    return [s for s in src if s.lower() in ("*", "http:", "https:", "data:", "blob:")]


def broad_third_party_hosts(sources: list[str]) -> list[str]:
    """Host sources that trust a whole domain (no path) or use wildcards, excluding Salesforce-owned domains.

    The documentation recommends trusting a specific resource folder rather than a whole domain.
    """
    out: list[str] = []
    for s in sources:
        if s.startswith("'") or s.endswith(":") or s == "*":
            continue
        if is_salesforce_owned(s):
            continue
        host = _host_of_source(s)
        path = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s, flags=re.I).partition("/")[2]
        if "*" in host or not path:
            out.append(s)
    return out


def source_allows_host(sources: list[str], host: str, self_host: str) -> bool:
    """Whether a CSP source list would allow loading from ``host`` (ignores scheme/port details)."""
    host = host.lower()
    for s in sources:
        t = s.lower().strip()
        if t in ("*", "https:", "http:"):
            return True
        if t == "'self'" and host == self_host.lower():
            return True
        if t.startswith("'"):
            continue
        h = _host_of_source(t)
        if h.startswith("*."):
            if host.endswith(h[1:]):
                return True
        elif h == host:
            return True
    return False


def normalise(p: CspPolicy) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Order-insensitive fingerprint used to compare policies of different pages."""
    return tuple(sorted((k, tuple(sorted(v))) for k, v in p.directives.items()))
