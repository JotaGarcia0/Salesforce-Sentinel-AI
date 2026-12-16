"""In-memory session store for the synthetic identities (USER_A, USER_B, GUEST).

Sessions live only in this object: they are never written to the database, logs, reports or plans. A human logs in
(visible browser, MFA included) and only the cookies of the allowed hosts are kept, for the duration of the process.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit


def _domain_ok(host: str, cookie_domain: str) -> bool:
    host, dom = host.lower(), cookie_domain.lower()
    if dom.startswith("."):
        return host == dom[1:] or host.endswith(dom)
    return host == dom


class SessionStore:
    def __init__(self) -> None:
        self._cookies: dict[str, list[dict[str, Any]]] = {}

    # ------------------------------------------------------------------ writing
    def set_cookies(self, label: str, cookies: list[dict[str, Any]], *, allowed_hosts: list[str] | None = None) -> int:
        """Keep only well-formed cookies (and, if given, only those that belong to an allowed host). Returns how many were kept."""
        kept = []
        for c in cookies:
            if not (c.get("name") and "value" in c and c.get("domain")):
                continue
            if allowed_hosts is not None and not any(_domain_ok(h, c["domain"]) for h in allowed_hosts):
                continue
            kept.append({k: c[k] for k in ("name", "value", "domain", "path", "secure", "httpOnly") if k in c})
        self._cookies[label] = kept
        return len(kept)

    def clear(self, label: str | None = None) -> None:
        if label is None:
            self._cookies.clear()
        else:
            self._cookies.pop(label, None)

    # ------------------------------------------------------------------ reading
    def labels(self) -> list[str]:
        return sorted(k for k, v in self._cookies.items() if v)

    def has(self, label: str) -> bool:
        return bool(self._cookies.get(label))

    def cookie_header(self, label: str, url: str) -> str | None:
        parts = urlsplit(url)
        host, path, https = parts.hostname or "", parts.path or "/", parts.scheme == "https"
        pairs = []
        for c in self._cookies.get(label, []):
            if c.get("secure") and not https:
                continue
            if not _domain_ok(host, c["domain"]) or not path.startswith(c.get("path") or "/"):
                continue
            pairs.append(f"{c['name']}={c['value']}")
        return "; ".join(pairs) or None

    def __repr__(self) -> str:  # never show values
        return f"SessionStore(labels={self.labels()})"
