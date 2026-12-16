"""Execution safety: scope allowlist, rate limiting and an append-only operation log.

Nothing in the platform may reach the network except through ``GuardedHttpClient`` (see adapters/http),
which enforces these rules on every request.
"""

from __future__ import annotations

import threading
import time
from urllib.parse import urlsplit

from sentinel.core.logging import get_logger
from sentinel.core.redaction import redact_text
from sentinel.domain.models import AuditScope, OperationLogEntry

log = get_logger("sentinel.scope")

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


class ScopeViolation(PermissionError):
    """A request was blocked by the scope/safety policy."""


def _host_matches(host: str, pattern: str) -> bool:
    host, pattern = host.lower().strip("."), pattern.lower().strip(".")
    if pattern.startswith("*."):
        suffix = pattern[1:]  # ".example.com"
        return host.endswith(suffix) and host != suffix.lstrip(".")
    return host == pattern


class OperationLog:
    """In-memory, append-only log of every guarded operation (allowed or denied)."""

    def __init__(self, audit_id: str | None = None):
        self.audit_id = audit_id
        self._entries: list[OperationLogEntry] = []
        self._lock = threading.Lock()

    def record(self, actor: str, operation: str, target: str, allowed: bool, detail: str | None = None) -> None:
        entry = OperationLogEntry(
            audit_id=self.audit_id,
            actor=actor,
            operation=operation,
            target=redact_text(target),
            allowed=allowed,
            detail=redact_text(detail) if detail else None,
        )
        with self._lock:
            self._entries.append(entry)
        log.info("operation", operation=operation, target=entry.target, allowed=allowed, detail=entry.detail or "")

    def extend(self, entries: list[OperationLogEntry]) -> None:
        """Seed with entries recorded earlier (e.g. by the explorer in a previous step of the same audit)."""
        with self._lock:
            self._entries.extend(entries)

    @property
    def entries(self) -> list[OperationLogEntry]:
        with self._lock:
            return list(self._entries)


class RateLimiter:
    def __init__(self, max_requests: int, max_per_second: float):
        self.max_requests = max_requests
        self.min_interval = 1.0 / max_per_second if max_per_second > 0 else 0.0
        self.count = 0
        self._last = 0.0
        self._lock = threading.Lock()

    def acquire(self) -> None:
        with self._lock:
            if self.count >= self.max_requests:
                raise ScopeViolation(f"request budget exhausted ({self.max_requests})")
            wait = self.min_interval - (time.monotonic() - self._last)
            if wait > 0:
                time.sleep(wait)
            self._last = time.monotonic()
            self.count += 1


class ScopeGuard:
    """Decides whether a request is allowed. Default posture: deny."""

    def __init__(self, scope: AuditScope, operation_log: OperationLog, global_allowlist: list[str] | None = None):
        self.scope = scope
        self.oplog = operation_log
        self.global_allowlist = global_allowlist or []

    def is_host_allowed(self, host: str) -> bool:
        return self._domain_allowed(host)

    def _domain_allowed(self, host: str) -> bool:
        if not any(_host_matches(host, p) for p in self.scope.allowed_domains):
            return False
        # a per-audit scope can only narrow the global allowlist, never widen it
        if self.global_allowlist and not any(_host_matches(host, p) for p in self.global_allowlist):
            return False
        return True

    def check(self, method: str, url: str, *, actor: str, active: bool = True, allow_plain_http: bool = False) -> None:
        """``allow_plain_http`` is only for the deliberate http:// redirect probe: GET/HEAD, still allowlisted and approved."""
        method = method.upper()
        parts = urlsplit(url)
        host = parts.hostname or ""
        reason = None
        plain_probe = allow_plain_http and parts.scheme == "http" and method in ("GET", "HEAD")
        if parts.scheme != "https" and host not in ("localhost", "127.0.0.1") and not plain_probe:
            reason = "only https targets are allowed"
        elif not host or not self._domain_allowed(host):
            reason = f"host '{host}' is not in the audit allowlist"
        elif active and not self.scope.active_testing_enabled:
            reason = "active testing is disabled (passive mode is the default)"
        elif active and not self.scope.active_approved_by:
            reason = "active testing requires explicit human approval"
        elif method not in SAFE_METHODS and not self.scope.destructive_tests_enabled:
            reason = f"method {method} is not allowed (destructive/state-changing tests are disabled)"
        if reason:
            self.oplog.record(actor, f"{method} (blocked)", url, False, reason)
            raise ScopeViolation(reason)
        self.oplog.record(actor, method, url, True, "allowed by scope guard")
