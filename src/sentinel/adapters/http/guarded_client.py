"""The only component allowed to touch the network. Wraps httpx with scope, rate and timeout guards."""

from __future__ import annotations

import httpx

from sentinel.domain.models import AuditScope
from sentinel.validation.scope import OperationLog, RateLimiter, ScopeGuard


class GuardedHttpClient:
    def __init__(
        self,
        scope: AuditScope,
        oplog: OperationLog,
        *,
        global_allowlist: list[str] | None = None,
        transport: httpx.BaseTransport | None = None,
        actor: str = "agent",
    ):
        self.guard = ScopeGuard(scope, oplog, global_allowlist)
        self.limiter = RateLimiter(scope.max_requests, scope.max_requests_per_second)
        self.actor = actor
        self._client = httpx.Client(
            timeout=scope.request_timeout_seconds,
            follow_redirects=False,  # a redirect could leave the allowlist; never follow automatically
            transport=transport,
            headers={"User-Agent": "SalesforceSentinelAI/0.1 (authorized security audit)"},
        )

    def request(self, method: str, url: str, *, allow_plain_http: bool = False, **kwargs) -> httpx.Response:
        self.guard.check(method, url, actor=self.actor, active=True, allow_plain_http=allow_plain_http)
        self.limiter.acquire()
        return self._client.request(method, url, **kwargs)

    def get(self, url: str, **kwargs) -> httpx.Response:
        return self.request("GET", url, **kwargs)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> GuardedHttpClient:
        return self

    def __exit__(self, *exc) -> None:
        self.close()
