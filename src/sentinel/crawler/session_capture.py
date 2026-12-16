"""Human-driven login to obtain a session for a synthetic identity (visible browser, MFA included).

Credentials are typed by the human into the browser; this module only reads the cookies of the context afterwards.
The cookies are returned to the caller, which keeps them in memory (``SessionStore``) and nowhere else.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from sentinel.crawler.explorer import _require_playwright
from sentinel.validation.scope import OperationLog, ScopeGuard


def capture_session_cookies(
    login_url: str, login_waiter: Callable[[], None], guard: ScopeGuard, oplog: OperationLog, *, actor: str, label: str, headless: bool = False
) -> list[dict[str, Any]]:
    guard.check("GET", login_url, actor=actor)  # allowlist + explicit human approval for active testing
    sync_playwright, _, _ = _require_playwright()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=headless)
        try:
            ctx = browser.new_context()
            page = ctx.new_page()
            page.goto(login_url)
            oplog.record(actor, "LOGIN (manual)", login_url, True, f"human-driven login for {label}; credentials not handled by Sentinel")
            login_waiter()  # blocks until the human confirms
            cookies = ctx.cookies()
            ctx.close()
        finally:
            browser.close()
    return cookies
