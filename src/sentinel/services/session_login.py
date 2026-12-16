"""Human-driven logins that can be started and finished from the UI.

A visible browser opens on the machine that runs the API (this tool is local-first). The human types the credentials
there, MFA included, and then confirms in the UI; only then the cookies are read and kept in memory by the caller.
This module never sees credentials or cookie values: it only tracks the state of each login.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

WAITING = "WAITING_FOR_LOGIN"
CAPTURED = "CAPTURED"
FAILED = "FAILED"
CANCELLED = "CANCELLED"


class LoginCancelled(Exception):
    """The human gave up (or the wait timed out) before confirming the login."""


@dataclass
class LoginState:
    audit_id: str
    label: str
    approved_by: str
    status: str = WAITING
    message: str = "A browser window was opened: log in there (MFA included), then confirm in the UI."
    cookies: int = 0
    started_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    _confirm: threading.Event = field(default_factory=threading.Event, repr=False)
    _cancelled: bool = field(default=False, repr=False)
    _thread: threading.Thread | None = field(default=None, repr=False)

    def public(self) -> dict[str, Any]:
        return {"audit_id": self.audit_id, "label": self.label, "approved_by": self.approved_by, "status": self.status,
                "message": self.message, "cookies": self.cookies, "started_at": self.started_at.isoformat()}


class SessionLoginManager:
    """``capture(audit_id, label, login_url, approved_by, login_waiter) -> int`` does the real work (see AuditService)."""

    def __init__(self, capture: Callable[..., int], *, wait_timeout_seconds: float = 900.0):
        self._capture = capture
        self._timeout = wait_timeout_seconds
        self._states: dict[tuple[str, str], LoginState] = {}
        self._lock = threading.Lock()

    def start(self, audit_id: str, label: str, login_url: str, approved_by: str) -> LoginState:
        key = (audit_id, label)
        with self._lock:
            current = self._states.get(key)
            if current and current.status == WAITING:
                raise ValueError(f"a login for {label} is already waiting for you: finish or cancel it first")
            state = LoginState(audit_id=audit_id, label=label, approved_by=approved_by)
            self._states[key] = state
        state._thread = threading.Thread(target=self._run, args=(state, login_url), name=f"login-{label}", daemon=True)
        state._thread.start()
        return state

    def _run(self, state: LoginState, login_url: str) -> None:
        def waiter() -> None:
            confirmed = state._confirm.wait(self._timeout)
            if state._cancelled or not confirmed:
                raise LoginCancelled("cancelled" if state._cancelled else "the login was not confirmed in time")

        try:
            state.cookies = self._capture(state.audit_id, state.label, login_url, state.approved_by, waiter)
            state.status = CAPTURED
            state.message = f"{state.cookies} session cookie(s) of the allowed hosts are now kept in memory for {state.label}."
        except LoginCancelled as exc:
            state.status, state.message = CANCELLED, f"Login not completed: {exc}."
        except Exception as exc:  # the browser could not open, the scope guard refused, ...
            state.status, state.message = FAILED, f"{type(exc).__name__}: {str(exc).splitlines()[0][:300] if str(exc) else 'no detail'}"

    def finish(self, audit_id: str, label: str, *, join_seconds: float = 60.0) -> LoginState:
        state = self._get(audit_id, label)
        if state.status != WAITING:
            return state
        state._confirm.set()
        if state._thread:
            state._thread.join(join_seconds)
        return state

    def cancel(self, audit_id: str, label: str, *, join_seconds: float = 30.0) -> LoginState:
        state = self._get(audit_id, label)
        if state.status == WAITING:
            state._cancelled = True
            state._confirm.set()
            if state._thread:
                state._thread.join(join_seconds)
        return state

    def states(self, audit_id: str) -> list[LoginState]:
        with self._lock:
            return sorted((s for (a, _), s in self._states.items() if a == audit_id), key=lambda s: s.started_at)

    def _get(self, audit_id: str, label: str) -> LoginState:
        with self._lock:
            state = self._states.get((audit_id, label))
        if state is None:
            raise KeyError(f"{label}: no login was started")
        return state
