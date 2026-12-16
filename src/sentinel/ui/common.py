"""Shared Streamlit helpers: client, audit selection, report cache, navigation."""

from __future__ import annotations

from typing import Any

import streamlit as st

from sentinel.ui.client import ApiError, SentinelClient, make_http_client
from sentinel.ui.logic import SEVERITY_ICON

PAGES = ["Dashboard", "New Audit", "Agent Execution", "Findings", "Finding Detail", "Control Coverage", "Validation", "Site Map", "Knowledge Base", "Settings"]


def get_client() -> SentinelClient:
    if "client" not in st.session_state:
        st.session_state["client"] = SentinelClient(make_http_client())
    return st.session_state["client"]


def api_guard(fn, *args, default: Any = None, **kwargs):
    """Call the API; show a readable error instead of a traceback."""
    try:
        return fn(*args, **kwargs)
    except ApiError as exc:
        st.error(f"API error{f' ({exc.status})' if exc.status else ''}: {exc}")
        return default


def goto(page: str, **state: Any) -> None:
    """Use as a button ``on_click`` callback (widget-keyed state can only change in callbacks)."""
    st.session_state["page"] = page
    for k, v in state.items():
        st.session_state[k] = v


def request_nav(page: str | None = None, audit_id: str | None = None, **state: Any) -> None:
    """Navigate from normal script flow (not a callback): applied at the start of the next run, then rerun."""
    st.session_state["_nav"] = {"page": page, "audit_id": audit_id, **state}
    st.rerun()


def apply_pending_nav() -> None:
    nav = st.session_state.pop("_nav", None)
    if not nav:
        return
    for k, v in nav.items():
        if v is not None:
            st.session_state[k] = v


def current_audit_id() -> str | None:
    return st.session_state.get("audit_id")


def invalidate_report(audit_id: str | None = None) -> None:
    cache = st.session_state.get("_reports", {})
    if audit_id is None:
        cache.clear()
    else:
        cache.pop(audit_id, None)


def get_report(client: SentinelClient, audit_id: str | None = None) -> dict | None:
    audit_id = audit_id or current_audit_id()
    if not audit_id:
        return None
    cache = st.session_state.setdefault("_reports", {})
    if audit_id not in cache:
        report = api_guard(client.report, audit_id)
        if report is None:
            return None
        cache[audit_id] = report
    return cache[audit_id]


def require_report(client: SentinelClient) -> dict | None:
    """Shared guard for the pages that need a finished audit."""
    if not current_audit_id():
        st.info("Select an audit in the sidebar, or create one in **New Audit**.")
        return None
    report = get_report(client)
    if report is None:
        st.warning("This audit has no report yet. Attach inputs and run it from **New Audit**.")
        st.button("Go to New Audit", on_click=goto, args=("New Audit",))
    return report


def sev_badge(severity: str) -> str:
    return f"{SEVERITY_ICON.get(severity, '')} {severity}"


def sidebar_audit_picker(client: SentinelClient) -> None:
    audits = api_guard(client.list_audits, default=[]) or []
    if not audits:
        st.sidebar.caption("No audits yet.")
        return
    audits = sorted(audits, key=lambda a: a["created_at"], reverse=True)
    ids = [a["id"] for a in audits]
    if current_audit_id() not in ids:
        st.session_state["audit_id"] = ids[0]
    labels = {a["id"]: f"{a['name']} · {a['mode']} · {a['status']}" for a in audits}
    st.sidebar.selectbox("Audit", ids, key="audit_id", format_func=lambda i: labels[i])
