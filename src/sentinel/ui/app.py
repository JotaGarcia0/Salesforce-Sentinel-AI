"""Streamlit entry point:  streamlit run src/sentinel/ui/app.py   (the API must be running: SENTINEL_API_URL)."""

from __future__ import annotations

import streamlit as st

from sentinel.ui.common import PAGES, apply_pending_nav, get_client, sidebar_audit_picker
from sentinel.ui.views import (
    agent_execution,
    coverage,
    dashboard,
    finding_detail,
    findings,
    knowledge_base,
    new_audit,
    settings,
    site_map,
    validation,
)

VIEWS = {
    "Dashboard": dashboard, "New Audit": new_audit, "Agent Execution": agent_execution, "Findings": findings,
    "Finding Detail": finding_detail, "Control Coverage": coverage, "Validation": validation, "Site Map": site_map, "Knowledge Base": knowledge_base, "Settings": settings,
}


def main() -> None:
    st.set_page_config(page_title="Salesforce Sentinel AI", page_icon="🛡️", layout="wide")
    apply_pending_nav()
    client = get_client()
    st.sidebar.title("🛡️ Sentinel AI")
    st.sidebar.caption("Salesforce security auditor · lab data only")
    st.sidebar.radio("Navigate", PAGES, key="page")
    try:
        health = client.health()
        st.sidebar.caption(f"API ✓ v{health['version']}")
    except Exception as exc:
        st.sidebar.error("API not reachable")
        st.error(f"Cannot reach the API: {exc}\n\nStart it with `uvicorn sentinel.api.main:app --host 127.0.0.1 --port 8000`.")
        st.stop()
    sidebar_audit_picker(client)
    flash = st.session_state.pop("_flash", None)  # message left by an action that navigated away (e.g. the guest explorer)
    if flash:
        (st.success if flash[0] == "success" else st.error)(flash[1])
    VIEWS[st.session_state["page"]].render(client)


main()
