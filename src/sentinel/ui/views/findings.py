from __future__ import annotations

import pandas as pd
import streamlit as st

from sentinel.ui import logic
from sentinel.ui.common import goto, require_report


def render(client) -> None:
    st.title("Findings")
    report = require_report(client)
    if report is None:
        return
    findings = report["findings"]
    if not findings:
        st.success("This audit produced no findings. Check **Agent Execution** for what was (not) analysed and the open questions.")
        return

    f1, f2, f3, f4 = st.columns([2, 2, 2, 1])
    sev = f1.multiselect("Severity", logic.SEVERITIES)
    state = f2.multiselect("Validation state", logic.STATES)
    agents = f3.multiselect("Agent", sorted({f["produced_by"] for f in findings}))
    source = f4.selectbox("Source", ["all", "AI", "rules"], help="AI = produced by LLM reasoning; rules = deterministic engine")
    text = st.text_input("Search (title, rule, method, description)")
    shown = logic.filter_findings(findings, severities=sev, states=state, agents=agents, source=source, text=text)

    st.caption(f"{len(shown)} of {len(findings)} finding(s). Buckets: A confirmed · B potential/validation required · C insecure configuration · D hardening · E insufficient info.")
    for bucket, label in logic.BUCKET_LABELS.items():
        group = [f for f in shown if f["bucket"] == bucket]
        if not group:
            continue
        st.subheader(f"{label} ({len(group)})")
        rows = logic.finding_rows(group)
        st.dataframe(pd.DataFrame(rows).drop(columns=["bucket", "priority"]), width="stretch", hide_index=True)
    if not shown:
        st.info("No finding matches the filters.")
        return

    st.divider()
    ids = [f["id"] for f in shown]
    current = st.session_state.get("finding_id")
    st.selectbox("Open finding", ids, index=ids.index(current) if current in ids else 0, key="finding_pick",
                 format_func=lambda i: next(f"{logic.SEVERITY_ICON[f['severity']]} {f['title']}" for f in shown if f["id"] == i))
    st.button("View detail", on_click=lambda: goto("Finding Detail", finding_id=st.session_state["finding_pick"]))
