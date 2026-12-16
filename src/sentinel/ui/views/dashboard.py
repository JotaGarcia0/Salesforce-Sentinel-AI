from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from sentinel.ui import logic
from sentinel.ui.common import api_guard, current_audit_id, get_report, goto, sev_badge


def render(client) -> None:
    st.title("Dashboard")
    audits = api_guard(client.list_audits, default=[]) or []
    if not audits:
        st.info("No audits yet. Create the first one in **New Audit**.")
        st.button("New Audit", on_click=goto, args=("New Audit",))
        return

    st.subheader("Audits")
    st.dataframe(
        pd.DataFrame([{"id": a["id"], "name": a["name"], "mode": a["mode"], "status": a["status"], "AI": "yes" if a["llm_enabled"] else "no", "created": a["created_at"]} for a in audits]),
        width="stretch", hide_index=True,
    )

    audit_id = current_audit_id()
    report = get_report(client, audit_id)
    if report is None:
        st.warning("The selected audit has not been run yet.")
        return

    findings = report["findings"]
    sev, states = logic.severity_counts(findings), logic.state_counts(findings)
    st.subheader(f"Selected audit · {report['audit']['name']}")
    cols = st.columns(6)
    cols[0].metric("Findings", len(findings))
    for col, s in zip(cols[1:5], ["CRITICAL", "HIGH", "MEDIUM", "LOW"], strict=True):
        col.metric(sev_badge(s), sev[s])
    cols[5].metric("Confirmed", states["CONFIRMED"])

    st.caption(
        "Nothing is CONFIRMED until a controlled validation (Phase 3) or a human with evidence says so: the counts below are analysis results, not proven vulnerabilities."
    )
    left, right = st.columns(2)
    with left:
        fig = px.bar(x=list(sev), y=list(sev.values()), color=list(sev), color_discrete_map=logic.SEVERITY_COLOR, labels={"x": "severity", "y": "findings"})
        fig.update_layout(showlegend=False, height=300, margin={"t": 20, "b": 20})
        st.plotly_chart(fig, width="stretch")
    with right:
        shown = {k: v for k, v in states.items() if v}
        if shown:
            fig = px.pie(names=list(shown), values=list(shown.values()), hole=0.5)
            fig.update_layout(height=300, margin={"t": 20, "b": 20})
            st.plotly_chart(fig, width="stretch")

    if report.get("executive_summary"):
        with st.container(border=True):
            st.markdown("**Executive summary** · _AI-written narrative; it only restates the data below and creates no findings._")
            st.write(report["executive_summary"])

    st.subheader("Top priorities")
    top = sorted(logic.finding_rows(findings), key=lambda r: (-r["priority"], r["id"]))[:8]
    st.dataframe(pd.DataFrame(top).drop(columns=["bucket", "priority"], errors="ignore") if top else pd.DataFrame(), width="stretch", hide_index=True)

    if report["chains"]:
        st.subheader("Attack chains (hypotheses, not confirmed)")
        for c in report["chains"]:
            with st.expander(f"{sev_badge(c['severity'])} · {c['title']}"):
                st.write(c["narrative"])
                st.caption("Findings: " + ", ".join(c["finding_ids"]))

    usage = report.get("llm_usage") or {}
    if usage.get("calls"):
        st.subheader("AI usage")
        prog = logic.budget_progress(usage)
        c1, c2, c3 = st.columns(3)
        c1.metric("LLM calls", usage["calls"])
        c2.metric("Tokens", f"{usage['total_tokens']:,}", help="Budget per audit is configurable (default 1.5M)")
        c3.metric("Cost (est.)", f"${usage['total_usd']:.2f}", help="Estimated with a configurable price table; verify against your provider invoice")
        if prog["tokens"] is not None:
            st.progress(prog["tokens"], text="Token budget used")

    with st.expander("Limitations of this audit"):
        for lim in report["limitations"]:
            st.markdown(f"- {lim}")

    d1, d2 = st.columns(2)
    for col, fmt in zip((d1, d2), ("json", "pdf"), strict=True):
        data = api_guard(client.export, audit_id, fmt)
        if data:
            col.download_button(f"Download {fmt.upper()} report", data, file_name=f"{audit_id}.{fmt}", mime="application/pdf" if fmt == "pdf" else "application/json")
