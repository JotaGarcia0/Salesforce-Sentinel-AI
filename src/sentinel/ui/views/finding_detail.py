from __future__ import annotations

import pandas as pd
import streamlit as st

from sentinel.ui import logic
from sentinel.ui.common import (
    api_guard,
    current_audit_id,
    goto,
    invalidate_report,
    request_nav,
    require_report,
    sev_badge,
)


def _human_decision(client, report: dict, f: dict) -> None:
    st.subheader("Human decision")
    st.caption(
        "Only a human (or the validation engine, Phase 3) can accept a risk, mark a false positive or settle a finding. "
        "The AI cannot call this. Marking a false positive requires an evidence note. CONFIRMED is not available until Phase 3."
    )
    with st.form(f"decision_{f['id']}"):
        to = st.selectbox("New state", [s for s in logic.HUMAN_TARGET_STATES if s != f["validation"]["state"]])
        reason = st.text_area("Reason", help="Recorded in the finding's history")
        note = st.text_area("Evidence note (required for FALSE_POSITIVE)")
        who = st.text_input("Decided by", help="Your name: it is stored in the audit trail")
        go = st.form_submit_button("Apply decision", type="primary")
    if go:
        if not (reason.strip() and who.strip()):
            st.error("Reason and 'Decided by' are required.")
            return
        out = api_guard(client.transition, report["audit"]["id"], f["id"], {"to_state": to, "reason": reason.strip(), "evidence_note": note.strip() or None, "approved_by": who.strip()})
        if out:
            invalidate_report(report["audit"]["id"])
            request_nav()


def render(client) -> None:
    st.title("Finding Detail")
    report = require_report(client)
    if report is None:
        return
    by_id = {f["id"]: f for f in report["findings"]}
    fid = st.session_state.get("finding_id")
    if fid not in by_id:
        if not by_id:
            st.info("No findings in this audit.")
            return
        st.info("Pick a finding in **Findings**, or choose one here.")
        fid = st.selectbox("Finding", list(by_id), format_func=lambda i: by_id[i]["title"])
    f = by_id[fid]

    st.header(f["title"])
    c = st.columns(5)
    c[0].markdown(f"**Severity**  \n{sev_badge(f['severity'])}")
    c[1].markdown(f"**State**  \n`{f['validation']['state']}`")
    c[2].markdown(f"**Bucket**  \n{logic.BUCKET_LABELS.get(f['bucket'], f['bucket'])}")
    c[3].markdown(f"**Likelihood**  \n{f['exploit_likelihood']}")
    c[4].markdown(f"**Source**  \n{'🤖 AI-reasoned' if logic.is_ai(f) else '📏 Rules'}")
    st.caption(f"`{f['id']}` · rule `{f['rule_id']}` · agent {f['produced_by']} · category {f['category']} · target `{f.get('affected_method') or f['affected_asset']}`")

    if f["validation"]["state"] != "CONFIRMED":
        st.warning("Not confirmed: this is an analysis result. Treat it as a hypothesis until it is validated.")

    st.subheader("What is wrong")
    st.write(f["description"])
    attrs = f.get("attributes", {})
    if attrs.get("authorization_reasoning"):
        with st.container(border=True):
            st.markdown("**Authorization reasoning** (who is the user, what are they entitled to)")
            st.write(attrs["authorization_reasoning"])
            st.caption(f"Confidence: {attrs.get('confidence', '-')} · model: {attrs.get('reasoning_model', '-')}")
    if attrs.get("correlation_note"):
        st.info(f"Correlation: {attrs['correlation_note']}")
    if attrs.get("false_positive_suspicion"):
        st.warning(f"Possible false positive (AI suspicion, state unchanged): {attrs['false_positive_suspicion']}")

    left, right = st.columns(2)
    left.subheader("Business impact")
    left.write(f["business_impact"])
    right.subheader("Recommendation")
    right.write(f["recommendation"])
    st.subheader("Remediation")
    st.write(f["remediation"])

    st.subheader(f"Evidence ({len(f['evidence'])})")
    for e in f["evidence"]:
        where = e.get("file") and f"{e['file']}:{e.get('line_start')}" or e.get("request_summary") or e["source"]
        with st.expander(f"{e['kind']} · {e['description'][:90]}"):
            st.caption(f"`{e['id']}` · {where}" + (f" · status {e['response_status']}" if e.get("response_status") else "") + (f" · path `{e['json_path']}`" if e.get("json_path") else ""))
            if e.get("excerpt"):
                st.code(e["excerpt"])
    st.caption("Excerpts are masked: no credentials or personal data are stored in findings.")

    if f["limitations"]:
        st.subheader("Limitations")
        for lim in f["limitations"]:
            st.markdown(f"- {lim}")

    related = [by_id[i] for i in f["correlated_with"] if i in by_id]
    chains = [c for c in report["chains"] if f["id"] in c["finding_ids"]]
    if related or chains:
        st.subheader("Correlation")
        for c in chains:
            st.markdown(f"**Chain · {sev_badge(c['severity'])} · {c['title']}**  \n{c['narrative']}")
        for r in related:
            st.button(f"{logic.SEVERITY_ICON[r['severity']]} {r['title'][:80]}", key=f"rel_{r['id']}", on_click=goto, args=("Finding Detail",), kwargs={"finding_id": r["id"]})

    st.subheader("History")
    hist = f["validation"]["transitions"]
    st.dataframe(pd.DataFrame([{"at": t["at"], "from": t["from_state"], "to": t["to_state"], "by": t["by"], "reason": t["reason"]} for t in hist]) if hist else pd.DataFrame(), width="stretch", hide_index=True)

    if f.get("references"):
        st.subheader("References")
        for r in f["references"]:
            st.markdown(f"- [{r.get('title') or r.get('url')}]({r.get('url')})" if r.get("url") else f"- {r.get('title')}")

    if current_audit_id():
        _human_decision(client, report, f)
