from __future__ import annotations

import pandas as pd
import streamlit as st

from sentinel.ui import logic
from sentinel.ui.common import api_guard, current_audit_id, request_nav


def _pending_panel(client, audit_id: str, sm: dict) -> None:
    pending = [(p["url"], a) for p in sm["pages"] for a in p.get("actions", []) if a["status"] == "PENDING_APPROVAL" and a["kind"] != "FORBIDDEN"]
    if not pending:
        return
    st.divider()
    st.subheader(f"Pending approval ({len(pending)})")
    st.warning("Approving opens a browser and really clicks the control on the live site (it may submit a form or change data). One action at a time.")
    by = st.text_input("Your name (recorded in the operation log)", key=f"decide_by_{audit_id}")
    for i, (url, a) in enumerate(pending):
        with st.container(border=True):
            st.markdown(f"**{a['label']}** · `{a['kind']}` · `{a['tag']}`  \n{url}  \n_{a['reason']}_")
            c1, c2, _ = st.columns([1, 1, 4])
            for col, label, decision, kind in ((c1, "Approve and run", "approve", "primary"), (c2, "Reject", "reject", "secondary")):
                if col.button(label, key=f"decide_{decision}_{audit_id}_{i}", type=kind):
                    if not by.strip():
                        st.error("Your name is required.")
                        return
                    with st.spinner("Running the action in a browser..." if decision == "approve" else "Saving..."):
                        res = api_guard(client.decide_action, audit_id, {"action_id": a["id"], "decision": decision, "decided_by": by.strip()})
                    if res is not None:
                        st.session_state["_flash"] = ("success" if res["status"] != "FAILED" else "error", f"{a['label']}: {res['status']}. {res.get('result_note') or ''}")
                        request_nav()


def render(client) -> None:
    st.title("Site Map")
    audit_id = current_audit_id()
    if not audit_id:
        st.info("Select an audit in the sidebar.")
        return
    sm = api_guard(client.sitemap, audit_id)
    if sm is None:
        st.info(
            "This audit has no site map. As a guest, use the **Autonomous explorer (guest)** tab in **New Audit**. As a logged-in user, "
            "run the explorer from the CLI (it needs a visible browser for the human login; `sentinel crawl`):\n\n"
            "```\nsentinel crawl --start-url https://<site>/s/ --approved-by <your name> --login --show-browser --allow-domain <host>\n```\n"
            "It creates its own audit in the same data folder; or upload the resulting `sitemap.json` in **New Audit**."
        )
        return

    s = logic.sitemap_summary(sm)
    cols = st.columns(6)
    for col, (k, v) in zip(cols, s.items(), strict=False):
        col.metric(k.replace("_", " ").title(), v)
    st.caption(f"Start URL `{sm['start_url']}` · record Ids are collapsed to `{{id}}` so one template page is visited a limited number of times.")
    for lim in sm.get("limits_hit", []):
        st.warning(f"Exploration stopped at a limit: {lim}. The map is incomplete.")
    for n in sm.get("notes", []):
        st.caption(n)

    t_pages, t_actions, t_apex, t_skipped = st.tabs(["Pages", "Actions", "Apex methods", "Skipped URLs"])
    with t_pages:
        st.dataframe(pd.DataFrame(logic.sitemap_page_rows(sm)), width="stretch", hide_index=True)
        urls = [p["url"] for p in sm["pages"]]
        if urls:
            pick = st.selectbox("Inspect page", urls)
            page = next(p for p in sm["pages"] if p["url"] == pick)
            st.markdown(f"**{page.get('title') or pick}** · pattern `{page['pattern']}` · depth {page['depth']} · HTTP {page.get('status')}")
            if page["components"]:
                st.markdown("Components: " + ", ".join(f"`{c}`" for c in page["components"]))
            if page["forms"]:
                st.markdown("Forms (field names only): " + "; ".join(f"{f['method']} {f.get('action') or '(same page)'} [{', '.join(f['fields'])}]" for f in page["forms"]))
            if page["api_calls"]:
                st.markdown("Server calls on load")
                st.dataframe(pd.DataFrame(page["api_calls"]), width="stretch", hide_index=True)
    with t_actions:
        st.caption("SAFE actions are clicked automatically. WRITE/UNKNOWN need a per-action human approval; FORBIDDEN are never executed.")
        rows = logic.sitemap_action_rows(sm)
        kinds = st.multiselect("Kind", ["SAFE", "WRITE", "UNKNOWN", "FORBIDDEN"], default=["WRITE", "UNKNOWN", "FORBIDDEN"])
        df = pd.DataFrame(rows)
        st.dataframe(df[df["kind"].isin(kinds)] if not df.empty else df, width="stretch", hide_index=True)
        _pending_panel(client, audit_id, sm)
    with t_apex:
        rows = logic.sitemap_apex_rows(sm)
        st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True) if rows else st.caption("No Apex invocations were observed.")
    with t_skipped:
        st.dataframe(pd.DataFrame(sm.get("skipped", [])), width="stretch", hide_index=True)
