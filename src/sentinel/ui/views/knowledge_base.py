from __future__ import annotations

import streamlit as st

from sentinel.ui.common import api_guard


def render(client) -> None:
    st.title("Knowledge Base")
    st.caption(
        "Security skills the agents read as part of their prompt. Today they are curated seed manifests; ingestion and retrieval over the "
        "official sources (RAG) arrives in Phase 4, and reference URLs here have not been verified yet."
    )
    skills = api_guard(client.skills, default=[]) or []
    if not skills:
        st.info("No skills found.")
        return
    q = st.text_input("Search skills")
    cfg = (api_guard(client.settings, default={}) or {}).get("agents", [])
    used_by: dict[str, list[str]] = {}
    for a in cfg:
        for s in a["skills"]:
            used_by.setdefault(s, []).append(a["agent"])
    for s in skills:
        blob = " ".join([s["id"], s["title"], s["description"]]).lower()
        if q and q.lower() not in blob:
            continue
        with st.expander(f"{s['title']} · `{s['id']}` · {s.get('status', '')}"):
            st.write(s["description"])
            if used_by.get(s["id"]):
                st.caption("Used by: " + ", ".join(used_by[s["id"]]))
            if s.get("audit_guidance"):
                st.markdown("**Guidance**")
                for g in s["audit_guidance"]:
                    st.markdown(f"- {g}")
            if s.get("expected_evidence"):
                st.markdown("**Expected evidence**")
                for g in s["expected_evidence"]:
                    st.markdown(f"- {g}")
            if s.get("references"):
                st.markdown("**References**")
                for r in s["references"]:
                    st.markdown(f"- [{r['title']}]({r['url']})")
