from __future__ import annotations

import pandas as pd
import streamlit as st

from sentinel.ui import logic
from sentinel.ui.common import require_report


def render(client) -> None:
    st.title("Control Coverage")
    report = require_report(client)
    if report is None:
        return
    cov = report.get("coverage")
    if not cov or not cov.get("rows"):
        st.info("This audit has no coverage matrix (it was created before the matrix existed). Re-run the audit.")
        return
    st.caption(
        "Each documented Experience Cloud control and what this audit could say about it. " + cov.get("caveat", "")
    )
    groups = cov["by_group"]
    cols = st.columns(4)
    for col, (key, label) in zip(cols, logic.COVERAGE_GROUP_LABELS.items(), strict=True):
        col.metric(label, groups.get(key, 0))
    st.caption("Catalogue read on: " + ", ".join(f"{k} ({v or '?'})" for k, v in cov.get("catalogue_retrieved_on", {}).items()))

    f1, f2, f3 = st.columns([2, 2, 2])
    picked = f1.multiselect("Group", list(logic.COVERAGE_GROUP_LABELS), format_func=lambda g: logic.COVERAGE_GROUP_LABELS[g])
    skills = f2.multiselect("Document", sorted({r["skill_id"] for r in cov["rows"]}))
    text = f3.text_input("Search")
    rows = logic.coverage_rows(cov, groups=picked, skills=skills, text=text)
    st.caption(f"{len(rows)} of {len(cov['rows'])} control(s).")
    if rows:
        st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)
    else:
        st.info("No control matches the filters.")
    with st.expander("How to read this"):
        st.markdown(
            "- ✅ **MET** / ❌ **NOT_MET**: a passive check evaluated the captured traffic. `Inferred` means the status is an inference, not a direct reading.\n"
            "- ❔ **NOT_OBSERVED**: the capture lacks what is needed (for example no login page or no response bodies). It is **not** a pass.\n"
            "- ⏳ **PENDING_PHASE_3**: needs active requests (read-only or write) with allowlist, rate limits and human approval. Run the ones that exist from the **Validation** page; this table updates afterwards.\n"
            "- 🚫 **NOT_VERIFIABLE_BLACK_BOX**: depends on org setup, metadata or source (for example encryption at rest, OWD, sharing rules)."
        )
