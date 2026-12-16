from __future__ import annotations

import pandas as pd
import streamlit as st

from sentinel.ui import logic
from sentinel.ui.common import require_report

STATUS_ICON = {"COMPLETED": "✅", "SKIPPED": "⏭️", "FAILED": "❌", "RUNNING": "⏳", "PENDING": "…"}


def render(client) -> None:
    st.title("Agent Execution")
    report = require_report(client)
    if report is None:
        return

    st.caption(f"Audit status: **{report['audit']['status']}** · mode **{report['audit']['mode']}** · AI "
               f"{'enabled' if report['audit']['llm_enabled'] else 'disabled'}")
    rows = logic.agent_rows(report)
    st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)

    st.subheader("What each agent did")
    for run in report["agent_runs"]:
        engine = "LLM" if logic.uses_llm(run) else "rules"
        with st.expander(f"{STATUS_ICON.get(run['status'], '')} {run['agent']} · {engine} · {run['findings_count']} finding(s)"):
            for t in run["tasks"]:
                st.markdown(f"- **{t['name']}** ({t['status'].lower()}){': ' + t['detail'] if t.get('detail') else ''}")
            if run["tools_used"]:
                st.caption("Tools: " + ", ".join(run["tools_used"]))
            for n in run["notes"]:
                st.info(n)
            for e in run["errors"]:
                st.error(e)

    usage = report.get("llm_usage") or {}
    st.subheader("AI usage")
    if not usage.get("calls"):
        st.caption("No LLM calls were made in this audit (deterministic mode, no consent, or no API key).")
    else:
        prog = logic.budget_progress(usage)
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Calls", usage["calls"])
        c2.metric("Tokens", f"{usage['total_tokens']:,}")
        c3.metric("Cost (est.)", f"${usage['total_usd']:.2f}")
        c4.metric("Unpriced calls", usage.get("unpriced_calls", 0), help="Calls for a model without a price in the table: cost is a lower bound")
        if prog["tokens"] is not None:
            st.progress(prog["tokens"], text=f"Token budget: {usage['total_tokens']:,} / {usage['budget']['max_total_tokens']:,}")
        if prog["usd"] is not None:
            st.progress(prog["usd"], text=f"Cost budget: ${usage['total_usd']:.2f} / ${usage['budget']['max_usd']:.2f}")
        st.markdown("**Which agent used the LLM, and why**")
        st.dataframe(pd.DataFrame(logic.llm_agent_rows(usage)), width="stretch", hide_index=True)
        with st.expander(f"Call log ({len(report['llm_calls'])} calls · prompts are never stored)"):
            st.dataframe(pd.DataFrame(logic.call_rows(report["llm_calls"])), width="stretch", hide_index=True)

    ai = logic.ai_insights(report)
    if ai:
        st.subheader("AI reasoning outputs")
        for i in ai:
            with st.expander(i["agent"]):
                if i.get("ai_summary"):
                    st.markdown(f"**Summary.** {i['ai_summary']}")
                if i.get("judged_not_vulnerable"):
                    st.markdown("**Reviewed and judged NOT vulnerable**")
                    for j in i["judged_not_vulnerable"]:
                        st.markdown(f"- `{j['subject']}` - {j['reasoning']}")
                if i.get("open_questions"):
                    st.markdown("**Open questions** (need more artifacts or a validation)")
                    for q in i["open_questions"]:
                        st.markdown(f"- {q}")
                if i.get("baseline_not_reported"):
                    st.markdown("**Rule-engine candidates the AI did not report** (review: discarded as authorized, or not examined)")
                    st.dataframe(pd.DataFrame(i["baseline_not_reported"]), width="stretch", hide_index=True)

    st.subheader("Validation proposals (human approval)")
    props = logic.proposals(report)
    if not props:
        st.caption("No validation was proposed.")
    else:
        st.warning(
            "These are PROPOSALS written by agents. Nothing was executed against the target. The **Validation** page runs the engine's own read-only "
            "plans (with your approval of each request); turning these agent proposals into executable requests (differential USER_A / USER_B tests) is Phase 3c. "
            "Until then, run them manually if you decide to."
        )
        for p in props:
            with st.expander(f"[{p['risk']}] {p['title']} · {p['from_agent']}"):
                st.markdown(f"**Hypothesis.** {p['hypothesis']}")
                st.markdown("**Steps**")
                for i, s in enumerate(p["steps"], 1):
                    st.markdown(f"{i}. {s}")
                st.caption(f"Status: {p['status']} · requires human approval: {p['requires_human_approval']} · evidence: {', '.join(p['evidence_ids']) or '-'}")

    with st.expander(f"Operation log ({len(report['operation_log'])} entries)"):
        if report["operation_log"]:
            df = pd.DataFrame(report["operation_log"])[["at", "actor", "operation", "target", "allowed", "detail"]]
            st.dataframe(df.head(500), width="stretch", hide_index=True)
        else:
            st.caption("No network operations were performed (passive audit).")
