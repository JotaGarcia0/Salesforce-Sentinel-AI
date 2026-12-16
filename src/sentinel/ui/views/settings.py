from __future__ import annotations

import pandas as pd
import streamlit as st

from sentinel.ui.common import api_guard


def _split(text: str) -> list[str]:
    return [x.strip() for x in text.replace("\n", ",").split(",") if x.strip()]


def render(client) -> None:
    st.title("Settings")
    data = api_guard(client.settings)
    if data is None:
        return
    rt, env = data["runtime"], data["environment"]

    st.subheader("Guardrails (editable)")
    st.caption("Non-secret settings, stored in the data folder. Secrets such as the API key are environment variables only and are never shown or saved here.")
    with st.form("runtime"):
        domains = st.text_area("Allowed domains (global allowlist)", value=", ".join(rt["allowed_domains"]), help="Hosts that may ever be contacted by any audit")
        orgs = st.text_input("Allowed Salesforce org Ids", value=", ".join(rt["allowed_org_ids"]))
        c1, c2, c3 = st.columns(3)
        max_req = c1.number_input("Max requests per audit", 1, 5000, int(rt["max_requests_per_audit"]))
        timeout = c2.number_input("Request timeout (s)", 1.0, 120.0, float(rt["request_timeout_seconds"]))
        rps = c3.number_input("Max requests / second", 0.1, 50.0, float(rt["max_requests_per_second"]))
        saved = st.form_submit_button("Save", type="primary")
    if saved:
        out = api_guard(client.save_settings, {**rt, "allowed_domains": _split(domains), "allowed_org_ids": _split(orgs), "max_requests_per_audit": int(max_req),
                                               "request_timeout_seconds": float(timeout), "max_requests_per_second": float(rps)})
        if out:
            st.success("Saved.")

    st.subheader("AI (read-only: set through environment variables)")
    c = st.columns(4)
    c[0].metric("API key", "configured" if env["anthropic_api_key_configured"] else "missing")
    c[1].metric("Default model", env["llm_model"])
    c[2].metric("Data policy", env["llm_data_policy"])
    c[3].metric("Budget / audit", f"{env['budget_max_tokens']:,} tok · ${env['budget_max_usd']}")
    if not env.get("llm_configured"):
        st.warning("The LLM is not configured: audits run with the deterministic rule engine only. Set `SENTINEL_ANTHROPIC_API_KEY` and restart the API.")
    st.caption(
        "Data policy: `masked` removes secrets and masks personal data (Salesforce Ids and structure are kept) · `structure_only` sends names and types only · "
        "`full_lab` sends everything and is only honoured for audits flagged as synthetic. Model ids and prices are NOT verified by the project."
    )

    st.subheader("Per-agent AI configuration")
    agents = data.get("agents", [])
    st.dataframe(
        pd.DataFrame([{"agent": a["agent"], "enabled": a["enabled"], "model": a["model"], "max_steps": a["max_steps"], "skills": ", ".join(a["skills"]) + (" (override)" if a["skills_overridden"] else ""),
                       "override with": a["env_prefix"] + "ENABLED|MODEL|MAX_STEPS|SKILLS"} for a in agents]),
        width="stretch", hide_index=True,
    )
    for a in agents:
        with st.expander(f"Tools available to {a['agent']}"):
            st.write(", ".join(f"`{t}`" for t in a["tools"]))

    with st.expander("Environment"):
        st.json({k: v for k, v in env.items() if k not in ("anthropic_api_key_configured",)})
