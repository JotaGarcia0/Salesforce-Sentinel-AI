from __future__ import annotations

import streamlit as st

from sentinel.ui.client import ApiError
from sentinel.ui.common import api_guard, current_audit_id, invalidate_report, request_nav

MODES = {
    "BLACK_BOX": "Black box - external attacker view (HAR, LWC delivered to the browser, site map)",
    "WHITE_BOX": "White box - Apex/metadata source (no HAR required)",
    "COMBINED": "Combined - traffic + source (best signal)",
}


def _split(text: str) -> list[str]:
    return [x.strip() for x in text.replace("\n", ",").split(",") if x.strip()]


def _create_form(client) -> None:
    env = (api_guard(client.settings, default={}) or {}).get("environment", {})
    with st.form("create_audit"):
        name = st.text_input("Audit name", placeholder="Acme portal - customer role")
        mode = st.selectbox("Mode", list(MODES), format_func=lambda m: MODES[m], index=2)
        target = st.text_input("Target URL (optional, only used by passive/guarded recon)", placeholder="https://acme.my.site.com/s/")
        st.markdown("**Who is the audited user?** The agents judge authorization against this actor, so the more precise, the better.")
        c1, c2 = st.columns(2)
        label = c1.text_input("Actor label", value="USER_A")
        identity = c1.selectbox(
            "Identity kind of the captured traffic", ["unknown", "guest", "authenticated"],
            help="Guest-only checks (e.g. raw record Ids in guest calls) are evaluated only when you declare a guest capture.",
        )
        accounts = c1.text_input("Account Ids the user belongs to", help="Comma separated (synthetic ACCOUNT_A)")
        names = c2.text_input("Account names", help="Comma separated")
        others = c2.text_input("Foreign-tenant markers (must never be visible)", help="Ids / names / emails of synthetic ACCOUNT_B")
        domains = st.text_input("Allowed domains (scope)", help="Comma separated. Only these hosts may ever be contacted.")
        st.markdown("**AI reasoning**")
        llm = st.checkbox("Allow Claude to reason over this audit's data", value=False,
                          help="Explicit consent per audit. Data is sanitised before leaving this machine according to the data policy below.")
        synthetic = st.checkbox("All data in this audit is synthetic / lab data", value=False, help="Required for the full_lab data policy.")
        st.markdown("**Autonomous explorer (optional)**")
        explore = st.checkbox(
            "Explore the target site automatically as a guest, then audit it", value=False, key="explore_on_create",
            help="A headless browser follows links and safe controls of the Target URL without logging in and attaches the traffic to this audit. Needs the identity 'guest', the Target URL and your name.",
        )
        explore_by = st.text_input("Your name (human who authorises the exploration)", key="explore_by", help="Recorded in the operation log. Only used if the explorer is ticked.")
        e1, e2, e3 = st.columns(3)
        explore_limits = {
            "max_pages": int(e1.number_input("Max pages", 1, 100, 15, key="explore_pages")),
            "max_depth": int(e2.number_input("Max depth", 0, 6, 2, key="explore_depth")),
            "max_seconds": int(e3.number_input("Max seconds", 30, 1800, 300, step=30, key="explore_seconds")),
        }
        st.caption(
            f"Data policy: `{env.get('llm_data_policy', '?')}` · model `{env.get('llm_model', '?')}` · budget {env.get('budget_max_tokens', 0):,} tokens / "
            f"${env.get('budget_max_usd', 0)} per audit"
        )
        if llm and not env.get("llm_configured"):
            st.warning("No Anthropic API key is configured on the server: agents will fall back to the deterministic rules.")
        submitted = st.form_submit_button("Create audit", type="primary")
    if submitted:
        if not name.strip():
            st.error("Name is required.")
            return
        if explore:
            problems = [
                msg for ok, msg in [
                    (identity == "guest", "the explorer is anonymous: set 'Identity kind' to guest"),
                    (bool(target.strip()), "the explorer needs the Target URL"),
                    (bool(explore_by.strip()), "your name is required to authorise the exploration"),
                ] if not ok
            ]
            if problems:
                st.error("Autonomous explorer: " + "; ".join(problems) + ".")
                return
        audit = api_guard(client.create_audit, {
            "name": name.strip(), "mode": mode, "target_url": target or None, "allowed_domains": _split(domains), "llm_enabled": llm,
            "data_is_synthetic": synthetic,
            "actor": {"label": label or "USER_A", "identity": identity, "account_ids": _split(accounts), "account_names": _split(names), "other_tenant_markers": _split(others)},
        })
        if audit:
            invalidate_report()
            if explore:
                ok, message = _explore(client, audit["id"], {"approved_by": explore_by.strip(), "start_url": target.strip(), **explore_limits}, run_after=True)
                st.session_state["_flash"] = ("success" if ok else "error", f"Audit '{audit['name']}' created. {message}")
                request_nav(page="Findings" if ok else None, audit_id=audit["id"])
            request_nav(audit_id=audit["id"])


def _explore(client, audit_id: str, payload: dict, *, run_after: bool) -> tuple[bool, str]:
    """Run the guest exploration (and optionally the audit). Returns (ok, message): errors are reported, never raised."""
    try:
        with st.spinner("Exploring the site as a guest... (up to the time limit you set)"):
            result = client.crawl(audit_id, payload)
        s = result["summary"]
        text = f"Explorer visited {s['pages']} page(s), {s['components']} component(s), {s['apex_methods']} Apex method(s)."
        if s.get("limits_hit"):
            text += f" Limits hit: {', '.join(s['limits_hit'])}."
        if run_after:
            with st.spinner("Agents are working..."):
                report = client.run(audit_id)
            text += f" Audit finished: {len(report['findings'])} finding(s)."
    except ApiError as exc:
        return False, f"Exploration failed ({exc.status}): {exc}" + (" Open Settings > Guardrails to allow the host." if "allowlist" in str(exc) else "")
    invalidate_report(audit_id)
    return True, text


def _explorer_panel(client, audit: dict) -> None:
    if audit["inputs"]["actor"].get("identity") != "guest":
        st.info("The explorer available here is anonymous. Create the audit with the identity kind **guest**, or explore as a logged-in user from the CLI: `sentinel crawl --login --show-browser`.")
        return
    st.caption(
        "A headless browser follows links and safe controls without logging in. State-changing requests are blocked and write-like actions "
        "(add to cart, submit...) are never clicked. The host must be in **Settings > Allowed domains**."
    )
    aid = audit["id"]
    with st.form(f"explore_{aid}"):
        url = st.text_input("Start URL", value=audit["inputs"].get("target_url") or "", key=f"ex_url_{aid}")
        by = st.text_input("Your name (human who authorises the exploration)", key=f"ex_by_{aid}")
        extra = st.text_input("Extra hosts the site loads from (optional, comma separated)", key=f"ex_hosts_{aid}", help="e.g. the CDN of the site. Each must be in the global allowlist.")
        c1, c2, c3 = st.columns(3)
        limits = {
            "max_pages": int(c1.number_input("Max pages", 1, 100, 15, key=f"ex_pages_{aid}")),
            "max_depth": int(c2.number_input("Max depth", 0, 6, 2, key=f"ex_depth_{aid}")),
            "max_seconds": int(c3.number_input("Max seconds", 30, 1800, 300, step=30, key=f"ex_secs_{aid}")),
        }
        run_after = st.checkbox("Run the audit right after exploring", value=True, key=f"ex_run_{aid}")
        go = st.form_submit_button("Explore the site", type="primary")
    if not go:
        return
    if not url.strip() or not by.strip():
        st.error("The start URL and your name are required.")
        return
    ok, message = _explore(client, aid, {"approved_by": by.strip(), "start_url": url.strip(), "extra_hosts": _split(extra), **limits}, run_after=run_after)
    st.session_state["_flash"] = ("success" if ok else "error", message)
    request_nav(page="Findings" if ok and run_after else None, audit_id=aid)


def _attach_inputs(client, audit: dict) -> None:
    st.markdown("#### 2 · Attach inputs")
    inp = audit["inputs"]
    cols = st.columns(5)
    cols[0].metric("HAR files", len(inp["har_files"]))
    cols[1].metric("Apex sources", len(inp["apex_paths"]))
    cols[2].metric("LWC sources", len(inp["lwc_paths"]))
    cols[3].metric("Metadata", len(inp["metadata_paths"]))
    cols[4].metric("Site map", "yes" if inp.get("sitemap_file") else "no")
    st.caption("HAR files are sanitised on upload: cookies, tokens and credentials are redacted before anything is stored.")
    ver = st.session_state.setdefault("_upload_ver", 0)

    def upload(label: str, types: list[str], send, multiple: bool = False, key: str = "") -> None:
        files = st.file_uploader(label, type=types, accept_multiple_files=multiple, key=f"up_{key}_{audit['id']}_{ver}")
        files = files if isinstance(files, list) else ([files] if files else [])
        if files and st.button(f"Upload {len(files)} file(s)", key=f"btn_{key}_{audit['id']}_{ver}"):
            ok = 0
            for f in files:
                if api_guard(send, f.name, f.getvalue()) is not None:
                    ok += 1
            if ok:
                st.session_state["_upload_ver"] = ver + 1
                invalidate_report(audit["id"])
                request_nav()

    t1, t2, t3, t4 = st.tabs(["Traffic (HAR) + site map", "Source code", "Metadata", "Autonomous explorer (guest)"])
    with t4:
        _explorer_panel(client, audit)
    with t1:
        upload("HAR captures (export from the browser DevTools, or from `sentinel crawl`)", ["har", "json"], lambda n, c: client.upload_har(audit["id"], n, c), True, "har")
        upload("Site map JSON (produced by `sentinel crawl`)", ["json"], lambda n, c: client.upload_sitemap(audit["id"], n, c), False, "map")
        st.caption("Guest exploration is available in the last tab. Authenticated exploration needs a visible browser for the human login, so it runs from the CLI: `sentinel crawl --help`.")
    with t2:
        if audit["mode"] == "BLACK_BOX":
            st.info("Black-box audits ignore Apex source (an external attacker does not have it). LWC JavaScript is allowed: browsers receive it.")
        upload("Apex classes (.cls / ZIP)", ["cls", "trigger", "zip"], lambda n, c: client.upload_source(audit["id"], "apex", n, c), True, "apex")
        upload("LWC components (ZIP of the lwc folder, or .js/.html files)", ["zip", "js", "html"], lambda n, c: client.upload_source(audit["id"], "lwc", n, c), True, "lwc")
    with t3:
        upload("Metadata (ZIP: profiles, permission sets, sharing, flows...)", ["zip", "xml"], lambda n, c: client.upload_source(audit["id"], "metadata", n, c), True, "meta")
        st.caption("Metadata analysis arrives in Phase 2; files are stored but not analysed yet.")


def render(client) -> None:
    st.title("New Audit")
    st.markdown("#### 1 · Create")
    _create_form(client)

    audit_id = current_audit_id()
    audits = {a["id"]: a for a in (api_guard(client.list_audits, default=[]) or [])}
    audit = audits.get(audit_id) if audit_id else None
    if audit is None:
        return
    st.divider()
    st.subheader(f"{audit['name']} · {audit['mode']}")
    _attach_inputs(client, audit)

    st.markdown("#### 3 · Run")
    inp = audit["inputs"]
    ready = bool(inp["har_files"] or inp["apex_paths"] or inp["lwc_paths"] or inp.get("sitemap_file"))
    if not ready:
        st.info("Attach at least one input to run the audit.")
    st.caption("AI reasoning: " + ("enabled for this audit" if audit["llm_enabled"] else "disabled (deterministic rules only)"))
    if st.button("Run audit", type="primary", disabled=not ready):
        with st.spinner("Agents are working... (AI-reasoned audits can take several minutes)"):
            report = api_guard(client.run, audit["id"])
        if report is not None:
            invalidate_report(audit["id"])
            st.success(f"Audit finished: {len(report['findings'])} finding(s).")
            request_nav(page="Findings")
