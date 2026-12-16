"""Active validation (Phase 3): expected access, identities, plans and per-request human approval.

Everything here goes through the API. Nothing is sent to the target until a named human approves an exact request and
then launches the run; the engine only ever sends approved items, through the scope guard.
"""

from __future__ import annotations

import streamlit as st

from sentinel.ui.client import ApiError
from sentinel.ui.common import api_guard, current_audit_id, get_report, goto, invalidate_report, request_nav

PERSONAS = {"guest": "Guest (not logged in)", "authenticated": "Authenticated (portal user)"}
STATUS_ICON = {"PROPOSED": "🟡", "APPROVED": "🟢", "REJECTED": "⚪", "EXECUTED": "✅", "BLOCKED": "⛔", "ERROR": "❗"}
OUTCOME_ICON = {"EXPECTED": "✅", "DEVIATION": "❌", "INCONCLUSIVE": "❔", "INFORMATIONAL": "ℹ️"}


def _split(text: str) -> list[str]:
    return [x.strip() for x in text.replace("\n", ",").split(",") if x.strip()]


def _done(message: str, **state) -> None:
    """Leave a message for the next run (shown by the app shell) and re-render with fresh data."""
    invalidate_report()
    st.session_state["_flash"] = ("success", message)
    request_nav(**state)


def _call(fn, *args):
    """Run an API call; report an error here instead of raising. Returns None on error."""
    try:
        return fn(*args)
    except ApiError as exc:
        st.error(f"{exc}")
        return None


def render(client) -> None:
    st.title("Validation")
    audit_id = current_audit_id()
    if not audit_id:
        st.info("Select an audit in the sidebar, or create one in **New Audit**.")
        return
    if get_report(client, audit_id) is None:
        st.warning("Run the audit first (**New Audit**): validation results are attached to its report.")
        st.button("Go to New Audit", on_click=goto, args=("New Audit",))
        return
    audit = api_guard(client.get_audit, audit_id)
    if audit is None:
        return
    st.caption(
        "Active validation sends real requests to the target, so it works in four steps: you declare what each persona should reach, "
        "you load the identities, the tool proposes EXACT requests, and a named human approves each one before anything is sent. "
        "Only read-only requests exist today. Only hosts of the global allowlist (**Settings**) can be contacted."
    )
    by = st.text_input("Your name (the human who approves and launches)", key="validation_by", help="Recorded with every approval and run.")
    st.markdown("#### 1 · Expected access")
    _expectations(client, audit)
    st.markdown("#### 2 · Identities")
    _identities(client, audit, by)
    st.markdown("#### 3 · Plans and approvals")
    _plans(client, audit, by)


# --------------------------------------------------------------------------- 1 · expectations

def _expectations(client, audit: dict) -> None:
    aid = audit["id"]
    current = audit["inputs"].get("expectations") or {}
    st.caption(
        "What each persona is MEANT to reach. Without it the engine can only list what it finds (an inventory for you to judge); with it, "
        "extra reach is reported as a deviation and the rest as met. Leave a persona unchecked to stay in inventory mode. "
        "Declaring an empty list means \"nothing\"."
    )
    with st.form(f"expectations_{aid}"):
        entered = {}
        for persona, label in PERSONAS.items():
            cur = current.get(persona) or {}
            st.markdown(f"**{label}**")
            on = st.checkbox("Declare expectations for this persona", value=persona in current, key=f"exp_on_{persona}_{aid}")
            read = st.text_input("May read these objects", value=", ".join(cur.get("readable_objects", [])), key=f"exp_read_{persona}_{aid}", placeholder="Product2, Pricebook2")
            create = st.text_input("May create these objects", value=", ".join(cur.get("createable_objects", [])), key=f"exp_create_{persona}_{aid}", placeholder="(none)")
            entered[persona] = (on, read, create)
        saved = st.form_submit_button("Save expectations")
    if saved:
        body = {p: {"readable_objects": _split(r), "createable_objects": _split(c)} for p, (on, r, c) in entered.items() if on}
        if _call(client.put_expectations, aid, body) is not None:
            _done("Expectations saved. Build a new plan so the items carry them.")


# --------------------------------------------------------------------------- 2 · identities

def _identities(client, audit: dict, by: str) -> None:
    aid = audit["id"]
    st.caption(
        "The guest (anonymous) identity is always available. A logged-in identity is captured by YOU in a visible browser window that opens on the "
        "machine running the API: credentials and MFA never reach Sentinel, only the session cookies of allowed hosts are kept, in memory, until the API restarts."
    )
    loaded = api_guard(client.loaded_sessions, default=[]) or []
    logins = api_guard(client.logins, aid, default=[]) or []
    for label in loaded:
        c1, c2 = st.columns([5, 1])
        c1.markdown(f"✅ **{label}** · session loaded (in memory)")
        if c2.button("Remove", key=f"rm_{label}") and _call(client.clear_session, label) is not None:
            _done(f"Session {label} removed from memory.")
    if not loaded:
        st.caption("No logged-in identity is loaded.")
    for lg in logins:
        label = lg["label"]
        if lg["status"] == "WAITING_FOR_LOGIN":
            st.info(f"**{label}**: log in as this synthetic user in the browser window that opened (MFA included), then confirm here.")
            b1, b2, b3 = st.columns(3)
            if b1.button("I have logged in: capture the session", key=f"fin_{label}", type="primary"):
                out = _call(client.finish_login, aid, label)
                if out is not None:
                    _done(out["message"])
            if b2.button("Cancel", key=f"can_{label}") and _call(client.cancel_login, aid, label) is not None:
                _done(f"Login for {label} cancelled.")
            b3.button("Refresh status", key=f"ref_{label}")
        elif lg["status"] in ("FAILED", "CANCELLED") and label not in loaded:
            st.warning(f"**{label}**: {lg['message']}")
    with st.form(f"login_{aid}"):
        c1, c2 = st.columns([1, 3])
        label = c1.text_input("Identity label", value="USER_A", key=f"login_label_{aid}")
        url = c2.text_input("Login URL", value=audit["inputs"].get("target_url") or "", key=f"login_url_{aid}")
        go = st.form_submit_button("Open the login browser")
    if go:
        if not by.strip():
            st.error("Type your name at the top first: the login is recorded as done by you.")
        else:
            out = _call(client.start_login, aid, {"label": label.strip(), "login_url": url.strip(), "approved_by": by.strip()})
            if out is not None:
                _done(f"A browser window was opened for {out['label']} on the machine running the API.")


# --------------------------------------------------------------------------- 3 · plans

def _plans(client, audit: dict, by: str) -> None:
    aid = audit["id"]
    plans = list(reversed(api_guard(client.plans, aid, default=[]) or []))
    st.caption("Building a plan sends nothing: it only proposes requests. A plan includes one enumeration per identity that is loaded when you build it.")
    if st.button("Build a new plan", key="build_plan", type="primary" if not plans else "secondary"):
        plan = _call(client.create_plan, aid)
        if plan is not None:
            _done(f"Plan {plan['id']} built with {len(plan['items'])} proposed request(s). Nothing was sent.", validation_plan=plan["id"])
    if not plans:
        st.info("No plan yet.")
        return
    ids = [p["id"] for p in plans]
    if st.session_state.get("validation_plan") not in ids:
        st.session_state["validation_plan"] = ids[0]
    labels = {p["id"]: f"{p['id']} · {len(p['items'])} request(s)" + (" · follow-up" if p.get("parent_plan_id") else "") for p in plans}
    plan_id = st.selectbox("Plan", ids, key="validation_plan", format_func=lambda i: labels[i])
    _plan_view(client, audit, next(p for p in plans if p["id"] == plan_id), by)


def _plan_view(client, audit: dict, plan: dict, by: str) -> None:
    for note in plan.get("notes", []):
        st.caption(f"Note: {note}")
    if plan.get("parent_plan_id"):
        st.caption(f"Follow-up of plan `{plan['parent_plan_id']}`: derived from the responses of the approved requests.")
    counts: dict[str, int] = {}
    for it in plan["items"]:
        counts[it["status"]] = counts.get(it["status"], 0) + 1
    cols = st.columns(4)
    cols[0].metric("Proposed", counts.get("PROPOSED", 0))
    cols[1].metric("Approved", counts.get("APPROVED", 0))
    cols[2].metric("Executed", counts.get("EXECUTED", 0))
    cols[3].metric("Rejected / blocked / error", counts.get("REJECTED", 0) + counts.get("BLOCKED", 0) + counts.get("ERROR", 0))

    for item in plan["items"]:
        _item_view(client, plan, item, by)

    approved = [i for i in plan["items"] if i["status"] == "APPROVED"]
    st.markdown("##### Run")
    st.caption(f"{len(approved)} approved request(s) will be sent through the scope guard (allowlist, rate limit, request budget). Nothing else is sent.")
    if st.button(f"Run {len(approved)} approved request(s)", key=f"run_{plan['id']}", type="primary", disabled=not approved):
        if not by.strip():
            st.error("Type your name at the top first: the run is recorded as launched by you.")
            return
        with st.spinner("Sending the approved requests..."):
            out = _call(client.run_plan, plan["id"], by.strip())
        if out is not None:
            executed = sum(1 for i in out["items"] if i["status"] == "EXECUTED")
            msg = f"Run finished: {executed} executed, {len(out.get('new_finding_ids', []))} finding(s) raised by the engine."
            follow = out.get("followup_plan_id")
            if follow:
                msg += " The responses made more requests necessary: a follow-up plan was created and is now selected. Each of its requests needs your approval."
            _done(msg + " Control Coverage was updated.", validation_plan=follow or plan["id"])
    n1, n2 = st.columns(2)
    n1.button("Open Control Coverage", on_click=goto, args=("Control Coverage",), key=f"cov_{plan['id']}")
    n2.button("Open Findings", on_click=goto, args=("Findings",), key=f"fnd_{plan['id']}")


def _item_view(client, plan: dict, item: dict, by: str) -> None:
    status = item["status"]
    head = f"{STATUS_ICON.get(status, '')} {status} · {item['title']}"
    with st.expander(head, expanded=status == "PROPOSED" and len(plan["items"]) <= 6):
        st.markdown(f"**{item['kind']}** request as **{item['identity']}**")
        st.code(f"{item['request']['method']} {item['request']['url']}", language="http")
        st.markdown(f"**Why.** {item['hypothesis']}")
        if item.get("check_ids"):
            st.caption("Controls: " + ", ".join(item["check_ids"]))
        if item.get("approval"):
            st.caption(f"Approved by {item['approval']['by']} at {item['approval']['at']}")
        if item.get("block_reason"):
            st.warning(item["block_reason"])
        res = item.get("result")
        if res:
            code = f" (HTTP {res['status_code']})" if res.get("status_code") else ""
            st.markdown(f"**Result: {OUTCOME_ICON.get(res['outcome'], '')} {res['outcome']}**{code}: {res['summary']}")
            for check, verdict in (res.get("per_check") or {}).items():
                st.caption(f"{check}: {verdict['outcome']} · {verdict['summary']}")
        if status not in ("PROPOSED", "BLOCKED", "APPROVED"):
            return
        ack = st.checkbox("I understand this request changes (synthetic) data", key=f"ack_{item['id']}") if item["kind"] == "WRITE" else False
        c1, c2, _ = st.columns([2, 1, 3])
        if status != "APPROVED" and c1.button("Approve this exact request", key=f"ap_{item['id']}"):
            if not by.strip():
                st.error("Type your name at the top first: the approval is recorded under it.")
            elif _call(client.approve_item, plan["id"], item["id"], {"approved_by": by.strip(), "write_ack": bool(ack)}) is not None:
                _done(f"Approved: {item['title']}")
        if c2.button("Reject", key=f"rj_{item['id']}"):
            if not by.strip():
                st.error("Type your name at the top first.")
            elif _call(client.reject_item, plan["id"], item["id"], {"rejected_by": by.strip()}) is not None:
                _done(f"Rejected: {item['title']}")
