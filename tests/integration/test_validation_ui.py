"""Phase 3d: human logins, plans and approvals from the UI/API, validation in the report/PDF, nothing lost on a re-run."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

pytest.importorskip("streamlit")
from fastapi.testclient import TestClient  # noqa: E402
from pypdf import PdfReader  # noqa: E402
from streamlit.testing.v1 import AppTest  # noqa: E402

from sentinel.api.main import app, get_service  # noqa: E402
from sentinel.domain.enums import AgentId, ValidationState  # noqa: E402
from sentinel.domain.validation import ItemStatus  # noqa: E402
from sentinel.services.audit_service import AuditService  # noqa: E402
from sentinel.services.runtime_settings import load_runtime_settings, save_runtime_settings  # noqa: E402
from tests.integration.test_validation_uiapi import AUDITOR, HOST, PREFIX, UiApi, make_audit, uiapi_item  # noqa: E402
from tests.unit.test_posture import SITE  # noqa: E402

APP = str(Path(__file__).resolve().parents[2] / "src" / "sentinel" / "ui" / "app.py")
LOGIN_URL = f"{SITE}{PREFIX}/login"
SECRET = "SESSION-VALUE-THAT-MUST-NEVER-LEAK"


def fake_capture(url, waiter, guard, oplog, *, actor, label, headless):
    """Stands in for the visible browser: the human 'logs in', then confirms through the API/UI."""
    oplog.record(actor, "LOGIN (manual)", url, True, f"human-driven login for {label}")
    waiter()
    return [
        {"name": "sid", "value": SECRET, "domain": HOST, "path": "/", "secure": True},
        {"name": "tracker", "value": "x", "domain": "ads.other-host.example", "path": "/"},  # not an allowed host: dropped
    ]


@pytest.fixture
def svc(settings):
    service = AuditService(settings)
    service.login_capture_fn = fake_capture
    app.dependency_overrides[get_service] = lambda: service
    yield service
    app.dependency_overrides.clear()


@pytest.fixture
def http(svc):
    return TestClient(app, base_url="http://testserver")


def start_login(http, audit_id, **over):
    body = {"label": "USER_A", "login_url": LOGIN_URL, "approved_by": AUDITOR, **over}
    return http.post(f"/audits/{audit_id}/validation/logins", json=body)


# ----------------------------------------------------------------------------- human login through the API

def test_login_is_confirmed_by_the_human_and_only_allowed_cookies_are_kept(svc, http, tmp_path):
    audit_id = make_audit(svc, tmp_path)
    r = start_login(http, audit_id)
    assert r.status_code == 200 and r.json()["status"] == "WAITING_FOR_LOGIN"
    assert svc.sessions.labels() == []  # nothing is read before the human confirms
    assert [s["status"] for s in http.get(f"/audits/{audit_id}/validation/logins").json()] == ["WAITING_FOR_LOGIN"]

    done = http.post(f"/audits/{audit_id}/validation/logins/USER_A/finish").json()
    assert done["status"] == "CAPTURED" and done["cookies"] == 1 and SECRET not in json.dumps(done)
    assert http.get("/validation/sessions").json() == ["USER_A"]

    log = svc.store.get_report(audit_id).operation_log
    assert any(e.operation == "LOGIN (manual)" and e.actor == AUDITOR for e in log)
    assert any(e.operation == "SESSION captured" for e in log)
    for data in (svc.export(audit_id, "json")[0], svc.export(audit_id, "pdf")[0]):
        assert SECRET.encode() not in data  # the session value is nowhere in the record

    assert http.delete("/validation/sessions/USER_A").json() == []
    assert svc.sessions.labels() == []


def test_a_login_can_be_cancelled_and_leaves_no_session(svc, http, tmp_path):
    audit_id = make_audit(svc, tmp_path)
    start_login(http, audit_id)
    r = http.post(f"/audits/{audit_id}/validation/logins/USER_A/cancel")
    assert r.status_code == 200 and r.json()["status"] == "CANCELLED"
    assert svc.sessions.labels() == []
    assert start_login(http, audit_id).status_code == 200  # a new attempt is possible afterwards
    http.post(f"/audits/{audit_id}/validation/logins/USER_A/cancel")


def test_login_refusals(svc, http, tmp_path):
    audit_id = make_audit(svc, tmp_path)
    assert start_login(http, audit_id, approved_by="  ").status_code == 400
    assert start_login(http, audit_id, label="ANONYMOUS").status_code == 400
    assert start_login(http, audit_id, label="bad label!").status_code == 400
    assert start_login(http, audit_id, login_url="https://evil.example.com/login").status_code == 400  # outside the audit scope
    assert start_login(http, audit_id, login_url=f"http://{HOST}/login").status_code == 400  # https only
    assert http.post("/audits/AUD-NOPE/validation/logins", json={"label": "A", "login_url": LOGIN_URL, "approved_by": "x"}).status_code == 404
    assert http.post(f"/audits/{audit_id}/validation/logins/USER_A/finish").status_code == 404  # none started
    assert start_login(http, audit_id).status_code == 200
    assert start_login(http, audit_id).status_code == 400  # already waiting
    http.post(f"/audits/{audit_id}/validation/logins/USER_A/cancel")
    assert svc.sessions.labels() == []


def test_a_failing_browser_is_reported_not_raised(svc, http, tmp_path):
    def broken(*a, **k):
        raise RuntimeError("Playwright could not open a window\nsecond line")

    svc.login_capture_fn = broken
    audit_id = make_audit(svc, tmp_path)
    start_login(http, audit_id)
    state = http.post(f"/audits/{audit_id}/validation/logins/USER_A/finish").json()
    assert state["status"] in ("FAILED", "WAITING_FOR_LOGIN")
    status = svc.logins.states(audit_id)[0]
    status._thread.join(5)
    assert status.status == "FAILED" and "could not open a window" in status.message and "second line" not in status.message


def test_the_global_allowlist_edited_in_the_ui_governs_logins_and_approvals(svc, http, tmp_path):
    audit_id = make_audit(svc, tmp_path)
    plan = svc.create_plan(audit_id)
    rs = load_runtime_settings(svc.settings)
    save_runtime_settings(svc.settings, rs.model_copy(update={"allowed_domains": ["somewhere-else.example.com"]}))
    assert start_login(http, audit_id).status_code == 400
    assert not svc.create_plan(audit_id).items  # the planner proposes nothing for a host outside the global allowlist
    with pytest.raises(ValueError, match="allowlist"):
        svc.approve_item(plan.id, plan.items[0].id, approved_by=AUDITOR)
    save_runtime_settings(svc.settings, rs.model_copy(update={"allowed_domains": [HOST]}))
    assert svc.approve_item(plan.id, plan.items[0].id, approved_by=AUDITOR).items[0].status == ItemStatus.APPROVED


# ----------------------------------------------------------------------------- the record: JSON, PDF, re-runs

def validated_audit(svc, tmp_path):
    audit_id = make_audit(svc, tmp_path, expectations=({"guest": ["Product2"]}, {"guest": []}))
    api = UiApi({"Product2": {}, "Contact": {}})
    plan = svc.create_plan(audit_id)
    item = uiapi_item(plan)
    svc.approve_item(plan.id, item.id, approved_by=AUDITOR)
    return audit_id, svc.run_plan(plan.id, run_by=AUDITOR, transport=api.transport)


def pdf_text(data: bytes) -> str:
    return "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(data)).pages)


def test_report_json_and_pdf_carry_the_validation_record(svc, tmp_path):
    audit_id, plan = validated_audit(svc, tmp_path)
    data = json.loads(svc.export(audit_id, "json")[0])
    val = data["validation"]
    items = val["plans"][0]["items"]
    assert any(i["status"] == "PROPOSED" and i["approved_by"] is None for i in items)  # the request nobody approved is listed, not sent
    item = next(i for i in items if i["approved_by"])
    assert item["approved_by"] == AUDITOR and item["status"] == "EXECUTED" and item["outcome"] == "DEVIATION" and item["method"] == "GET"
    assert val["totals"]["EXECUTED"] >= 1 and val["plans"][0]["last_run_by"] == AUDITOR
    assert "headers" not in json.dumps(val).lower() and "cookie" not in json.dumps(val).lower()
    text = pdf_text(svc.export(audit_id, "pdf")[0])
    assert "Active validation" in text and AUDITOR in text and "DEVIATION" in text


def test_approvals_made_after_the_last_run_are_in_the_export(svc, tmp_path):
    audit_id, plan = validated_audit(svc, tmp_path)
    follow = svc.store.get_plan(plan.followup_plan_id)
    svc.approve_item(follow.id, follow.items[0].id, approved_by="second.reviewer@example.com")
    data = json.loads(svc.export(audit_id, "json")[0])
    approvers = {i["approved_by"] for p in data["validation"]["plans"] for i in p["items"]}
    assert approvers >= {AUDITOR, "second.reviewer@example.com"}


def test_a_passive_audit_has_no_validation_section(svc, tmp_path):
    audit_id = make_audit(svc, tmp_path)
    assert json.loads(svc.export(audit_id, "json")[0])["validation"] is None
    assert "Active validation" not in pdf_text(svc.export(audit_id, "pdf")[0])


def test_running_the_analysis_again_keeps_what_the_engine_proved(svc, tmp_path):
    audit_id, _ = validated_audit(svc, tmp_path)
    before = svc.store.get_report(audit_id)
    proven = [f for f in before.findings if f.produced_by == AgentId.EXPLOIT_VALIDATION]
    assert proven and any(f.validation.state == ValidationState.CONFIRMED for f in proven)
    sent_before = [e for e in before.operation_log if e.operation == "VALIDATION run"]

    for _ in range(2):  # twice: carrying over must not duplicate anything
        again = svc.run(audit_id)
    kept = [f for f in again.findings if f.produced_by == AgentId.EXPLOIT_VALIDATION]
    assert sorted(f.fingerprint for f in kept) == sorted(f.fingerprint for f in proven)
    assert any(f.validation.state == ValidationState.CONFIRMED for f in kept)
    assert len([e for e in again.operation_log if e.operation == "VALIDATION run"]) == len(sent_before)
    assert again.validation and again.validation["plans"]
    row = next(r for r in again.coverage["rows"] if r["check_id"] == "XC-DECL-001")
    assert row["status"] == "NOT_MET"  # the coverage still counts the validation after the re-run


# ----------------------------------------------------------------------------- the Validation page

@pytest.fixture
def ui(svc, http, monkeypatch):
    monkeypatch.setattr("sentinel.ui.common.make_http_client", lambda: http)
    return svc


def open_validation(audit_id: str, **state) -> AppTest:
    at = AppTest.from_file(APP, default_timeout=60)
    at.session_state["page"], at.session_state["audit_id"] = "Validation", audit_id
    for k, v in state.items():
        at.session_state[k] = v
    return at.run()


def click(at: AppTest, *, key: str | None = None, label: str | None = None) -> AppTest:
    button = at.button(key=key) if key else next(b for b in at.button if b.label == label)
    return button.click().run()


def test_the_page_asks_for_a_report_first(ui):
    audit = ui.create_audit("no report", __import__("sentinel.domain.enums", fromlist=["AuditMode"]).AuditMode.BLACK_BOX)
    at = open_validation(audit.id)
    assert not at.exception and any("Run the audit first" in w.value for w in at.warning)


def test_expectations_are_saved_from_the_page_and_travel_into_the_next_plan(ui, tmp_path):
    audit_id = make_audit(ui, tmp_path)
    at = open_validation(audit_id)
    assert not at.exception
    at.checkbox(key=f"exp_on_guest_{audit_id}").check()
    at.text_input(key=f"exp_read_guest_{audit_id}").input("Product2, Pricebook2")
    click(at, label="Save expectations")
    assert not at.exception
    assert ui.store.get_audit(audit_id).inputs.expectations["guest"].readable_objects == ["Product2", "Pricebook2"]
    assert ui.store.get_audit(audit_id).inputs.expectations["guest"].createable_objects == []  # declared empty = nothing
    assert any("Expectations saved" in s.value for s in at.success)
    plan = ui.create_plan(audit_id)
    assert uiapi_item(plan).params["expected_readable"] == ["Product2", "Pricebook2"]


def test_a_human_approves_each_request_and_runs_the_plan_from_the_page(ui, tmp_path):
    audit_id = make_audit(ui, tmp_path, expectations=({"guest": ["Product2"]}, {"guest": []}))
    ui.http_transport = UiApi({"Product2": {}, "Contact": {}}).transport
    at = open_validation(audit_id)
    click(at, key="build_plan")
    assert not at.exception, [e.value for e in at.exception]
    plan = ui.store.list_plans(audit_id)[0]
    item = uiapi_item(plan)
    assert plan.counts()["PROPOSED"] == len(plan.items) and any("Nothing was sent" in s.value for s in at.success)

    at = open_validation(audit_id, validation_plan=plan.id)
    click(at, key=f"ap_{item.id}")  # no name typed
    assert any("Type your name" in e.value for e in at.error)
    assert ui.store.get_plan(plan.id).item(item.id).status == ItemStatus.PROPOSED

    at = open_validation(audit_id, validation_plan=plan.id)
    at.text_input(key="validation_by").input("Jane Auditor").run()
    click(at, key=f"ap_{item.id}")
    stored = ui.store.get_plan(plan.id).item(item.id)
    assert stored.status == ItemStatus.APPROVED and stored.approval.by == "Jane Auditor"
    assert ui.store.get_plan(plan.id).counts()["APPROVED"] == 1  # only the one request that was approved

    at = open_validation(audit_id, validation_plan=plan.id, validation_by="Jane Auditor")
    click(at, key=f"run_{plan.id}")
    assert not at.exception, [e.value for e in at.exception]
    done = ui.store.get_plan(plan.id)
    assert done.item(item.id).status == ItemStatus.EXECUTED and done.last_run_by == "Jane Auditor"
    assert [i.status for i in done.items if i.id != item.id] == [ItemStatus.PROPOSED] * (len(done.items) - 1)  # unapproved requests were not sent
    assert any("Run finished" in s.value and "follow-up plan" in s.value for s in at.success)
    assert at.session_state["validation_plan"] == done.followup_plan_id  # the page moved on to the derived requests
    assert any(f.rule_id == "ACTIVE-DECL-001" and f.validation.state == ValidationState.CONFIRMED for f in ui.store.get_report(audit_id).findings)

    follow = ui.store.get_plan(done.followup_plan_id)
    at = open_validation(audit_id, validation_plan=follow.id, validation_by="Jane Auditor")
    click(at, key=f"rj_{follow.items[0].id}")
    assert ui.store.get_plan(follow.id).items[0].status == ItemStatus.REJECTED


def test_a_run_button_without_approved_requests_is_disabled(ui, tmp_path):
    audit_id = make_audit(ui, tmp_path)
    plan = ui.create_plan(audit_id)
    at = open_validation(audit_id, validation_plan=plan.id)
    assert at.button(key=f"run_{plan.id}").disabled


def test_the_login_flow_runs_from_the_page(ui, tmp_path):
    audit_id = make_audit(ui, tmp_path)
    at = open_validation(audit_id)
    at.text_input(key=f"login_url_{audit_id}").input(LOGIN_URL)
    click(at, label="Open the login browser")
    assert any("Type your name" in e.value for e in at.error) and not ui.logins.states(audit_id)

    at = open_validation(audit_id, validation_by="Jane Auditor")
    at.text_input(key=f"login_url_{audit_id}").input(LOGIN_URL)
    click(at, label="Open the login browser")
    assert not at.exception, [e.value for e in at.exception]
    assert ui.logins.states(audit_id)[0].status == "WAITING_FOR_LOGIN" and ui.sessions.labels() == []

    at = open_validation(audit_id, validation_by="Jane Auditor")
    assert any("log in as this synthetic user" in i.value for i in at.info)
    click(at, key="fin_USER_A")
    assert ui.sessions.labels() == ["USER_A"]
    at = open_validation(audit_id, validation_by="Jane Auditor")
    assert any("USER_A" in m.value and "session loaded" in m.value for m in at.markdown)
    plan = ui.create_plan(audit_id)
    assert any(i.identity == "USER_A" for i in plan.items)  # the loaded identity gets its own enumeration
