"""Phase 3a: validation plans, per-item approval, guarded execution, engine-confirmed findings, coverage."""

from __future__ import annotations

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from sentinel.api.main import app, get_service
from sentinel.coverage import coverage_for_report
from sentinel.domain.enums import Actor, AuditMode, ReportBucket, ValidationState
from sentinel.domain.models import ActorContext, AuditInputs, AuditScope
from sentinel.domain.validation import ANONYMOUS, ItemKind, ItemStatus, Outcome, PlanItem, PlannedRequest
from sentinel.services.audit_service import AuditService
from sentinel.validation.scope import OperationLog, ScopeGuard, ScopeViolation
from tests.integration.test_posture_pipeline import _har_file

SITE = "shop.my.site.com"
SECRET = "SESSION-COOKIE-VALUE-123456"


class Recorder:
    """httpx MockTransport that records what was really sent."""

    def __init__(self, status: int = 301, location: str | None = f"https://{SITE}/"):
        self.status, self.location, self.requests = status, location, []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        headers = {"location": self.location} if self.location else {}
        return httpx.Response(self.status, headers=headers, text="<html>hello</html>")

    @property
    def transport(self):
        return httpx.MockTransport(self)


@pytest.fixture
def svc(settings):
    return AuditService(settings)


def make_audit(svc, tmp_path, *, domains=(SITE,), synthetic=True):
    inputs = AuditInputs(har_files=[_har_file(tmp_path)], actor=ActorContext(identity="guest"), target_url=f"https://{SITE}/s/")
    scope = AuditScope(allowed_domains=list(domains), max_requests=20, max_requests_per_second=1000)
    report = svc.run_new("validation", AuditMode.BLACK_BOX, inputs, scope, data_is_synthetic=synthetic)
    return report.audit.id


def approve_all(svc, plan, by="auditor@example.com"):
    for item in plan.items:
        svc.approve_item(plan.id, item.id, approved_by=by)
    return svc.store.get_plan(plan.id)


# ----------------------------------------------------------------------------- planning
def test_plan_lists_exact_requests_per_allowed_host_and_sends_nothing(svc, tmp_path):
    rec = Recorder()
    audit_id = make_audit(svc, tmp_path)
    plan = svc.create_plan(audit_id)
    assert [i.request.url for i in plan.items] == [f"http://{SITE}/s/"]
    item = plan.items[0]
    assert item.status == ItemStatus.PROPOSED and item.kind == ItemKind.READ and item.identity == ANONYMOUS
    assert item.check_ids == ["XC-ENC-002"] and item.request.plain_http and "Cookie" not in item.request.headers
    assert rec.requests == []


def test_hosts_outside_the_allowlist_are_not_planned(svc, tmp_path):
    audit_id = make_audit(svc, tmp_path, domains=("other.example.com",))
    plan = svc.create_plan(audit_id)
    assert plan.items == [] and any("outside the allowlist" in n for n in plan.notes)


def test_no_allowed_domains_means_no_plan(svc, tmp_path):
    plan = svc.create_plan(make_audit(svc, tmp_path, domains=()))
    assert plan.items == [] and any("no allowed domains" in n for n in plan.notes)


def test_credentials_can_never_be_part_of_a_plan():
    with pytest.raises(ValueError, match="credentials"):
        PlannedRequest(url="https://x.example.com/", headers={"Cookie": "sid=abc"})
    with pytest.raises(ValueError, match="credentials"):
        PlannedRequest(url="https://x.example.com/", headers={"authorization": "Bearer abc"})


# ----------------------------------------------------------------------------- approval gate
def test_nothing_is_sent_without_approval(svc, tmp_path):
    rec = Recorder()
    plan = svc.create_plan(make_audit(svc, tmp_path))
    out = svc.run_plan(plan.id, run_by="auditor@example.com", transport=rec.transport)
    assert rec.requests == [] and out.items[0].status == ItemStatus.PROPOSED
    assert any("no approved item" in n for n in out.notes)


def test_rejected_items_are_never_sent(svc, tmp_path):
    rec = Recorder()
    plan = svc.create_plan(make_audit(svc, tmp_path))
    svc.reject_item(plan.id, plan.items[0].id, rejected_by="auditor@example.com", note="not now")
    out = svc.run_plan(plan.id, run_by="auditor@example.com", transport=rec.transport)
    assert rec.requests == [] and out.items[0].status == ItemStatus.REJECTED


def test_approval_needs_a_named_human_and_an_allowlisted_host(svc, tmp_path):
    plan = svc.create_plan(make_audit(svc, tmp_path))
    with pytest.raises(ValueError, match="approved_by"):
        svc.approve_item(plan.id, plan.items[0].id, approved_by=" ")
    audit = svc.store.get_audit(plan.audit_id)
    audit.scope.allowed_domains = ["elsewhere.example.com"]
    svc.store.save_audit(audit)
    with pytest.raises(ValueError, match="allowlist"):
        svc.approve_item(plan.id, plan.items[0].id, approved_by="auditor@example.com")


def test_an_approval_is_void_if_the_item_is_edited_afterwards(svc, tmp_path):
    rec = Recorder()
    plan = approve_all(svc, svc.create_plan(make_audit(svc, tmp_path)))
    plan.items[0].request = plan.items[0].request.model_copy(update={"url": f"http://{SITE}/other"})
    svc.store.save_plan(plan)
    out = svc.run_plan(plan.id, run_by="auditor@example.com", transport=rec.transport)
    assert rec.requests == [] and out.items[0].status == ItemStatus.BLOCKED and "changed after" in out.items[0].block_reason


def test_run_needs_a_named_human(svc, tmp_path):
    plan = approve_all(svc, svc.create_plan(make_audit(svc, tmp_path)))
    with pytest.raises(ValueError, match="run_by"):
        svc.run_plan(plan.id, run_by="")


# ----------------------------------------------------------------------------- execution
def test_redirect_to_https_meets_the_control_and_is_recorded(svc, tmp_path):
    rec = Recorder(301, f"https://{SITE}/s/")
    plan = approve_all(svc, svc.create_plan(make_audit(svc, tmp_path)))
    out = svc.run_plan(plan.id, run_by="auditor@example.com", transport=rec.transport)
    item = out.items[0]
    assert item.status == ItemStatus.EXECUTED and item.result.outcome == Outcome.EXPECTED
    assert len(rec.requests) == 1 and str(rec.requests[0].url) == f"http://{SITE}/s/" and "cookie" not in rec.requests[0].headers
    assert out.new_finding_ids == []
    report = svc.store.get_report(plan.audit_id)
    row = next(r for r in report.coverage["rows"] if r["check_id"] == "XC-ENC-002")
    assert row["status"] == "MET" and row["group"] == "verified" and row["sources"][0].startswith("validation:")
    assert report.coverage["by_group"]["pending_phase_3"] == 15  # one active control settled
    ops = [e for e in svc.store.operation_log(plan.audit_id) if e.operation.startswith(("GET", "VALIDATION"))]
    assert any(e.operation == "VALIDATION run" for e in ops) and any(e.operation == "GET" and e.allowed for e in ops)


def test_plain_http_content_is_confirmed_by_the_engine_with_evidence(svc, tmp_path):
    rec = Recorder(200, None)
    plan = approve_all(svc, svc.create_plan(make_audit(svc, tmp_path)))
    out = svc.run_plan(plan.id, run_by="auditor@example.com", transport=rec.transport)
    assert out.items[0].result.outcome == Outcome.DEVIATION and len(out.new_finding_ids) == 1
    report = svc.store.get_report(plan.audit_id)
    finding = next(f for f in report.findings if f.rule_id == "ACTIVE-ENC-001")
    assert finding.validation.state == ValidationState.CONFIRMED and finding.bucket == ReportBucket.CONFIRMED_VULNERABILITY
    last = finding.validation.transitions[-1]
    assert last.by == Actor.EXPLOIT_VALIDATION_ENGINE and last.evidence_ids and finding.evidence[-1].id in last.evidence_ids
    assert finding.evidence[-1].source.startswith("validation:") and finding.produced_by.value == "AGENT_09_EXPLOIT_VALIDATION"
    row = next(r for r in report.coverage["rows"] if r["check_id"] == "XC-ENC-002")
    assert row["status"] == "NOT_MET" and finding.id in row["finding_ids"]
    assert [f for f in svc.store.list_findings(plan.audit_id) if f.rule_id == "ACTIVE-ENC-001"]


def test_inconclusive_response_never_settles_the_control(svc, tmp_path):
    rec = Recorder(503, None)
    plan = approve_all(svc, svc.create_plan(make_audit(svc, tmp_path)))
    out = svc.run_plan(plan.id, run_by="auditor@example.com", transport=rec.transport)
    assert out.items[0].result.outcome == Outcome.INCONCLUSIVE and out.new_finding_ids == []
    row = next(r for r in svc.store.get_report(plan.audit_id).coverage["rows"] if r["check_id"] == "XC-ENC-002")
    assert row["status"] == "NOT_OBSERVED" and row["group"] == "needs_data"


def test_a_retest_replaces_the_old_result(svc, tmp_path):
    audit_id = make_audit(svc, tmp_path)
    bad = approve_all(svc, svc.create_plan(audit_id))
    svc.run_plan(bad.id, run_by="a@example.com", transport=Recorder(200, None).transport)
    good = approve_all(svc, svc.create_plan(audit_id))
    svc.run_plan(good.id, run_by="a@example.com", transport=Recorder(301, f"https://{SITE}/s/").transport)
    row = next(r for r in svc.store.get_report(audit_id).coverage["rows"] if r["check_id"] == "XC-ENC-002")
    assert row["status"] == "MET"


def test_connection_errors_are_reported_not_hidden(svc, tmp_path):
    def boom(request):
        raise httpx.ConnectError("no route")

    plan = approve_all(svc, svc.create_plan(make_audit(svc, tmp_path)))
    out = svc.run_plan(plan.id, run_by="a@example.com", transport=httpx.MockTransport(boom))
    assert out.items[0].status == ItemStatus.ERROR and out.items[0].result.outcome == Outcome.INCONCLUSIVE


def test_run_requires_an_existing_report(svc, tmp_path):
    audit = svc.create_audit("no run", AuditMode.BLACK_BOX, AuditInputs(), AuditScope(allowed_domains=[SITE]))
    plan = svc.create_plan(audit.id)
    with pytest.raises(ValueError, match="run the audit first"):
        svc.run_plan(plan.id, run_by="a@example.com")


def test_request_budget_is_enforced_across_items(svc, tmp_path):
    rec = Recorder()
    audit_id = make_audit(svc, tmp_path)
    audit = svc.store.get_audit(audit_id)
    audit.scope.max_requests = 1
    svc.store.save_audit(audit)
    plan = svc.create_plan(audit_id)
    extra = plan.items[0].model_copy(update={"id": "VI-EXTRA", "request": PlannedRequest(url=f"http://{SITE}/second", plain_http=True)})
    plan.items.append(extra)
    svc.store.save_plan(plan)
    plan = approve_all(svc, plan)
    out = svc.run_plan(plan.id, run_by="a@example.com", transport=rec.transport)
    assert len(rec.requests) == 1
    assert [i.status for i in out.items] == [ItemStatus.EXECUTED, ItemStatus.BLOCKED] and "budget" in out.items[1].block_reason


# ----------------------------------------------------------------------------- safety rules
def custom_plan(svc, audit_id, item: PlanItem):
    plan = svc.create_plan(audit_id)
    plan.items = [item]
    svc.store.save_plan(plan)
    return plan


def https_item(**kw):
    base = dict(
        title="custom", hypothesis="h", evaluator="http_redirects_to_https", check_ids=["XC-ENC-002"],
        request=PlannedRequest(method="GET", url=f"https://{SITE}/s/"),
    )
    base.update(kw)
    return PlanItem(**base)


def test_item_needing_a_session_is_blocked_until_that_identity_logged_in(svc, tmp_path):
    rec = Recorder()
    audit_id = make_audit(svc, tmp_path)
    plan = approve_all(svc, custom_plan(svc, audit_id, https_item(identity="USER_A")))
    out = svc.run_plan(plan.id, run_by="a@example.com", transport=rec.transport)
    assert rec.requests == [] and out.items[0].status == ItemStatus.BLOCKED and "no session loaded for USER_A" in out.items[0].block_reason


def test_session_cookie_is_attached_from_memory_and_never_stored_anywhere(svc, tmp_path):
    rec = Recorder(301, f"https://{SITE}/s/")
    audit_id = make_audit(svc, tmp_path)
    svc.sessions.set_cookies("USER_A", [{"name": "sid", "value": SECRET, "domain": SITE, "path": "/", "secure": True}])
    plan = approve_all(svc, custom_plan(svc, audit_id, https_item(identity="USER_A")))
    out = svc.run_plan(plan.id, run_by="a@example.com", transport=rec.transport)
    assert out.items[0].status == ItemStatus.EXECUTED
    assert rec.requests[0].headers["cookie"] == f"sid={SECRET}"
    # the secret appears in no persisted artifact: plan, report JSON, PDF text, operation log, database file
    stored = svc.store.get_plan(plan.id).model_dump_json() + svc.export(audit_id, "json")[0].decode() + json.dumps([e.model_dump(mode="json") for e in svc.store.operation_log(audit_id)])
    assert SECRET not in stored
    assert SECRET.encode() not in (svc.settings.data_dir / "sentinel.db").read_bytes()
    assert SECRET not in repr(svc.sessions) and svc.sessions.labels() == ["USER_A"]


def test_session_for_another_host_is_not_sent(svc, tmp_path):
    rec = Recorder()
    audit_id = make_audit(svc, tmp_path)
    svc.sessions.set_cookies("USER_A", [{"name": "sid", "value": SECRET, "domain": "other.example.com", "path": "/"}])
    plan = approve_all(svc, custom_plan(svc, audit_id, https_item(identity="USER_A")))
    out = svc.run_plan(plan.id, run_by="a@example.com", transport=rec.transport)
    assert rec.requests == [] and out.items[0].status == ItemStatus.BLOCKED


def test_plain_http_probe_is_anonymous_get_only(svc, tmp_path):
    rec = Recorder()
    audit_id = make_audit(svc, tmp_path)
    svc.sessions.set_cookies("USER_A", [{"name": "sid", "value": SECRET, "domain": SITE}])
    item = https_item(identity="USER_A", request=PlannedRequest(url=f"http://{SITE}/", plain_http=True))
    out = svc.run_plan(approve_all(svc, custom_plan(svc, audit_id, item)).id, run_by="a@example.com", transport=rec.transport)
    assert rec.requests == [] and "anonymous GET/HEAD" in out.items[0].block_reason


def test_plain_http_is_refused_by_the_guard_unless_it_is_the_deliberate_probe():
    scope = AuditScope(allowed_domains=[SITE], active_testing_enabled=True, active_approved_by="a@example.com")
    guard = ScopeGuard(scope, OperationLog("t"))
    with pytest.raises(ScopeViolation, match="https"):
        guard.check("GET", f"http://{SITE}/", actor="a")
    guard.check("GET", f"http://{SITE}/", actor="a", allow_plain_http=True)
    with pytest.raises(ScopeViolation):  # the exception never covers state-changing methods
        guard.check("POST", f"http://{SITE}/", actor="a", allow_plain_http=True)


def test_read_item_cannot_use_a_state_changing_method(svc, tmp_path):
    rec = Recorder()
    audit_id = make_audit(svc, tmp_path)
    item = https_item(request=PlannedRequest(method="POST", url=f"https://{SITE}/s/", body="x=1"))
    out = svc.run_plan(approve_all(svc, custom_plan(svc, audit_id, item)).id, run_by="a@example.com", transport=rec.transport)
    assert rec.requests == [] and "not read-only" in out.items[0].block_reason


def write_item():
    return https_item(kind=ItemKind.WRITE, request=PlannedRequest(method="POST", url=f"https://{SITE}/s/x", body="a=1"))


def test_write_items_need_ack_and_a_synthetic_audit(svc, tmp_path):
    audit_id = make_audit(svc, tmp_path)
    plan = custom_plan(svc, audit_id, write_item())
    with pytest.raises(ValueError, match="write_ack"):
        svc.approve_item(plan.id, plan.items[0].id, approved_by="a@example.com")
    real = make_audit(svc, tmp_path, synthetic=False)
    plan2 = custom_plan(svc, real, write_item())
    with pytest.raises(ValueError, match="synthetic"):
        svc.approve_item(plan2.id, plan2.items[0].id, approved_by="a@example.com", write_ack=True)


def test_acknowledged_write_on_a_synthetic_audit_is_allowed_and_other_items_stay_read_only(svc, tmp_path):
    rec = Recorder(200, None)
    audit_id = make_audit(svc, tmp_path)
    plan = custom_plan(svc, audit_id, write_item())
    plan.items.append(https_item(title="read", request=PlannedRequest(method="POST", url=f"https://{SITE}/s/y", body="b=1")))
    svc.store.save_plan(plan)
    svc.approve_item(plan.id, plan.items[0].id, approved_by="a@example.com", write_ack=True)
    svc.approve_item(plan.id, plan.items[1].id, approved_by="a@example.com")
    out = svc.run_plan(plan.id, run_by="a@example.com", transport=rec.transport)
    assert [i.status for i in out.items] == [ItemStatus.EXECUTED, ItemStatus.BLOCKED]
    assert [r.method for r in rec.requests] == ["POST"] and "not read-only" in out.items[1].block_reason


# ----------------------------------------------------------------------------- sessions
def test_session_capture_keeps_only_allowlisted_cookies_in_memory(svc, tmp_path):
    audit_id = make_audit(svc, tmp_path)
    seen = {}

    def fake_capture(login_url, waiter, guard, oplog, *, actor, label, headless):
        guard.check("GET", login_url, actor=actor)
        seen["waited"] = waiter() is None
        return [{"name": "sid", "value": SECRET, "domain": SITE, "path": "/"}, {"name": "ads", "value": "x", "domain": "tracker.example.net", "path": "/"}]

    n = svc.capture_session(audit_id, "USER_A", f"https://{SITE}/login", approved_by="a@example.com", login_waiter=lambda: None, capture_fn=fake_capture)
    assert n == 1 and seen["waited"] and svc.sessions.labels() == ["USER_A"]
    assert svc.sessions.cookie_header("USER_A", f"https://{SITE}/s/") == f"sid={SECRET}"
    assert svc.sessions.cookie_header("USER_A", "https://tracker.example.net/") is None
    with pytest.raises(ValueError, match="reserved"):
        svc.capture_session(audit_id, ANONYMOUS, f"https://{SITE}/login", approved_by="a@example.com", login_waiter=lambda: None, capture_fn=fake_capture)
    with pytest.raises(ValueError, match="approved_by"):
        svc.capture_session(audit_id, "USER_B", f"https://{SITE}/login", approved_by="", login_waiter=lambda: None, capture_fn=fake_capture)


def test_session_store_respects_secure_path_and_domain():
    from sentinel.validation.sessions import SessionStore

    s = SessionStore()
    s.set_cookies("U", [
        {"name": "a", "value": "1", "domain": ".site.com", "path": "/s", "secure": True},
        {"name": "b", "value": "2", "domain": "site.com", "path": "/"},
        {"name": "", "value": "3", "domain": "site.com"},  # malformed: dropped
    ])
    assert s.cookie_header("U", "https://x.site.com/s/page") == "a=1"
    assert s.cookie_header("U", "https://site.com/s/page") == "a=1; b=2"
    assert s.cookie_header("U", "http://site.com/s/page") == "b=2"  # Secure cookie never goes over http
    assert s.cookie_header("U", "https://site.com/other") == "b=2"
    s.clear("U")
    assert s.labels() == []


@pytest.mark.usefixtures("browser_ok")
def test_real_browser_capture_reads_the_cookie_the_human_session_produced(svc, tmp_path):
    from tests.integration.lab_site import LabSite

    with LabSite() as site:
        audit = svc.create_audit("browser", AuditMode.BLACK_BOX, AuditInputs(), AuditScope(allowed_domains=["127.0.0.1"]))
        n = svc.capture_session(audit.id, "USER_A", site.base + "/login", approved_by="a@example.com", login_waiter=lambda: None, headless=True)
    assert n == 1 and svc.sessions.cookie_header("USER_A", "http://127.0.0.1/").startswith("sid=LAB-SESSION")


# ----------------------------------------------------------------------------- API
def test_api_plan_approve_run_flow(svc, tmp_path, monkeypatch):
    rec = Recorder(200, None)
    svc.http_transport = rec.transport
    audit_id = make_audit(svc, tmp_path)
    app.dependency_overrides[get_service] = lambda: svc
    try:
        http = TestClient(app)
        plan = http.post(f"/audits/{audit_id}/validation/plans").json()
        item = plan["items"][0]
        assert http.post(f"/validation/plans/{plan['id']}/run", json={"run_by": "a@example.com"}).json()["items"][0]["status"] == "PROPOSED"
        assert rec.requests == []
        assert http.post(f"/validation/plans/{plan['id']}/items/{item['id']}/approve", json={"approved_by": ""}).status_code == 400
        approved = http.post(f"/validation/plans/{plan['id']}/items/{item['id']}/approve", json={"approved_by": "a@example.com"}).json()
        assert approved["items"][0]["status"] == "APPROVED" and approved["items"][0]["approval"]["item_hash"]
        done = http.post(f"/validation/plans/{plan['id']}/run", json={"run_by": "a@example.com"}).json()
        assert done["items"][0]["status"] == "EXECUTED" and len(done["new_finding_ids"]) == 1
        assert http.get(f"/audits/{audit_id}/validation/plans").json()[0]["id"] == plan["id"]
        assert http.get("/validation/sessions").json() == []
        assert http.post("/validation/plans/VPL-NOPE/run", json={"run_by": "a@example.com"}).status_code == 404
        assert http.post("/audits/AUD-NOPE/validation/plans").status_code == 404
    finally:
        app.dependency_overrides.clear()


# ----------------------------------------------------------------------------- CLI
def test_cli_validate_asks_for_each_request(svc, tmp_path, monkeypatch):
    import argparse

    from sentinel import cli

    rec = Recorder(301, f"https://{SITE}/s/")
    svc.http_transport = rec.transport
    audit_id = make_audit(svc, tmp_path)
    answers = iter(["n"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    args = argparse.Namespace(audit_id=audit_id, approved_by="a@example.com", login=[], out=str(tmp_path / "out"))
    assert cli._validate(svc, args) == 0
    assert rec.requests == [] and svc.store.list_plans(audit_id)[0].items[0].status == ItemStatus.REJECTED

    answers = iter(["y"])
    assert cli._validate(svc, args) == 0
    assert len(rec.requests) == 1 and (tmp_path / "out" / "report.json").exists()


def test_coverage_for_report_ignores_runs_that_never_happened(svc, tmp_path):
    audit_id = make_audit(svc, tmp_path)
    plan = svc.create_plan(audit_id)
    report = svc.store.get_report(audit_id)
    cov = coverage_for_report(report, [plan])
    assert next(r for r in cov.rows if r.check_id == "XC-ENC-002").status.value == "PENDING_PHASE_3"
