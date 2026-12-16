"""Phase 3b: read-only UI API enumeration per identity (LWR sites), follow-up plans and honest coverage."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from sentinel.api.main import app, get_service
from sentinel.domain.enums import AuditMode, ValidationState
from sentinel.domain.models import ActorContext, AuditInputs, AuditScope
from sentinel.domain.validation import ItemStatus, Outcome
from sentinel.services.audit_service import AuditService
from sentinel.validation.uiapi import BATCH_SIZE, safe_object_names
from tests.unit.test_posture import AURA_PING, SITE, _entry

HOST = "shop.my.site.com"
PREFIX = "/portal"
ROOT = f"{PREFIX}/webruntime/api/services/data/v59.0/ui-api"
LWR_ENTRY = _entry(f"{SITE}{PREFIX}/webruntime/api/services/data/v59.0/ui-api/object-info/Account", mime="application/json", body="{}")
AUDITOR = "auditor@example.com"


class UiApi:
    """Mock LWR runtime: records requests, answers object-info directory and batch like the documented UI API."""

    def __init__(self, objects: dict[str, dict] | None = None, status: int = 200):
        self.objects = objects if objects is not None else {"Product2": {}, "Contact": {}, "Account": {}}
        self.status = status
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.status != 200:
            return httpx.Response(self.status, json={"errorCode": "UNAUTHORIZED", "message": "Unauthorized access"})
        path = request.url.path
        if path.endswith("/ui-api/object-info/"):
            return httpx.Response(200, json={"objects": {n: {"apiName": n, "keyPrefix": "001"} for n in self.objects}})
        if "/ui-api/object-info/batch/" in path:
            names = path.rsplit("/", 1)[1].split(",")
            results = [{"statusCode": 200, "result": {"apiName": n, **self.objects.get(n, {})}} for n in names if n in self.objects]
            return httpx.Response(200, json={"hasErrors": False, "results": results})
        return httpx.Response(404, json={})

    @property
    def transport(self):
        return httpx.MockTransport(self)


@pytest.fixture
def svc(settings):
    return AuditService(settings)


def make_har(tmp_path: Path, *entries) -> str:
    path = tmp_path / "lwr.har"
    path.write_text(json.dumps({"log": {"entries": list(entries)}}), encoding="utf-8")
    return str(path)


def make_audit(svc, tmp_path, *, entries=(LWR_ENTRY,), expectations=None, identity="guest") -> str:
    inputs = AuditInputs(har_files=[make_har(tmp_path, *entries)], actor=ActorContext(identity=identity), target_url=f"{SITE}{PREFIX}/s/")
    scope = AuditScope(allowed_domains=[HOST], max_requests=60, max_requests_per_second=1000)
    report = svc.run_new("uiapi", AuditMode.BLACK_BOX, inputs, scope, data_is_synthetic=True)
    if expectations:
        svc.set_expectations(report.audit.id, *expectations)
    return report.audit.id


def uiapi_item(plan, evaluator="uiapi_object_directory"):
    return next(i for i in plan.items if i.evaluator == evaluator)


def run_directory(svc, audit_id, api: UiApi, *, approve=True):
    plan = svc.create_plan(audit_id)
    item = uiapi_item(plan)
    if approve:
        svc.approve_item(plan.id, item.id, approved_by=AUDITOR)
    return svc.run_plan(plan.id, run_by=AUDITOR, transport=api.transport), item.id


def cov(svc, audit_id, check_id):
    return next(r for r in svc.store.get_report(audit_id).coverage["rows"] if r["check_id"] == check_id)


def approve_all_followups(svc, plan, only: int | None = None):
    follow = svc.store.get_plan(plan.followup_plan_id)
    for item in follow.items[:only]:
        svc.approve_item(follow.id, item.id, approved_by=AUDITOR)
    return follow


# ----------------------------------------------------------------------------- planning
def test_lwr_site_gets_a_guest_directory_item_with_documented_resource_and_observed_version(svc, tmp_path):
    plan = svc.create_plan(make_audit(svc, tmp_path))
    item = uiapi_item(plan)
    assert item.request.url == f"{SITE}{ROOT}/object-info/?language=en-US&asGuest=true&htmlEncode=false"
    assert item.request.method == "GET" and item.identity == "ANONYMOUS" and item.kind.value == "READ"
    assert item.check_ids == ["XC-DECL-001", "XC-GUIDE-002", "XC-SHARE-004"] and item.params["persona"] == "guest"
    assert not any("assumed" in n for n in plan.notes) and any("not documented by Salesforce" in n for n in plan.notes)
    assert any("No expected access was declared" in n for n in plan.notes)


def test_loaded_identities_get_their_own_authenticated_item_without_asguest(svc, tmp_path):
    audit_id = make_audit(svc, tmp_path)
    svc.sessions.set_cookies("USER_A", [{"name": "sid", "value": "x", "domain": HOST}])
    plan = svc.create_plan(audit_id)
    items = [i for i in plan.items if i.evaluator == "uiapi_object_directory"]
    assert [i.identity for i in items] == ["ANONYMOUS", "USER_A"]
    assert "asGuest" not in items[1].request.url and items[1].check_ids == ["XC-DECL-001"]


def test_version_is_assumed_and_said_when_the_capture_shows_none(svc, tmp_path):
    plan = svc.create_plan(make_audit(svc, tmp_path, entries=(_entry(f"{SITE}{PREFIX}/webruntime/api/apex/execute", method="POST", mime="application/json", body="{}"),)))
    assert "/v60.0/" in uiapi_item(plan).request.url and any("v60.0 was assumed" in n for n in plan.notes)


def test_aura_sites_are_not_enumerated_and_the_plan_says_why(svc, tmp_path):
    plan = svc.create_plan(make_audit(svc, tmp_path, entries=(AURA_PING,)))
    assert not [i for i in plan.items if i.evaluator.startswith("uiapi")] and any("Aura site" in n for n in plan.notes)


def test_declared_expectations_travel_in_the_item(svc, tmp_path):
    plan = svc.create_plan(make_audit(svc, tmp_path, expectations=({"guest": ["Product2"]}, {"guest": ["Lead"]})))
    p = uiapi_item(plan).params
    assert p["expected_readable"] == ["Product2"] and p["expected_createable"] == ["Lead"]
    assert not any("No expected access" in n for n in plan.notes)


def test_expectations_only_accept_known_personas(svc, tmp_path):
    audit_id = make_audit(svc, tmp_path)
    with pytest.raises(ValueError, match="unknown persona"):
        svc.set_expectations(audit_id, {"admin": ["Account"]})
    http = TestClient(app)
    app.dependency_overrides[get_service] = lambda: svc
    try:
        assert http.put(f"/audits/{audit_id}/expectations", json={"admin": {"readable_objects": []}}).status_code == 400
        ok = http.put(f"/audits/{audit_id}/expectations", json={"guest": {"readable_objects": ["Product2"], "createable_objects": []}})
        assert ok.status_code == 200 and ok.json()["inputs"]["expectations"]["guest"]["readable_objects"] == ["Product2"]
    finally:
        app.dependency_overrides.clear()


# ----------------------------------------------------------------------------- directory
def test_directory_against_declared_expectation_confirms_the_extra_reach(svc, tmp_path):
    audit_id = make_audit(svc, tmp_path, expectations=({"guest": ["Product2"]},))
    api = UiApi()
    plan, item_id = run_directory(svc, audit_id, api)
    assert len(api.requests) == 1 and api.requests[0].url.params["asGuest"] == "true" and "cookie" not in api.requests[0].headers
    assert plan.item(item_id).result.outcome == Outcome.DEVIATION
    f = next(f for f in svc.store.get_report(audit_id).findings if f.rule_id == "ACTIVE-DECL-001")
    assert f.validation.state == ValidationState.CONFIRMED and "Account" in f.description and "Contact" in f.description and "Product2" not in f.description.split("expected set:")[1]
    assert cov(svc, audit_id, "XC-DECL-001")["status"] == "NOT_MET" and f.id in cov(svc, audit_id, "XC-DECL-001")["finding_ids"]
    assert any("object-level" in lim.lower() for lim in f.limitations)


def test_directory_without_expectation_is_an_inventory_a_human_must_judge(svc, tmp_path):
    audit_id = make_audit(svc, tmp_path)
    api = UiApi({"Product2": {}, "Contact": {}, "User": {}})
    run_directory(svc, audit_id, api)
    report = svc.store.get_report(audit_id)
    assert cov(svc, audit_id, "XC-DECL-001")["status"] == "INFO" and cov(svc, audit_id, "XC-GUIDE-002")["status"] == "INFO"
    assert cov(svc, audit_id, "XC-SHARE-004")["status"] == "INFO"
    review = next(f for f in report.findings if f.rule_id == "ACTIVE-GUIDE-001")
    assert review.validation.state == ValidationState.VALIDATION_REQUIRED and review.bucket.value != "A"
    assert review.validation.transitions[-1].by.value == "EXPLOIT_VALIDATION_ENGINE" and review.validation.transitions[-1].evidence_ids
    assert not any(f.validation.state == ValidationState.CONFIRMED and f.rule_id.startswith("ACTIVE-GUIDE") for f in report.findings)


def test_nothing_sensitive_in_a_guest_directory_meets_guide_002(svc, tmp_path):
    audit_id = make_audit(svc, tmp_path)
    run_directory(svc, audit_id, UiApi({"Product2": {}}))
    assert cov(svc, audit_id, "XC-GUIDE-002")["status"] == "MET" and cov(svc, audit_id, "XC-SHARE-004")["status"] == "MET"


def test_guest_denied_by_the_public_api_setting_means_nothing_to_enumerate(svc, tmp_path):
    audit_id = make_audit(svc, tmp_path)
    plan, item_id = run_directory(svc, audit_id, UiApi(status=401))
    assert plan.item(item_id).result.outcome == Outcome.EXPECTED and plan.followup_plan_id is None and plan.new_finding_ids == []
    assert {cov(svc, audit_id, c)["status"] for c in ("XC-DECL-001", "XC-GUIDE-002", "XC-SHARE-004")} == {"MET"}


def test_a_404_or_odd_body_never_counts_as_a_pass(svc, tmp_path):
    audit_id = make_audit(svc, tmp_path)
    plan, item_id = run_directory(svc, audit_id, UiApi(status=404))
    assert plan.item(item_id).result.outcome == Outcome.INCONCLUSIVE
    assert cov(svc, audit_id, "XC-DECL-001")["status"] == "NOT_OBSERVED"


def test_authenticated_denial_is_not_a_pass_it_may_be_an_expired_session(svc, tmp_path):
    audit_id = make_audit(svc, tmp_path)
    svc.sessions.set_cookies("USER_A", [{"name": "sid", "value": "x", "domain": HOST}])
    plan = svc.create_plan(audit_id)
    item = next(i for i in plan.items if i.identity == "USER_A")
    svc.approve_item(plan.id, item.id, approved_by=AUDITOR)
    out = svc.run_plan(plan.id, run_by=AUDITOR, transport=UiApi(status=401).transport)
    assert out.item(item.id).result.outcome == Outcome.INCONCLUSIVE and "expired" in out.item(item.id).result.summary


def test_authenticated_identity_sends_its_session_and_gets_an_inventory(svc, tmp_path):
    audit_id = make_audit(svc, tmp_path)
    svc.sessions.set_cookies("USER_A", [{"name": "sid", "value": "SECRET-A", "domain": HOST, "secure": True}])
    api = UiApi({"Order": {}, "Account": {}})
    plan = svc.create_plan(audit_id)
    item = next(i for i in plan.items if i.identity == "USER_A")
    svc.approve_item(plan.id, item.id, approved_by=AUDITOR)
    out = svc.run_plan(plan.id, run_by=AUDITOR, transport=api.transport)
    assert api.requests[0].headers["cookie"] == "sid=SECRET-A" and "asGuest" not in str(api.requests[0].url)
    assert out.item(item.id).result.per_check["XC-DECL-001"].outcome == Outcome.INFORMATIONAL
    assert "SECRET-A" not in svc.store.get_plan(plan.id).model_dump_json()


# ----------------------------------------------------------------------------- follow-up (batch) plans
def test_followup_plan_needs_its_own_approval_and_never_sends_untrusted_names(svc, tmp_path):
    audit_id = make_audit(svc, tmp_path)
    api = UiApi({"Product2": {}, "Evil/../x": {}, "A b": {}, "Case": {}})
    plan, _ = run_directory(svc, audit_id, api)
    assert plan.followup_plan_id and len(api.requests) == 1  # nothing else was sent
    follow = svc.store.get_plan(plan.followup_plan_id)
    assert follow.parent_plan_id == plan.id and all(i.status == ItemStatus.PROPOSED for i in follow.items)
    urls = " ".join(i.request.url for i in follow.items)
    assert "Case,Product2" in urls and "Evil" not in urls and "A%20b" not in urls and ".." not in urls
    out = svc.run_plan(follow.id, run_by=AUDITOR, transport=api.transport)  # nothing approved: nothing sent
    assert len(api.requests) == 1 and all(i.status == ItemStatus.PROPOSED for i in out.items)


def test_guest_update_delete_is_a_confirmed_deviation_and_undeclared_create_needs_review(svc, tmp_path):
    audit_id = make_audit(svc, tmp_path)
    api = UiApi({"Account": {"updateable": True, "deletable": False, "createable": False}, "Lead": {"createable": True}, "Product2": {}})
    plan, _ = run_directory(svc, audit_id, api)
    follow = approve_all_followups(svc, plan)
    svc.run_plan(follow.id, run_by=AUDITOR, transport=api.transport)
    report = svc.store.get_report(audit_id)
    share = next(f for f in report.findings if f.rule_id == "ACTIVE-SHARE-001")
    assert share.validation.state == ValidationState.CONFIRMED and "Account" in share.description and share.severity.value == "HIGH"
    create = next(f for f in report.findings if f.rule_id == "ACTIVE-GUIDE-002")
    assert create.validation.state == ValidationState.VALIDATION_REQUIRED and "Lead" in create.description
    assert cov(svc, audit_id, "XC-SHARE-003")["status"] == "NOT_MET" and cov(svc, audit_id, "XC-DECL-002")["status"] == "NOT_MET"
    assert cov(svc, audit_id, "XC-GUIDE-003")["status"] == "INFO"


def test_read_only_guest_with_declared_create_set_meets_the_controls(svc, tmp_path):
    audit_id = make_audit(svc, tmp_path, expectations=({"guest": ["Product2", "Lead"]}, {"guest": ["Lead"]}))
    api = UiApi({"Lead": {"createable": True}, "Product2": {"createable": False, "updateable": False}})
    plan, _ = run_directory(svc, audit_id, api)
    svc.run_plan(approve_all_followups(svc, plan).id, run_by=AUDITOR, transport=api.transport)
    assert {cov(svc, audit_id, c)["status"] for c in ("XC-SHARE-003", "XC-GUIDE-003", "XC-DECL-002", "XC-DECL-001")} == {"MET"}


def test_created_beyond_the_declared_set_is_confirmed(svc, tmp_path):
    audit_id = make_audit(svc, tmp_path, expectations=({"guest": ["Product2", "Lead", "Case"]}, {"guest": ["Lead"]}))
    api = UiApi({"Lead": {"createable": True}, "Case": {"createable": True}, "Product2": {}})
    plan, _ = run_directory(svc, audit_id, api)
    svc.run_plan(approve_all_followups(svc, plan).id, run_by=AUDITOR, transport=api.transport)
    f = next(f for f in svc.store.get_report(audit_id).findings if f.rule_id == "ACTIVE-GUIDE-002")
    assert f.validation.state == ValidationState.CONFIRMED and "Case" in f.description
    assert cov(svc, audit_id, "XC-GUIDE-003")["status"] == "NOT_MET"


def test_a_control_covered_by_several_batches_is_met_only_when_all_ran(svc, tmp_path):
    audit_id = make_audit(svc, tmp_path, expectations=({"guest": []}, {"guest": []}))
    names = {f"Obj{i:03d}__c": {} for i in range(BATCH_SIZE * 2 + 5)}
    api = UiApi(names)
    plan, _ = run_directory(svc, audit_id, api)
    follow = svc.store.get_plan(plan.followup_plan_id)
    assert len(follow.items) == 3
    svc.approve_item(follow.id, follow.items[0].id, approved_by=AUDITOR)
    svc.run_plan(follow.id, run_by=AUDITOR, transport=api.transport)
    row = cov(svc, audit_id, "XC-SHARE-003")
    assert row["status"] == "NOT_OBSERVED" and "1 of 3 request(s) executed" in row["summary"]
    for item in svc.store.get_plan(follow.id).items[1:]:
        svc.approve_item(follow.id, item.id, approved_by=AUDITOR)
    svc.run_plan(follow.id, run_by=AUDITOR, transport=api.transport)
    assert cov(svc, audit_id, "XC-SHARE-003")["status"] == "MET"


def test_authenticated_batches_only_inventory_permissions(svc, tmp_path):
    audit_id = make_audit(svc, tmp_path)
    svc.sessions.set_cookies("USER_A", [{"name": "sid", "value": "x", "domain": HOST}])
    api = UiApi({"Order": {"createable": True, "updateable": True}})
    plan = svc.create_plan(audit_id)
    item = next(i for i in plan.items if i.identity == "USER_A")
    svc.approve_item(plan.id, item.id, approved_by=AUDITOR)
    out = svc.run_plan(plan.id, run_by=AUDITOR, transport=api.transport)
    follow = approve_all_followups(svc, out)
    assert follow.items[0].check_ids == ["XC-DECL-002"] and follow.items[0].identity == "USER_A"
    done = svc.run_plan(follow.id, run_by=AUDITOR, transport=api.transport)
    assert done.new_finding_ids == [] and cov(svc, audit_id, "XC-DECL-002")["status"] == "INFO"


def test_every_implemented_phase3_check_is_planned_and_has_an_evaluator(svc, tmp_path):
    from sentinel.skills.registry import load_skills
    from sentinel.validation.evaluators import EVALUATORS

    audit_id = make_audit(svc, tmp_path)
    svc.sessions.set_cookies("USER_A", [{"name": "sid", "value": "x", "domain": HOST}])
    plan = svc.create_plan(audit_id)
    api = UiApi({"Lead": {}})
    done, _ = run_directory(svc, audit_id, api)
    planned = {c for i in plan.items for c in i.check_ids} | {c for i in done.followup_items for c in i.check_ids}
    follow = svc.store.get_plan(done.followup_plan_id)
    planned |= {c for i in follow.items for c in i.check_ids}
    implemented = {c.id for s in load_skills() for c in s.checks if c.implemented and c.observability.value.startswith("active")}
    assert implemented <= planned and {i.evaluator for i in plan.items + follow.items} <= set(EVALUATORS)


def test_cli_validate_walks_the_followup_plan_and_applies_expectations(svc, tmp_path, monkeypatch):
    import argparse

    from sentinel import cli

    audit_id = make_audit(svc, tmp_path)
    api = UiApi({"Product2": {}, "Lead": {"createable": True}})
    svc.http_transport = api.transport
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    args = argparse.Namespace(audit_id=audit_id, approved_by=AUDITOR, login=[], out=str(tmp_path / "out"), expect_read=["guest=Product2,Lead"], expect_create=["guest=Lead"])
    assert cli._validate(svc, args) == 0
    plans = svc.store.list_plans(audit_id)
    assert len(plans) == 2 and plans[1].parent_plan_id == plans[0].id
    assert all(i.status == ItemStatus.EXECUTED for p in plans for i in p.items if i.evaluator.startswith("uiapi"))
    assert svc.store.get_audit(audit_id).inputs.expectations["guest"].createable_objects == ["Lead"]
    bad = argparse.Namespace(audit_id=audit_id, approved_by=AUDITOR, login=[], out=str(tmp_path), expect_read=["admin=A"], expect_create=[])
    assert cli._validate(svc, bad) == 2


# ----------------------------------------------------------------------------- helpers
def test_untrusted_object_names_are_filtered_before_they_reach_a_url():
    assert safe_object_names(["Account", "My_Obj__c", "ns__Thing__c", "a/b", "x y", "1bad", "", "A" * 90, None, "Account"]) == ["Account", "My_Obj__c", "ns__Thing__c"]


def test_malformed_batch_bodies_are_inconclusive_not_a_pass(svc, tmp_path):
    from sentinel.domain.validation import PlanItem, PlannedRequest
    from sentinel.validation.evaluators import uiapi_object_permissions

    item = PlanItem(title="t", hypothesis="h", request=PlannedRequest(url=f"{SITE}{ROOT}/object-info/batch/A"), evaluator="uiapi_object_permissions",
                    params={"persona": "guest", "objects": ["A"], "endpoint": {"base": SITE, "version": "v59.0"}}, check_ids=["XC-SHARE-003"])
    for body in ({}, {"results": "x"}, {"results": [{"statusCode": 404, "result": {}}]}, {"results": [{"statusCode": 200, "result": {"noApiName": 1}}]}, []):
        ev = uiapi_object_permissions(item, httpx.Response(200, json=body))
        assert ev.outcome == Outcome.INCONCLUSIVE and not ev.findings
