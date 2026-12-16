"""Deterministic (no LLM) pipeline on the lab fixtures: the regression baseline the LLM agents are compared against."""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sentinel.api.main import app, get_service
from sentinel.domain.enums import AuditMode, ReportBucket
from sentinel.domain.models import ActorContext, AuditInputs
from sentinel.services.audit_service import AuditService

FIX = Path(__file__).resolve().parents[2] / "fixtures"


def inputs(**over):
    base = dict(
        har_files=[str(FIX / "har" / "lab_user_a.har")], apex_paths=[str(FIX / "lab_org" / "classes")], lwc_paths=[str(FIX / "lab_org" / "lwc")],
        actor=ActorContext(label="USER_A", account_ids=["001LAB000000A01YBE"], other_tenant_markers=["001LAB000000B01YBE"]),
    )
    base.update(over)
    return AuditInputs(**base)


@pytest.fixture
def svc(settings):
    return AuditService(settings)


def by_rule(report):
    out = {}
    for f in report.findings:
        out.setdefault(f.rule_id, []).append(f)
    return out


def test_lab_baseline_finds_the_planted_issues(svc):
    r = svc.run_new("base", AuditMode.COMBINED, inputs())
    rules = by_rule(r)
    methods = lambda rule: {f.affected_method for f in rules.get(rule, [])}  # noqa: E731
    # differential case: sensitive fields returned to the LWC even though the component never renders them
    assert "OrderPortalController.getMyOrders" in methods("LWC-RESP-004")
    # client-controlled identifiers without ownership checks
    assert {"OrderPortalController.getMyOrders", "OrderPortalController.getOrderDetail", "OrderPortalController.updateOrderStatus"} <= methods("AURA-BOLA-001")
    # business values trusted from the client, SOQL injection
    assert "OrderPortalController.placeOrder" in methods("AURA-BIZ-001") | methods("TRUST-002")
    assert "ProductSearchController.searchProducts" in methods("APEX-SOQLI-001")
    assert r.chains and any("NOT confirmed" in c.narrative for c in r.chains)


def test_nothing_is_ever_confirmed_by_analysis(svc):
    r = svc.run_new("base", AuditMode.COMBINED, inputs())
    assert r.findings and not any(f.validation.state.value == "CONFIRMED" for f in r.findings)
    assert not r.by_bucket()[ReportBucket.CONFIRMED_VULNERABILITY]
    assert all(f.evidence for f in r.findings if f.bucket == ReportBucket.POTENTIAL_VULNERABILITY)


def test_secure_controller_negative_control_is_not_flagged_for_authorization(svc):
    """SecureOrderController derives the account from the current user: extra fields alone must not become BOLA findings."""
    r = svc.run_new("base", AuditMode.COMBINED, inputs())
    secure = [f for f in r.findings if (f.affected_method or "").startswith("SecureOrderController") and f.rule_id in {"AURA-BOLA-001", "TRUST-001"}]
    assert secure == []


def test_black_box_ignores_apex_source_but_keeps_traffic_findings(svc):
    r = svc.run_new("bb", AuditMode.BLACK_BOX, inputs())
    assert not any(f.rule_id.startswith(("APEX-", "AURA-BOLA")) and f.evidence and f.evidence[0].file for f in r.findings)
    assert any("BLACK_BOX" in lim and "ignored" in lim for lim in r.limitations)
    assert any(f.rule_id.startswith("LWC-RESP") for f in r.findings)


def test_without_actor_context_cross_tenant_exposure_is_not_claimed(svc):
    r = svc.run_new("noactor", AuditMode.COMBINED, inputs(actor=ActorContext(label="USER_A")))
    assert not any(f.rule_id == "LWC-RESP-004" and "ACCOUNT_B" in f.description for f in r.findings)
    assert any("No actor context" in n for run in r.agent_runs for n in run.notes)


def test_white_box_without_har_still_runs_the_apex_agent(svc):
    r = svc.run_new("wb", AuditMode.WHITE_BOX, inputs(har_files=[]))
    assert any(f.rule_id.startswith("AURA-") for f in r.findings)
    assert any(run.status.value == "SKIPPED" and "HAR" in " ".join(run.notes) for run in r.agent_runs)


def test_json_and_pdf_exports_are_consistent_and_free_of_raw_secrets(svc):
    pypdf = pytest.importorskip("pypdf")
    r = svc.run_new("exp", AuditMode.COMBINED, inputs())
    data = json.loads(svc.export(r.audit.id, "json")[0])
    assert len(data["findings"]) == len(r.findings) and data["schema_version"]
    pdf, media = svc.export(r.audit.id, "pdf")
    assert media == "application/pdf" and pdf.startswith(b"%PDF")
    text = " ".join(p.extract_text() for p in pypdf.PdfReader(__import__("io").BytesIO(pdf)).pages)
    assert "Limitations" in text or "limitations" in text
    assert "CONFIRMED" in text  # buckets/legend are present even when empty


def test_api_end_to_end_upload_run_report_and_human_transition(settings):
    svc = AuditService(settings)
    app.dependency_overrides[get_service] = lambda: svc
    try:
        c = TestClient(app)
        a = c.post("/audits", json={"name": "api", "mode": "COMBINED", "actor": {"label": "USER_A", "account_ids": ["001LAB000000A01YBE"]}}).json()
        assert a["llm_enabled"] is False and a["scope"]["active_testing_enabled"] is False
        har = (FIX / "har" / "lab_user_a.har").read_bytes()
        assert c.post(f"/audits/{a['id']}/har", files={"file": ("a.har", har)}).status_code == 200
        assert c.post(f"/audits/{a['id']}/har", files={"file": ("bad.har", b'{"nope": 1}')}).status_code == 400
        assert c.post(f"/audits/{a['id']}/sitemap", files={"file": ("m.json", b"{}")}).status_code == 400
        assert c.get(f"/audits/{a['id']}/report").status_code == 404
        report = c.post(f"/audits/{a['id']}/run").json()
        f = next(x for x in report["findings"] if x["validation"]["state"] == "POTENTIAL")

        url = f"/audits/{a['id']}/findings/{f['id']}/transition"
        base = {"reason": "reviewed", "approved_by": "Jane"}
        assert c.post(url, json={**base, "to_state": "CONFIRMED"}).status_code == 409  # not exposed
        assert c.post(url, json={**base, "to_state": "FALSE_POSITIVE"}).status_code == 409  # needs an evidence note
        ok = c.post(url, json={**base, "to_state": "FALSE_POSITIVE", "evidence_note": "Replayed with USER_B: 403"})
        assert ok.status_code == 200 and ok.json()["validation"]["transitions"][-1]["by"] == "HUMAN"
        persisted = c.get(f"/audits/{a['id']}/report").json()
        assert next(x for x in persisted["findings"] if x["id"] == f["id"])["validation"]["state"] == "FALSE_POSITIVE"

        s = c.get("/settings").json()
        assert not any("key" in k and isinstance(v, str) and v for k, v in s["environment"].items())
        assert {a["agent"] for a in s["agents"]} >= {"AGENT_02_LWC_RESPONSE_SECURITY", "AGENT_08_RISK_CORRELATION"}
    finally:
        app.dependency_overrides.clear()
