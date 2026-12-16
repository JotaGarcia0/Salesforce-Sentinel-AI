"""Streamlit UI driven with AppTest against the real API (in-process TestClient) and a scripted LLM."""

import json
from pathlib import Path

import pytest

pytest.importorskip("streamlit")
from fastapi.testclient import TestClient  # noqa: E402
from streamlit.testing.v1 import AppTest  # noqa: E402

from sentinel.api.main import app, get_service  # noqa: E402
from sentinel.domain.enums import AuditMode  # noqa: E402
from sentinel.domain.models import ActorContext, AuditInputs  # noqa: E402
from sentinel.domain.sitemap import ActionCandidate, ActionKind, ActionStatus, PageApiCall, PageNode, SiteMap  # noqa: E402
from sentinel.llm.providers.fake import RoutedFakeProvider, text_response  # noqa: E402
from sentinel.services.audit_service import AuditService  # noqa: E402
from tests.integration.test_llm_agents import (  # noqa: E402
    AURA,
    CORR,
    EMPTY,
    LWC,
    RECON,
    SUMMARY,
    TRUST,
    aura_script,
    correlation_script,
    lwc_script,
)

FIX = Path(__file__).resolve().parents[2] / "fixtures"
APP = str(Path(__file__).resolve().parents[2] / "src" / "sentinel" / "ui" / "app.py")


def lab_inputs():
    return AuditInputs(
        har_files=[str(FIX / "har" / "lab_user_a.har")], apex_paths=[str(FIX / "lab_org" / "classes")], lwc_paths=[str(FIX / "lab_org" / "lwc")],
        actor=ActorContext(label="USER_A", account_ids=["001LAB000000A01YBE"], other_tenant_markers=["001LAB000000B01YBE"]),
    )


def lab_sitemap() -> SiteMap:
    call = PageApiCall(kind="AURA", method="POST", url_path="/s/sfsites/aura", status=200, apex="OrderPortalController.getMyOrders")
    act = [
        ActionCandidate(id="a1@/s/orders", page_url="/s/orders", label="Next page", tag="button", kind=ActionKind.SAFE, reason="pagination", status=ActionStatus.EXECUTED, api_calls=[call]),
        ActionCandidate(id="a2@/s/orders", page_url="/s/orders", label="Cancel order", tag="button", kind=ActionKind.WRITE, reason="matches cancel", status=ActionStatus.PENDING_APPROVAL),
    ]
    return SiteMap(start_url="https://lab.example.com/s/", pages=[
        PageNode(url="https://lab.example.com/s/", pattern="/s/", title="Home", status=200, components=["c-order-list"]),
        PageNode(url="https://lab.example.com/s/orders", pattern="/s/orders", title="Orders", depth=1, status=200, components=["c-order-list"], api_calls=[call], actions=act),
    ])


@pytest.fixture
def env(settings, monkeypatch):
    routes = {LWC: lwc_script(), AURA: aura_script(), RECON: [EMPTY()], TRUST: [EMPTY()], CORR: correlation_script(), SUMMARY: [text_response("Summary of the audit.", 300, 60)]}
    svc = AuditService(settings, llm_provider=RoutedFakeProvider(routes))
    app.dependency_overrides[get_service] = lambda: svc
    http = TestClient(app, base_url="http://testserver")
    monkeypatch.setattr("sentinel.ui.common.make_http_client", lambda: http)
    audit = svc.create_audit("UI lab", AuditMode.COMBINED, lab_inputs(), llm_enabled=True, data_is_synthetic=True)
    svc.add_sitemap(svc.store.get_audit(audit.id), lab_sitemap().model_dump_json().encode())
    report = svc.run(audit.id)
    yield svc, audit.id, report
    app.dependency_overrides.clear()


def open_page(page: str, **state) -> AppTest:
    at = AppTest.from_file(APP, default_timeout=60)
    at.session_state["page"] = page
    for k, v in state.items():
        at.session_state[k] = v
    return at.run()


@pytest.mark.parametrize("page", ["Dashboard", "New Audit", "Agent Execution", "Findings", "Finding Detail", "Control Coverage", "Site Map", "Knowledge Base", "Settings"])
def test_every_page_renders_without_error(env, page):
    at = open_page(page)
    assert not at.exception, [e.value for e in at.exception]
    assert at.title[0].value


def test_dashboard_shows_counts_summary_and_unconfirmed_warning(env):
    _, _, report = env
    at = open_page("Dashboard")
    assert at.metric[0].value == str(len(report.findings))
    text = " ".join(m.value for m in at.markdown)
    assert "Executive summary" in text and "Nothing is CONFIRMED" in " ".join(c.value for c in at.caption)
    assert [m for m in at.metric if m.label == "Confirmed"][0].value == "0"


def test_agent_execution_shows_which_agent_used_the_llm_and_proposals(env):
    at = open_page("Agent Execution")
    assert not at.exception
    expanders = " ".join(e.label for e in at.expander)
    assert "AGENT_02_LWC_RESPONSE_SECURITY · LLM" in expanders and "AGENT_01_RECONNAISSANCE · LLM" in expanders
    assert any("Which agent used the LLM" in m.value for m in at.markdown)
    assert any(m.label == "Calls" and int(m.value) >= 5 for m in at.metric)


def test_findings_filters_by_source_and_opens_detail(env):
    at = open_page("Findings")
    assert not at.exception
    source = next(s for s in at.selectbox if s.label == "Source")
    source.select("AI").run()
    assert not at.exception
    assert any("AI-" in str(df.value.to_dict()) for df in at.dataframe)
    at.button[0].click().run()  # View detail
    assert at.session_state["page"] == "Finding Detail" and at.session_state["finding_id"].startswith("SNT-")
    assert not at.exception and "Not confirmed" in " ".join(w.value for w in at.warning)


def test_finding_detail_shows_ai_reasoning_and_masked_evidence(env):
    _, _, report = env
    ai = next(f for f in report.findings if f.rule_id.startswith("AI-LWC"))
    at = open_page("Finding Detail", finding_id=ai.id)
    assert not at.exception
    assert any("Authorization reasoning" in m.value for m in at.markdown)
    assert any(e.label.startswith("HTTP") for e in at.expander)


def test_human_decision_is_applied_through_the_api_and_audited(env):
    svc, audit_id, report = env
    ai = next(f for f in report.findings if f.rule_id.startswith("AI-LWC"))
    at = open_page("Finding Detail", finding_id=ai.id)
    state_opts = at.selectbox[0].options
    assert "CONFIRMED" not in state_opts  # confirmation belongs to the validation engine (Phase 3)
    at.selectbox[0].select("ACCEPTED_RISK")
    at.text_area[0].input("Business accepted until Q3")
    at.text_input[0].input("Jane Auditor")
    next(b for b in at.button if b.label == "Apply decision").click().run()
    assert not at.exception and not at.error
    stored = svc.store.get_report(audit_id)
    f = next(x for x in stored.findings if x.id == ai.id)
    assert f.validation.state.value == "ACCEPTED_RISK" and f.validation.transitions[-1].by.value == "HUMAN"
    assert "Jane Auditor" in f.validation.transitions[-1].reason


def test_human_decision_without_name_is_rejected_client_side(env):
    svc, audit_id, report = env
    ai = next(f for f in report.findings if f.rule_id.startswith("AI-LWC"))
    at = open_page("Finding Detail", finding_id=ai.id)
    at.text_area[0].input("some reason")
    next(b for b in at.button if b.label == "Apply decision").click().run()
    assert any("required" in e.value for e in at.error)
    assert next(x for x in svc.store.get_report(audit_id).findings if x.id == ai.id).validation.state.value != "ACCEPTED_RISK"


def test_site_map_page_lists_pages_actions_and_apex(env):
    at = open_page("Site Map")
    assert not at.exception
    assert {t.label for t in at.tabs} >= {"Pages", "Actions", "Apex methods"}
    assert any(m.label == "Pages" and m.value == "2" for m in at.metric)
    assert any("Cancel order" in df.value.to_string() for df in at.dataframe)  # WRITE actions listed by default
    assert any("OrderPortalController.getMyOrders" in df.value.to_string() for df in at.dataframe)


def test_site_map_page_explains_how_to_create_one_when_missing(env):
    svc, _, _ = env
    other = svc.create_audit("no map", AuditMode.BLACK_BOX, AuditInputs())
    at = open_page("Site Map", audit_id=other.id)
    assert not at.exception and any("sentinel crawl" in m.value for m in at.info)


def test_settings_and_knowledge_base_expose_agent_config_and_skills(env):
    at = open_page("Settings")
    assert not at.exception
    joined = " ".join(df.value.to_string() for df in at.dataframe)
    assert "AGENT_02_LWC_RESPONSE_SECURITY" in joined and "SENTINEL_AGENT_LWC_RESPONSE_" in joined
    kb = open_page("Knowledge Base")
    assert not kb.exception and len(kb.expander) >= 10
    assert not any("sk-ant" in str(x.value) for x in [*at.markdown, *at.json, *at.caption])  # secrets are never displayed


def test_new_audit_creates_attaches_and_requires_a_name(env):
    svc, _, _ = env
    at = open_page("New Audit")
    next(b for b in at.button if b.label == "Create audit").click().run()
    assert any("Name is required" in e.value for e in at.error)
    at.text_input[0].input("From the UI")
    at.checkbox[0].check()
    next(b for b in at.button if b.label == "Create audit").click().run()
    assert not at.exception
    created = next(a for a in svc.store.list_audits() if a.name == "From the UI")
    assert created.llm_enabled and not created.data_is_synthetic and at.session_state["audit_id"] == created.id
    assert any(m.label == "HAR files" and m.value == "0" for m in at.metric)


def test_api_down_is_reported_not_crashed(settings, monkeypatch):
    import httpx

    monkeypatch.setattr("sentinel.ui.common.make_http_client", lambda: httpx.Client(base_url="http://127.0.0.1:1", timeout=1))
    at = open_page("Dashboard")
    assert not at.exception and any("Cannot reach the API" in e.value for e in at.error)


def test_json_report_contains_what_the_ui_displays(env):
    svc, audit_id, _ = env
    data = json.loads(svc.export(audit_id, "json")[0])
    assert data["llm_usage"]["calls"] >= 5 and data["site_map"]["pages"]


def test_control_coverage_page_lists_every_control_and_filters(env):
    at = open_page("Control Coverage")
    assert not at.exception, [e.value for e in at.exception]
    metrics = {m.label: m.value for m in at.metric}
    assert sum(int(v) for v in metrics.values()) == 55
    assert metrics["Pending Phase 3 (active tests, approval)"] == "16" and metrics["Not verifiable in black box"] == "11"
    assert len(at.dataframe[0].value) == 55
    at.text_input[0].input("click").run()
    assert 0 < len(at.dataframe[0].value) < 55
