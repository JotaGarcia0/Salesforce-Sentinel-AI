"""Agents 01/02/03/Trust/08 running on the LLM reasoning loop (scripted provider) and falling back to the rules."""

import json
from pathlib import Path

from sentinel.agents.ai_correlation import _cap_severity, check_correlation_report
from sentinel.agents.base import AgentContext, Artifacts
from sentinel.agents.baseline import baseline_result
from sentinel.agents.llm_agent import LLMAgent
from sentinel.domain.enums import AgentId, AuditMode, Severity
from sentinel.domain.models import ActorContext, Audit, AuditInputs
from sentinel.llm.agent_config import resolve_agent_config
from sentinel.llm.errors import LLMBadRequest
from sentinel.llm.factory import build_gateway
from sentinel.llm.providers.fake import FakeProvider, RoutedFakeProvider, text_response, tool_response
from sentinel.llm.types import LLMRequest, ToolResultBlock
from sentinel.runtime.agent_runtime import SUBMIT
from sentinel.runtime.models import ChainProposal, CorrelationReport, Escalation, SuspectedFalsePositive
from sentinel.runtime.tools import ToolContext
from sentinel.runtime.toolset import build_default_registry
from sentinel.services.audit_service import AuditService
from sentinel.validation.scope import OperationLog

FIX = Path(__file__).resolve().parents[2] / "fixtures"
LWC, AURA, RECON, TRUST, CORR, SUMMARY = (
    "LWC Response Security agent", "AuraEnabled / Apex Authorization agent", "Reconnaissance agent",
    "Client-Server Trust agent", "Risk Correlation agent", "precise security report writer",
)
GET_MY_ORDERS = "OrderPortalController.getMyOrders"


def inputs():
    return AuditInputs(
        har_files=[str(FIX / "har" / "lab_user_a.har")], apex_paths=[str(FIX / "lab_org" / "classes")], lwc_paths=[str(FIX / "lab_org" / "lwc")],
        actor=ActorContext(label="USER_A", account_ids=["001LAB000000A01YBE"], other_tenant_markers=["001LAB000000B01YBE"]),
    )


def data_of(req: LLMRequest) -> dict:
    block = next(b for b in req.messages[-1].content if isinstance(b, ToolResultBlock))
    return json.loads(block.content)["data"]


def finding(title, method, asset, evidence_ids, **over):
    base = {
        "title": title, "description": f"{method} exposes data beyond what the audited user is entitled to receive.",
        "category": "SENSITIVE_DATA_EXPOSURE", "kind": "vulnerability", "state": "POTENTIAL", "severity": "HIGH", "confidence": "MEDIUM",
        "affected_asset": asset, "affected_method": method,
        "authorization_reasoning": "USER_A is a customer; the returned internal fields are not part of customer entitlements.",
        "business_impact": "Commercial data of the seller is disclosed.", "recommendation": "Return a DTO.", "remediation": "Use an explicit DTO and USER_MODE.",
        "evidence_ids": evidence_ids,
    }
    base.update(over)
    return base


EMPTY = lambda: tool_response(SUBMIT, {"summary": "Nothing to report.", "findings": []}, "done")  # noqa: E731


def lwc_script():
    def inventory(req):
        c = next(c for c in data_of(req)["calls"] if "getMyOrders" in c["apex"])
        return tool_response("har_get_response_inventory", {"entry_index": c["entry_index"], "call_index": c["call_index"]}, "l3")

    def submit(req):
        ev = [f["evidence_id"] for f in data_of(req)["fields"] if f["name"] in ("Cost__c", "Margin__c")]
        return tool_response(SUBMIT, {
            "summary": "getMyOrders returns seller-internal fields.", "findings": [finding("Seller-internal Cost__c/Margin__c returned to a customer", GET_MY_ORDERS, "orderList", ev)],
            "judged_not_vulnerable": [{"subject": "Account.Name", "reasoning": "Own account name; USER_A is entitled to it."}], "open_questions": ["Is Margin__c visible to partner users?"],
        }, "l4")

    return [tool_response("heuristic_candidates", {}, "l1"), tool_response("har_list_apex_calls", {}, "l2"), inventory, submit]


def aura_script():
    def submit(req):
        d = data_of(req)
        ev = [x["evidence_id"] for x in d["queries"] + d["dml"]]
        return tool_response(SUBMIT, {"summary": "updateOrderStatus trusts the client order Id.", "findings": [finding(
            "updateOrderStatus changes any order by Id", "OrderPortalController.updateOrderStatus", "OrderPortalController", ev,
            category="BROKEN_ACCESS_CONTROL", authorization_reasoning="The order Id comes from the browser and no ownership guard ties it to USER_A's account.")]}, "a3")

    return [tool_response("apex_list_aura_methods", {}, "a1"), tool_response("apex_taint_facts", {"method": "OrderPortalController.updateOrderStatus"}, "a2"), submit]


def correlation_script():
    def submit(req):
        fs = data_of(req)["findings"]
        mine = [f for f in fs if f["rule_id"].startswith("AI-")]
        assert len(mine) == 2, fs
        report = {
            "summary": "Both AI findings touch the order portal.",
            "chains": [{"title": "Order portal: exposure plus unauthorized update", "narrative": "The over-sized order response reveals Ids that the unguarded update method accepts without ownership checks.",
                        "finding_ids": [f["id"] for f in mine], "severity": "CRITICAL"}],
            "escalate_for_validation": [{"finding_id": f["id"], "reason": "Two-user replay would settle it cheaply."} for f in mine],
            "priority_notes": [{"finding_id": mine[0]["id"], "rationale": "Reachable by any authenticated customer user."}],
        }
        return tool_response(SUBMIT, report, "c2")

    return [tool_response("findings_list", {}, "c1"), submit]


def full_routes():
    return {LWC: lwc_script(), AURA: aura_script(), RECON: [EMPTY()], TRUST: [EMPTY()], CORR: correlation_script(), SUMMARY: [text_response("Summary.", 300, 60)]}


def run(settings, provider, **flags):
    flags = {"llm_enabled": True, "data_is_synthetic": True, **flags}
    return AuditService(settings, llm_provider=provider).run_new("ai", AuditMode.COMBINED, inputs(), **flags)


def runs_of(report):
    return {r.agent: r for r in report.agent_runs}


# ------------------------------------------------------------------------------------------------
def test_llm_pipeline_end_to_end(settings):
    provider = RoutedFakeProvider(full_routes())
    report = run(settings, provider)
    ai = [f for f in report.findings if f.rule_id.startswith("AI-")]
    assert {f.rule_id for f in ai} == {"AI-LWC-RESP-001", "AI-AURA-001"}
    assert all("ai-reasoned" in f.tags and f.evidence for f in ai)
    # the LLM decides: the rule engine's candidates are NOT blindly merged in
    assert not any(f.rule_id.startswith(("LWC-RESP", "AURA-", "TRUST-", "RECON-")) for f in report.findings)
    # nothing is ever confirmed by reasoning/correlation
    assert not any(f.validation.state.value == "CONFIRMED" for f in report.findings)
    assert all(f.validation.state.value == "VALIDATION_REQUIRED" for f in ai)  # escalated by the correlation agent
    assert all(any(t.by.value == "CORRELATION" for t in f.validation.transitions) for f in ai)

    assert len(report.chains) == 1 and report.chains[0].severity == Severity.CRITICAL  # HIGH + 1 level
    assert set(report.chains[0].finding_ids) == {f.id for f in ai} and "NOT confirmed" in report.chains[0].narrative
    assert all(f.correlated_with for f in ai)

    runs = runs_of(report)
    lwc = runs[AgentId.LWC_RESPONSE]
    assert any(t.name.startswith("LLM reasoning") for t in lwc.tasks) and any(x.startswith("LLM:") for x in lwc.tools_used)
    assert any("not reported by the LLM agent" in n for n in lwc.notes)  # transparency about baseline candidates dropped
    insights = {i["agent"]: i for i in report.insights if "ai_summary" in i}
    assert insights[AgentId.LWC_RESPONSE.value]["judged_not_vulnerable"][0]["subject"] == "Account.Name"
    assert insights[AgentId.LWC_RESPONSE.value]["open_questions"]
    assert report.llm_usage["calls"] == len(provider.requests) and report.executive_summary == "Summary."
    assert {AgentId.LWC_RESPONSE.value, AgentId.AURA_ENABLED.value, AgentId.RISK_CORRELATION.value} <= set(report.llm_usage["by_agent"])


def test_without_audit_consent_every_agent_uses_the_rules_and_makes_no_calls(settings):
    provider = RoutedFakeProvider({})
    report = run(settings, provider, llm_enabled=False)
    assert provider.requests == [] and report.llm_calls == []
    assert any(f.rule_id == "LWC-RESP-004" for f in report.findings) and not any(f.rule_id.startswith("AI-") for f in report.findings)
    assert any("not enabled for this audit" in n for n in runs_of(report)[AgentId.LWC_RESPONSE].notes)


def test_one_agent_can_be_disabled_by_configuration(settings, monkeypatch):
    monkeypatch.setenv("SENTINEL_AGENT_LWC_RESPONSE_ENABLED", "false")
    routes = full_routes()
    del routes[LWC]
    report = run(settings, RoutedFakeProvider(routes))
    assert any(f.rule_id == "LWC-RESP-004" for f in report.findings)  # rules for the disabled agent
    assert any(f.rule_id == "AI-AURA-001" for f in report.findings)  # LLM for the others
    assert any("disabled in configuration" in n for n in runs_of(report)[AgentId.LWC_RESPONSE].notes)


def test_llm_failure_falls_back_to_rules_without_losing_the_audit(settings):
    routes = full_routes()
    routes[LWC] = [LLMBadRequest("provider rejected the request")]
    report = run(settings, RoutedFakeProvider(routes))
    assert any(f.rule_id == "LWC-RESP-004" for f in report.findings)
    assert any("LLM reasoning not used" in n for n in runs_of(report)[AgentId.LWC_RESPONSE].notes)
    assert report.audit.status.value == "COMPLETED"


def test_fabricated_evidence_never_becomes_a_finding(settings):
    routes = full_routes()
    bad = tool_response(SUBMIT, {"summary": "x", "findings": [finding("Invented leak of everything", GET_MY_ORDERS, "orderList", ["EV-DOESNOTEXIST"])]}, "l9")
    routes[LWC] = [bad, bad, bad]
    routes[CORR] = [tool_response(SUBMIT, {"summary": "nothing to correlate"}, "c1")]
    report = run(settings, RoutedFakeProvider(routes))
    assert not any("Invented leak" in f.title for f in report.findings)
    assert any("unknown evidence" in n for n in runs_of(report)[AgentId.LWC_RESPONSE].notes)


def test_skills_are_configurable_per_agent(settings, monkeypatch):
    monkeypatch.setenv("SENTINEL_AGENT_LWC_RESPONSE_SKILLS", "sensitive_data_exposure")
    assert resolve_agent_config(AgentId.LWC_RESPONSE, settings).skills == ["sensitive_data_exposure"]
    routes = full_routes()
    routes[LWC] = [EMPTY()]
    provider = RoutedFakeProvider(routes)
    run(settings, provider)
    system = provider.requests_for(LWC)[0].system
    assert "(sensitive_data_exposure)" in system and "(salesforce_lwc_security)" not in system
    assert "(salesforce_aura_enabled_security)" in provider.requests_for(AURA)[0].system  # other agents keep their defaults


def test_each_agent_only_sees_its_own_tools(settings):
    routes = full_routes()
    provider = RoutedFakeProvider(routes)
    run(settings, provider)
    names = lambda key: {t.name for t in provider.requests_for(key)[0].tools}  # noqa: E731
    assert "propose_validation_plan" in names(AURA) and "sitemap_get_page" not in names(AURA)
    assert "findings_list" in names(CORR) and "har_search" not in names(CORR)
    assert not {"findings_list", "finding_get"} & names(LWC)
    assert {"har_list_apex_calls", "sitemap_list_pages"} <= names(RECON) and "apex_taint_facts" not in names(RECON)


# ------------------------------------------------------------------------------------------------
def make_ctx(settings, provider=None):
    audit = Audit(name="t", mode=AuditMode.COMBINED, inputs=inputs(), llm_enabled=True, data_is_synthetic=True)
    gw = build_gateway(settings, audit, provider or FakeProvider([]), sleep=lambda _x: None)
    return AgentContext(audit=audit, artifacts=Artifacts.load(audit), settings=settings, oplog=OperationLog(audit.id), gateway=gw)


def test_heuristic_candidates_are_leads_with_evidence_and_run_once(settings):
    ctx = make_ctx(settings)
    tc = ToolContext(ctx=ctx, agent=AgentId.LWC_RESPONSE, evidence=ctx.evidence, memory=ctx.memory)
    reg = build_default_registry()
    r1 = reg.execute("heuristic_candidates", {}, tc)
    first = ctx.baseline[AgentId.LWC_RESPONSE.value]
    r2 = reg.execute("heuristic_candidates", {}, tc)  # same call -> same cached baseline
    assert ctx.baseline[AgentId.LWC_RESPONSE.value] is first is baseline_result(ctx, AgentId.LWC_RESPONSE)
    d = json.loads(r1.content)["data"]
    assert r1.ok and r2.ok and d["total"] > 0 and "LEADS ONLY" in d["caveat"]
    assert all(ctx.evidence.get(e) for c in d["candidates"] for e in c["evidence_ids"])
    other = json.loads(reg.execute("heuristic_candidates", {"source": "aura_enabled"}, tc).content)["data"]
    assert any(c["rule_id"].startswith("AURA-") for c in other["candidates"])


def test_recon_has_no_rule_engine_misuse_for_unsupported_agents(settings):
    ctx = make_ctx(settings)
    tc = ToolContext(ctx=ctx, agent=AgentId.RISK_CORRELATION, evidence=ctx.evidence, memory=ctx.memory)
    assert not build_default_registry().execute("heuristic_candidates", {}, tc).ok


def test_correlation_checker_rejects_unknown_findings_and_evidence(settings):
    ctx = make_ctx(settings)
    base = baseline_result(ctx, AgentId.LWC_RESPONSE)
    ctx.shared["findings"] = base.findings
    tc = ToolContext(ctx=ctx, agent=AgentId.RISK_CORRELATION, evidence=ctx.evidence, memory=ctx.memory)
    ids = [f.id for f in base.findings[:2]]
    report = CorrelationReport(
        summary="s",
        chains=[
            ChainProposal(title="A valid chain", narrative="x" * 30, finding_ids=ids, severity=Severity.HIGH),
            ChainProposal(title="Chain with a ghost", narrative="x" * 30, finding_ids=[ids[0], "SNT-GHOST"], severity=Severity.HIGH),
        ],
        escalate_for_validation=[Escalation(finding_id="SNT-GHOST", reason="does not exist at all")],
        suspected_false_positives=[SuspectedFalsePositive(finding_id=ids[0], reasoning="r" * 25, evidence_ids=["EV-NOPE"])],
    )
    out = check_correlation_report(report, tc)
    assert [c.title for c in out.report.chains] == ["A valid chain"]
    assert not out.report.escalate_for_validation and not out.report.suspected_false_positives
    assert len(out.problems) == 3 and len(out.rejected) == 3


def test_chain_severity_is_capped_one_level_above_the_worst_link(settings):
    ctx = make_ctx(settings)
    fs = baseline_result(ctx, AgentId.LWC_RESPONSE).findings
    medium = [f for f in fs if f.severity == Severity.MEDIUM][:2]
    assert len(medium) == 2
    assert _cap_severity(Severity.CRITICAL, medium) == Severity.HIGH
    assert _cap_severity(Severity.LOW, medium) == Severity.LOW


def test_llm_agent_skips_when_not_applicable(settings):
    ctx = make_ctx(settings)
    ctx.audit.inputs.har_files = []
    ctx.artifacts.hars = []
    res = LLMAgent(__import__("sentinel.agents.ai_specs", fromlist=["LWC_RESPONSE"]).LWC_RESPONSE).run(ctx)
    assert res.run.status.value == "SKIPPED" and not ctx.gateway.ledger.records
