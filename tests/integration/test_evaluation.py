"""LLM-vs-rules comparison machinery, with the rule engine as the regression baseline."""

from pathlib import Path

from sentinel.domain.enums import AuditMode
from sentinel.evaluation import compare, load_ground_truth, to_markdown
from sentinel.llm.providers.fake import RoutedFakeProvider, text_response
from sentinel.services.audit_service import AuditService
from tests.integration.test_llm_agents import (
    AURA,
    CORR,
    EMPTY,
    LWC,
    RECON,
    SUMMARY,
    TRUST,
    aura_script,
    correlation_script,
    inputs,
    lwc_script,
)

FIX = Path(__file__).resolve().parents[2] / "fixtures"
TRUTH = load_ground_truth(FIX / "lab_org" / "expected.json")


def test_rule_engine_baseline_catches_every_planted_issue_without_false_alarms(settings):
    """If this fails, a rule regressed (or the fixtures changed): the LLM comparison below is meaningless until it is fixed."""
    report = AuditService(settings).run_new("baseline", AuditMode.COMBINED, inputs())
    s = compare(report.findings, TRUTH)["rules"]
    assert s.missed == [] and s.recall == 1.0, to_markdown({"rules": s})
    assert s.false_alarms == [], "negative control SecureOrderController was flagged"


def test_comparison_scores_each_engine_separately(settings):
    routes = {LWC: lwc_script(), AURA: aura_script(), RECON: [EMPTY()], TRUST: [EMPTY()], CORR: correlation_script(), SUMMARY: [text_response("s", 10, 10)]}
    report = AuditService(settings, llm_provider=RoutedFakeProvider(routes)).run_new("ai", AuditMode.COMBINED, inputs(), llm_enabled=True, data_is_synthetic=True)
    scores = compare(report.findings, TRUTH)
    # the scripted model reported exactly two planted issues (exposure on getMyOrders, unguarded updateOrderStatus)
    assert scores["ai"].caught == ["P1", "P4"] and set(scores["ai"].missed) == {"P2", "P3", "P5", "P6"}
    assert scores["ai"].false_alarms == [] and "recall" in to_markdown(scores)
    # LLM-first: the rule candidates are not merged in, but they stay visible as "not reported"
    insights = {i["agent"]: i for i in report.insights if "baseline_not_reported" in i}
    assert insights["AGENT_03_AURA_ENABLED_SECURITY"]["baseline_not_reported"]
