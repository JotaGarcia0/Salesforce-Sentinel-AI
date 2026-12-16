
from pathlib import Path

from sentinel.domain.enums import AuditMode
from sentinel.domain.models import ActorContext, AuditInputs
from sentinel.llm.providers.fake import RoutedFakeProvider, text_response, tool_response
from sentinel.runtime.agent_runtime import SUBMIT
from sentinel.services.audit_service import AuditService

ROOT = Path(__file__).resolve().parents[2]
FIX = ROOT / "fixtures"


def _inputs():
    return AuditInputs(
        har_files=[str(FIX / "har" / "lab_user_a.har")],
        apex_paths=[str(FIX / "lab_org" / "classes")],
        lwc_paths=[str(FIX / "lab_org" / "lwc")],
        actor=ActorContext(label="USER_A", account_ids=["001LAB000000A01YBE"], other_tenant_markers=["001LAB000000B01YBE"]),
    )


def test_pipeline_without_llm_is_deterministic_and_makes_no_calls(settings):
    svc = AuditService(settings, llm_provider=None)
    report = svc.run_new("no-llm", AuditMode.COMBINED, _inputs(), llm_enabled=False)
    assert report.llm_calls == [] and report.executive_summary is None
    assert any(f.rule_id == "LWC-RESP-004" for f in report.findings)


def test_pipeline_with_llm_records_usage_and_sets_summary(settings):
    quiet = lambda: tool_response(SUBMIT, {"summary": "Nothing to report.", "findings": []}, "done")  # noqa: E731
    provider = RoutedFakeProvider({
        "LWC Response Security agent": [quiet()], "AuraEnabled / Apex Authorization agent": [quiet()],
        "Reconnaissance agent": [quiet()], "Client-Server Trust agent": [quiet()],
        "Risk Correlation agent": [tool_response(SUBMIT, {"summary": "Nothing to connect."}, "c1")],
        "precise security report writer": [text_response("Executive summary text.", 800, 120)],
    })
    svc = AuditService(settings, llm_provider=provider)
    report = svc.run_new("with-llm", AuditMode.COMBINED, _inputs(), llm_enabled=True, data_is_synthetic=True)
    assert report.executive_summary == "Executive summary text."
    assert report.llm_usage["calls"] == 6  # 4 reasoning agents (1 step each) + correlation (deterministic posture findings exist) + summary
    assert any(c.agent == "AGENT_00_ORCHESTRATOR" and c.purpose == "executive_summary" for c in report.llm_calls)
    # an LLM-first audit reports what the agents concluded, never what a summary invents. The only findings left are the
    # deterministic Experience Cloud posture facts (headers/cookies), which do not depend on the model.
    assert report.findings and all(f.rule_id.startswith("POSTURE-") for f in report.findings)
    assert not any(f.validation.state.value == "CONFIRMED" for f in report.findings)
