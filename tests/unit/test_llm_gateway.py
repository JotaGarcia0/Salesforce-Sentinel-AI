
import pytest
from pydantic import BaseModel

from sentinel.core.config import Settings
from sentinel.domain.enums import AgentId, AuditMode
from sentinel.domain.models import Audit
from sentinel.llm.agent_config import AgentLLMConfig
from sentinel.llm.errors import (
    BudgetExceeded,
    LLMBadRequest,
    LLMDisabled,
    LLMRateLimited,
    LLMTransientError,
    LLMUnavailable,
    StructuredOutputError,
)
from sentinel.llm.factory import build_gateway
from sentinel.llm.providers.fake import FakeProvider, text_response, tool_response
from sentinel.llm.types import Message, ToolResultBlock

AGENT = AgentId.LWC_RESPONSE


class Clock:
    def __init__(self):
        self.t = 1000.0
        self.sleeps: list[float] = []

    def now(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        self.sleeps.append(s)
        self.t += s


def make(settings: Settings, script, *, enabled=True, synthetic=False, **overrides):
    s = settings.model_copy(update=overrides)
    audit = Audit(name="t", mode=AuditMode.BLACK_BOX, llm_enabled=enabled, data_is_synthetic=synthetic)
    provider = FakeProvider(script)
    clock = Clock()
    gw = build_gateway(s, audit, provider, sleep=clock.sleep, clock=clock.now)
    return gw, provider, clock


def ask(gw, text="hello", config=None):
    return gw.chat(agent=AGENT, purpose="test", system="sys", messages=[Message.user(text)], config=config)


def test_disabled_without_audit_consent_never_calls_provider(settings):
    gw, provider, _ = make(settings, [text_response("x")], enabled=False)
    with pytest.raises(LLMDisabled):
        ask(gw)
    assert provider.requests == []
    assert gw.ledger.records[0].status == "disabled"


def test_no_provider_means_deterministic_only(settings):
    audit = Audit(name="t", mode=AuditMode.BLACK_BOX, llm_enabled=True)
    s = settings.model_copy(update={"anthropic_api_key": None})
    gw = build_gateway(s, audit)
    assert not gw.available
    with pytest.raises(LLMDisabled):
        ask(gw)


def test_agent_can_be_disabled_by_config(settings):
    gw, provider, _ = make(settings, [text_response("x")])
    cfg = AgentLLMConfig(agent=AGENT.value, enabled=False, model="m")
    with pytest.raises(LLMDisabled):
        ask(gw, config=cfg)
    assert provider.requests == []


def test_provider_only_sees_sanitised_text_and_output_is_restored(settings):
    gw, provider, _ = make(settings, [text_response("The owner is <EMAIL_1>")])
    resp = ask(gw, "user ana@example.com sent Authorization: Bearer abcdefghijklmnop1234")
    sent = provider.requests[0].messages[0].content[0].text
    assert "ana@example.com" not in sent and "abcdefghijklmnop1234" not in sent
    assert resp.text == "The owner is ana@example.com"
    rec = gw.ledger.records[0]
    assert rec.status == "ok" and rec.redactions


def test_tool_use_inputs_are_restored_for_execution_and_resanitised_in_history(settings):
    gw, provider, _ = make(settings, [tool_response("har_search", {"keyword": "<EMAIL_1>"}), text_response("done")])
    first = ask(gw, "look for ana@example.com")
    call = first.tool_calls[0]
    assert call.input == {"keyword": "ana@example.com"}
    gw.chat(
        agent=AGENT, purpose="test", system="sys",
        messages=[Message.user("look for ana@example.com"), Message(role="assistant", content=[call]),
                  Message.tool_results([ToolResultBlock(tool_use_id=call.id, content='{"Email": "ana@example.com"}')])],
    )
    second = provider.requests[1]
    assert "ana@example.com" not in second.model_dump_json()


def test_cost_and_tokens_recorded(settings):
    gw, _, _ = make(settings, [text_response("ok", 1000, 500)])
    ask(gw)
    rec = gw.ledger.records[0]
    assert (rec.input_tokens, rec.output_tokens) == (1000, 500)
    assert rec.cost_usd is not None and rec.cost_usd > 0
    assert gw.ledger.summary()["by_agent"][AGENT.value]["purposes"] == ["test"]


def test_rate_limit_retries_honour_retry_after(settings):
    gw, provider, clock = make(settings, [LLMRateLimited("slow down", retry_after=7), text_response("ok")])
    assert ask(gw).text == "ok"
    assert len(provider.requests) == 2
    assert clock.sleeps and clock.sleeps[0] >= 7
    assert gw.ledger.records[0].attempts == 2


def test_transient_errors_exhaust_retries_then_unavailable(settings):
    gw, provider, clock = make(settings, [LLMTransientError("boom")] * 3, llm_max_retries=2, llm_circuit_failures=99)
    with pytest.raises(LLMUnavailable):
        ask(gw)
    assert len(provider.requests) == 3 and len(clock.sleeps) == 2
    assert gw.ledger.records[0].status == "error" and gw.ledger.records[0].attempts == 3


def test_bad_request_is_not_retried(settings):
    gw, provider, _ = make(settings, [LLMBadRequest("invalid model")])
    with pytest.raises(LLMBadRequest):
        ask(gw)
    assert len(provider.requests) == 1


def test_circuit_breaker_opens_and_half_opens_after_cooldown(settings):
    gw, provider, clock = make(
        settings, [LLMTransientError("x"), LLMTransientError("x"), text_response("back")],
        llm_max_retries=0, llm_circuit_failures=2, llm_circuit_cooldown_seconds=60,
    )
    for _ in range(2):
        with pytest.raises(LLMUnavailable):
            ask(gw)
    with pytest.raises(LLMUnavailable, match="circuit"):
        ask(gw)
    assert len(provider.requests) == 2  # third call short-circuited
    clock.t += 61
    assert ask(gw).text == "back"


def test_token_budget_blocks_before_calling_provider(settings):
    gw, provider, _ = make(settings, [text_response("ok", 600, 500), text_response("never")], budget_max_tokens=1000)
    ask(gw)  # overshoots by one call (documented behaviour)
    with pytest.raises(BudgetExceeded):
        ask(gw)
    assert len(provider.requests) == 1
    assert gw.ledger.records[-1].status == "budget_blocked"


def test_oversized_blocks_are_truncated(settings):
    gw, provider, _ = make(settings, [text_response("ok")])
    ask(gw, "A" * 200_000)
    sent = provider.requests[0].messages[0].content[0].text
    assert len(sent) < 70_000 and "TRUNCATED" in sent


class Verdict(BaseModel):
    severity: str
    confidence: float


def test_structured_output_valid(settings):
    gw, provider, _ = make(settings, [tool_response("submit_Verdict", {"severity": "HIGH", "confidence": 0.8})])
    v = gw.structured(agent=AGENT, purpose="verdict", system="s", messages=[Message.user("x")], schema=Verdict)
    assert v.severity == "HIGH"
    req = provider.requests[0]
    assert req.tool_choice.mode == "tool" and req.tools[0].name == "submit_Verdict"


def test_structured_output_retries_once_on_validation_error(settings):
    gw, provider, _ = make(settings, [
        tool_response("submit_Verdict", {"severity": "HIGH"}, call_id="a"),
        tool_response("submit_Verdict", {"severity": "HIGH", "confidence": 0.5}, call_id="b"),
    ])
    v = gw.structured(agent=AGENT, purpose="verdict", system="s", messages=[Message.user("x")], schema=Verdict)
    assert v.confidence == 0.5
    assert "validation failed" in provider.requests[1].model_dump_json().lower()


def test_structured_output_gives_up(settings):
    gw, _, _ = make(settings, [tool_response("submit_Verdict", {}), tool_response("submit_Verdict", {})])
    with pytest.raises(StructuredOutputError):
        gw.structured(agent=AGENT, purpose="verdict", system="s", messages=[Message.user("x")], schema=Verdict)


def test_structured_output_when_model_ignores_tool(settings):
    gw, _, _ = make(settings, [text_response("no tool"), text_response("still no")])
    with pytest.raises(StructuredOutputError):
        gw.structured(agent=AGENT, purpose="verdict", system="s", messages=[Message.user("x")], schema=Verdict)
