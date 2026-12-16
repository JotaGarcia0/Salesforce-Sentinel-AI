
from types import SimpleNamespace

import pytest

from sentinel.core.config import Settings
from sentinel.domain.enums import AgentId
from sentinel.domain.models import LLMCallRecord
from sentinel.llm.agent_config import resolve_agent_config
from sentinel.llm.errors import BudgetExceeded, LLMBadRequest, LLMRateLimited, LLMTransientError
from sentinel.llm.ledger import BudgetPolicy, UsageLedger
from sentinel.llm.pricing import PriceTable
from sentinel.llm.providers.anthropic_provider import AnthropicProvider, request_to_api, response_from_api
from sentinel.llm.types import LLMRequest, Message, ToolChoice, ToolSpec, Usage


def _rec(agent="A", i=100, o=50, cost=0.01):
    return LLMCallRecord(agent=agent, purpose="p", model="m", status="ok", input_tokens=i, output_tokens=o, cost_usd=cost)


def test_ledger_totals_and_budgets():
    led = UsageLedger("a1", BudgetPolicy(max_total_tokens=400, max_usd=1.0, per_agent_tokens={"B": 100}))
    led.record(_rec("A"))
    led.record(_rec("B"))
    assert led.total_tokens() == 300 and led.total_tokens("B") == 150
    with pytest.raises(BudgetExceeded):
        led.check("A", estimated_input_tokens=200)  # total
    with pytest.raises(BudgetExceeded):
        led.check("B", estimated_input_tokens=1)  # per agent
    led.check("A", estimated_input_tokens=50)
    assert led.summary()["by_agent"]["A"]["calls"] == 1


def test_ledger_usd_budget():
    led = UsageLedger("a1", BudgetPolicy(max_total_tokens=None, max_usd=0.02))
    led.record(_rec(cost=0.02))
    with pytest.raises(BudgetExceeded):
        led.check("A")


def test_unpriced_models_are_flagged_not_invented():
    table = PriceTable()
    assert table.cost("totally-unknown-model", Usage(input_tokens=1000, output_tokens=1000)) is None
    override = PriceTable('{"my-model": {"input_per_mtok": 1.0, "output_per_mtok": 2.0}}')
    assert override.cost("my-model", Usage(input_tokens=1_000_000, output_tokens=1_000_000)) == pytest.approx(3.0)


def test_agent_config_precedence(tmp_path):
    f = tmp_path / "agents.json"
    f.write_text('{"LWC_RESPONSE": {"model": "file-model", "max_steps": 20}, "RECONNAISSANCE": {"enabled": false}}')
    s = Settings(_env_file=None, agents_file=f, llm_model="global-model")
    assert resolve_agent_config(AgentId.AURA_ENABLED, s, env={}).model == "global-model"
    c = resolve_agent_config(AgentId.LWC_RESPONSE, s, env={})
    assert (c.model, c.max_steps) == ("file-model", 20)
    assert resolve_agent_config(AgentId.RECONNAISSANCE, s, env={}).enabled is False
    c = resolve_agent_config(AgentId.LWC_RESPONSE, s, env={"SENTINEL_AGENT_LWC_RESPONSE_MODEL": "env-model", "SENTINEL_AGENT_RECONNAISSANCE_ENABLED": "1"})
    assert c.model == "env-model" and c.max_steps == 20


def test_anthropic_request_conversion():
    req = LLMRequest(
        model="m", system="s", messages=[Message.user("hi")], max_tokens=10, temperature=0.0,
        tools=[ToolSpec(name="t", description="d", input_schema={"type": "object"})],
        tool_choice=ToolChoice(mode="tool", name="t"),
    )
    api = request_to_api(req)
    assert api["tool_choice"] == {"type": "tool", "name": "t"}
    assert api["messages"][0] == {"role": "user", "content": [{"type": "text", "text": "hi"}]}
    assert api["tools"][0]["input_schema"] == {"type": "object"}


def test_anthropic_response_conversion():
    raw = SimpleNamespace(
        content=[SimpleNamespace(type="text", text="hello"), SimpleNamespace(type="tool_use", id="tu1", name="x", input={"a": 1})],
        usage=SimpleNamespace(input_tokens=5, output_tokens=7, cache_read_input_tokens=1, cache_creation_input_tokens=2),
        stop_reason="tool_use", model="claude-x",
    )
    r = response_from_api(raw)
    assert r.text == "hello" and r.tool_calls[0].input == {"a": 1}
    assert r.usage.total == 15


class _Boom:
    def __init__(self, exc):
        self.messages = SimpleNamespace(create=self._create)
        self.exc = exc

    def _create(self, **kw):
        raise self.exc


def _req():
    return LLMRequest(model="m", system="s", messages=[Message.user("hi")], max_tokens=5)


def test_anthropic_error_mapping():
    anthropic = pytest.importorskip("anthropic")
    import httpx

    def status_error(cls, code, headers=None):
        resp = httpx.Response(code, headers=headers or {}, request=httpx.Request("POST", "https://api.anthropic.com/v1/messages"))
        return cls("err", response=resp, body=None)

    with pytest.raises(LLMRateLimited) as e:
        AnthropicProvider(client=_Boom(status_error(anthropic.RateLimitError, 429, {"retry-after": "12"}))).complete(_req())
    assert e.value.retry_after == 12.0
    with pytest.raises(LLMTransientError):
        AnthropicProvider(client=_Boom(status_error(anthropic.InternalServerError, 500))).complete(_req())
    with pytest.raises(LLMBadRequest):
        AnthropicProvider(client=_Boom(status_error(anthropic.BadRequestError, 400))).complete(_req())
    with pytest.raises(LLMTransientError):
        AnthropicProvider(client=_Boom(anthropic.APIConnectionError(request=httpx.Request("POST", "https://x")))).complete(_req())

