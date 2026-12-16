"""LLMGateway - the ONLY path from the platform to the LLM provider.

Responsibilities: consent/enable checks, sanitisation (secrets + PII policy), size caps, budget checks,
retries with backoff and ``retry-after``, circuit breaker, usage/cost ledger, call log, structured output
validation, restoration of masked values in the model's answers.
"""

from __future__ import annotations

import json
import random
import threading
import time
from collections.abc import Callable
from typing import TypeVar

from pydantic import BaseModel, ValidationError

from sentinel.core.config import Settings
from sentinel.core.logging import get_logger
from sentinel.domain.enums import AgentId
from sentinel.domain.models import LLMCallRecord
from sentinel.llm.agent_config import AgentLLMConfig
from sentinel.llm.errors import (
    BudgetExceeded,
    LLMBadRequest,
    LLMDisabled,
    LLMError,
    LLMRateLimited,
    LLMTransientError,
    LLMUnavailable,
    StructuredOutputError,
)
from sentinel.llm.ledger import UsageLedger
from sentinel.llm.pricing import PriceTable
from sentinel.llm.providers import LLMProvider
from sentinel.llm.sanitizer import Sanitizer
from sentinel.llm.types import (
    LLMRequest,
    LLMResponse,
    Message,
    TextBlock,
    ToolChoice,
    ToolResultBlock,
    ToolSpec,
    ToolUseBlock,
)

log = get_logger("sentinel.llm")
T = TypeVar("T", bound=BaseModel)

MAX_CHARS_PER_BLOCK = 60_000
_TRUNC = "\n...[TRUNCATED by gateway: {n} chars removed]"


class LLMGateway:
    def __init__(
        self,
        provider: LLMProvider | None,
        settings: Settings,
        ledger: UsageLedger,
        sanitizer: Sanitizer,
        *,
        audit_llm_enabled: bool,
        prices: PriceTable | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.provider = provider
        self.settings = settings
        self.ledger = ledger
        self.sanitizer = sanitizer
        self.audit_llm_enabled = audit_llm_enabled
        self.prices = prices or PriceTable(settings.llm_prices_json)
        self._sleep = sleep
        self._clock = clock
        self._lock = threading.Lock()
        self._consecutive_failures = 0
        self._opened_at: float | None = None

    # ------------------------------------------------------------------ public API

    @property
    def available(self) -> bool:
        return self.provider is not None and self.audit_llm_enabled

    def chat(
        self,
        *,
        agent: AgentId | str,
        purpose: str,
        system: str,
        messages: list[Message],
        tools: list[ToolSpec] | None = None,
        tool_choice: ToolChoice | None = None,
        config: AgentLLMConfig | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        agent_name = agent.value if isinstance(agent, AgentId) else agent
        model = config.model if config else self.settings.llm_model
        rec = LLMCallRecord(agent=agent_name, purpose=purpose, model=model)

        try:
            self._check_enabled(config)
            self._check_circuit()
            request = self._build_request(system, messages, tools, tool_choice, config, max_tokens, rec)
            estimated = sum(len(b.text if isinstance(b, TextBlock) else getattr(b, "content", "")) for m in request.messages for b in m.content) // 4
            agent_budget = config.budget_tokens if config else None
            self.ledger.check(agent_name, estimated)
            if agent_budget is not None and self.ledger.total_tokens(agent_name) + estimated > agent_budget:
                raise BudgetExceeded(f"{agent_name} token budget exhausted")
        except LLMDisabled as exc:
            return self._fail(rec, "disabled", exc)
        except BudgetExceeded as exc:
            return self._fail(rec, "budget_blocked", exc)
        except LLMUnavailable as exc:
            return self._fail(rec, "circuit_open", exc)

        started = self._clock()
        attempts = 0
        last_exc: Exception | None = None
        max_attempts = self.settings.llm_max_retries + 1
        while attempts < max_attempts:
            attempts += 1
            try:
                resp = self.provider.complete(request)  # type: ignore[union-attr]
            except LLMRateLimited as exc:
                last_exc = exc
                self._note_failure()
                if attempts < max_attempts:
                    self._backoff(attempts, exc.retry_after)
                    continue
            except LLMTransientError as exc:
                last_exc = exc
                self._note_failure()
                if attempts < max_attempts:
                    self._backoff(attempts, None)
                    continue
            except LLMBadRequest as exc:
                rec.attempts = attempts
                rec.latency_ms = int((self._clock() - started) * 1000)
                self._finish_error(rec, "error", exc)
                raise
            else:
                self._note_success()
                return self._finish_ok(rec, resp, attempts, started)
        rec.attempts = attempts
        rec.latency_ms = int((self._clock() - started) * 1000)
        err = LLMUnavailable(f"LLM call failed after {attempts} attempts: {last_exc}")
        self._finish_error(rec, "error", err)
        raise err from last_exc

    def complete_text(self, *, agent: AgentId | str, purpose: str, system: str, prompt: str, config: AgentLLMConfig | None = None, max_tokens: int = 600) -> str:
        resp = self.chat(agent=agent, purpose=purpose, system=system, messages=[Message.user(prompt)], config=config, max_tokens=max_tokens)
        return resp.text

    def structured(
        self,
        *,
        agent: AgentId | str,
        purpose: str,
        system: str,
        messages: list[Message],
        schema: type[T],
        config: AgentLLMConfig | None = None,
        validation_retries: int = 1,
        max_tokens: int | None = None,
    ) -> T:
        """Force the model to answer through a tool whose input schema is the Pydantic model, then validate."""
        tool = ToolSpec(
            name=f"submit_{schema.__name__}",
            description=f"Return the final answer as a {schema.__name__} object. All fields must follow the schema.",
            input_schema=schema.model_json_schema(),
        )
        convo = list(messages)
        last_err: str = ""
        for _ in range(validation_retries + 1):
            resp = self.chat(
                agent=agent, purpose=purpose, system=system, messages=convo, tools=[tool],
                tool_choice=ToolChoice(mode="tool", name=tool.name), config=config, max_tokens=max_tokens,
            )
            call = next((c for c in resp.tool_calls if c.name == tool.name), None)
            if call is None:
                last_err = "model did not call the output tool"
            else:
                try:
                    return schema.model_validate(call.input)
                except ValidationError as exc:
                    last_err = exc.json(include_url=False)[:1500]
                    convo = [
                        *convo,
                        Message(role="assistant", content=[call]),
                        Message.tool_results([ToolResultBlock(tool_use_id=call.id, content=f"Schema validation failed, fix and resubmit: {last_err}", is_error=True)]),
                    ]
        raise StructuredOutputError(f"{schema.__name__}: {last_err}")

    # ------------------------------------------------------------------ internals

    def _check_enabled(self, config: AgentLLMConfig | None) -> None:
        if self.provider is None:
            raise LLMDisabled("no LLM provider configured (deterministic-only mode)")
        if not self.audit_llm_enabled:
            raise LLMDisabled("LLM use was not enabled for this audit (explicit consent required)")
        if config is not None and not config.enabled:
            raise LLMDisabled(f"agent {config.agent} has LLM disabled by configuration")

    def _check_circuit(self) -> None:
        with self._lock:
            if self._opened_at is None:
                return
            if self._clock() - self._opened_at >= self.settings.llm_circuit_cooldown_seconds:
                return  # half-open: let one attempt through
            raise LLMUnavailable("circuit breaker open after repeated LLM failures")

    def _note_failure(self) -> None:
        with self._lock:
            self._consecutive_failures += 1
            if self._consecutive_failures >= self.settings.llm_circuit_failures:
                self._opened_at = self._clock()

    def _note_success(self) -> None:
        with self._lock:
            self._consecutive_failures = 0
            self._opened_at = None

    def _backoff(self, attempt: int, retry_after: float | None) -> None:
        s = self.settings
        delay = retry_after if retry_after is not None else min(s.llm_retry_max_seconds, s.llm_retry_base_seconds * (2 ** (attempt - 1)))
        delay = min(s.llm_retry_max_seconds, delay) * (1 + random.uniform(0, 0.1))
        log.warning("llm_retry", attempt=attempt, wait_seconds=round(delay, 2))
        self._sleep(delay)

    def _sanitize_text(self, s: str) -> str:
        s = self.sanitizer.text(s)
        if len(s) > MAX_CHARS_PER_BLOCK:
            s = s[:MAX_CHARS_PER_BLOCK] + _TRUNC.format(n=len(s) - MAX_CHARS_PER_BLOCK)
        return s

    def _sanitize_tool_result(self, content: str) -> str:
        try:
            parsed = json.loads(content)
        except ValueError:
            return self._sanitize_text(content)
        return self._sanitize_text(json.dumps(self.sanitizer.json(parsed), ensure_ascii=False))

    def _build_request(self, system, messages, tools, tool_choice, config, max_tokens, rec: LLMCallRecord) -> LLMRequest:
        with self._lock:  # sanitizer stats are per-gateway: keep sanitise+drain atomic
            clean_system = self._sanitize_text(system)
            clean: list[Message] = []
            for m in messages:
                blocks = []
                for b in m.content:
                    if isinstance(b, TextBlock):
                        blocks.append(TextBlock(text=self._sanitize_text(b.text)))
                    elif isinstance(b, ToolResultBlock):
                        blocks.append(b.model_copy(update={"content": self._sanitize_tool_result(b.content)}))
                    elif isinstance(b, ToolUseBlock):
                        blocks.append(b.model_copy(update={"input": self.sanitizer.json(b.input)}))
                clean.append(Message(role=m.role, content=blocks))
            rec.redactions = self.sanitizer.drain_stats()
        rec.tools_requested = [t.name for t in (tools or [])]
        return LLMRequest(
            model=rec.model,
            system=clean_system,
            messages=clean,
            tools=tools or [],
            tool_choice=tool_choice or ToolChoice(),
            max_tokens=max_tokens or (config.max_tokens_per_call if config else self.settings.llm_max_tokens_per_call),
            temperature=config.temperature if config else self.settings.llm_temperature,
        )

    def _restore(self, resp: LLMResponse) -> LLMResponse:
        blocks = []
        for b in resp.content:
            if isinstance(b, TextBlock):
                blocks.append(TextBlock(text=self.sanitizer.restore(b.text)))
            elif isinstance(b, ToolUseBlock):
                blocks.append(b.model_copy(update={"input": self.sanitizer.restore_json(b.input)}))
            else:
                blocks.append(b)
        return resp.model_copy(update={"content": blocks})

    def _finish_ok(self, rec: LLMCallRecord, resp: LLMResponse, attempts: int, started: float) -> LLMResponse:
        rec.status = "ok"
        rec.attempts = attempts
        rec.latency_ms = int((self._clock() - started) * 1000)
        rec.input_tokens, rec.output_tokens = resp.usage.input_tokens, resp.usage.output_tokens
        rec.cache_read_tokens, rec.cache_write_tokens = resp.usage.cache_read_tokens, resp.usage.cache_write_tokens
        rec.cost_usd = self.prices.cost(rec.model, resp.usage)
        rec.tools_requested = sorted(set(rec.tools_requested) | {c.name for c in resp.tool_calls})
        self.ledger.record(rec)
        log.info("llm_call", agent=rec.agent, purpose=rec.purpose, model=rec.model, tokens=resp.usage.total, status="ok")
        return self._restore(resp)

    def _finish_error(self, rec: LLMCallRecord, status: str, exc: Exception) -> None:
        rec.status = status
        rec.error = str(exc)[:500]
        self.ledger.record(rec)
        log.error("llm_call_failed", agent=rec.agent, purpose=rec.purpose, status=status, error=rec.error)

    def _fail(self, rec: LLMCallRecord, status: str, exc: LLMError) -> LLMResponse:
        self._finish_error(rec, status, exc)
        raise exc

