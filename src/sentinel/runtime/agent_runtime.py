"""AgentRuntime: a ReAct loop (reason -> act -> reason ...) implemented as a LangGraph graph.

Every specialised agent runs through this runtime: Claude decides which tool to call, Python executes it
deterministically, and the loop ends when the model calls ``submit_report`` (a forced, schema-validated output).
Guarantees: bounded steps, budget/availability handling, duplicate-call short-circuit, context compaction,
evidence verification of every proposed finding, untrusted tool output envelopes.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, TypedDict

from langgraph.graph import END, StateGraph
from pydantic import BaseModel, ValidationError

from sentinel.core.logging import get_logger
from sentinel.domain.enums import AgentId
from sentinel.llm.agent_config import AgentLLMConfig
from sentinel.llm.errors import BudgetExceeded, LLMBadRequest, LLMDisabled, LLMError, LLMUnavailable
from sentinel.llm.gateway import LLMGateway
from sentinel.llm.types import Message, TextBlock, ToolChoice, ToolResultBlock, ToolSpec, ToolUseBlock
from sentinel.runtime.models import AgentReport, ProposedFinding, ValidationProposal
from sentinel.runtime.prompts import build_system_prompt
from sentinel.runtime.tools import NOTICE, ToolContext, ToolRegistry

log = get_logger("sentinel.runtime")

SUBMIT = "submit_report"
MAX_CORRECTION_ROUNDS = 2
MAX_TEXT_NUDGES = 2
CONTEXT_CHAR_BUDGET = 160_000
KEEP_RECENT_TOOL_RESULTS = 6


@dataclass
class CheckResult:
    """Outcome of verifying a submitted report against the real evidence/state of the audit."""

    report: BaseModel  # cleaned report (unsupported items removed)
    accepted: list[Any] = field(default_factory=list)
    rejected: list[tuple[str, str]] = field(default_factory=list)  # (item, why) - removed from `report`
    problems: list[str] = field(default_factory=list)  # blocking: sent back to the model while corrections remain


Checker = Callable[[BaseModel, ToolContext], CheckResult]


def check_agent_report(report: BaseModel, tc: ToolContext) -> CheckResult:
    """Findings must cite evidence that exists in the ledger (tools created it, the model only cites it)."""
    assert isinstance(report, AgentReport)
    good: list[ProposedFinding] = []
    problems: list[str] = []
    rejected: list[tuple[str, str]] = []
    for f in report.findings:
        _, missing = tc.evidence.resolve(f.evidence_ids)
        if missing:
            problems.append(f"finding '{f.title[:60]}': unknown evidence ids {missing}")
            rejected.append((f.title, f"unknown evidence ids {missing}"))
        else:
            good.append(f)
    bad_neg = [n for n in report.judged_not_vulnerable if tc.evidence.resolve(n.evidence_ids)[1]]
    problems += [f"judgment '{n.subject[:60]}': unknown evidence ids" for n in bad_neg]
    cleaned = report.model_copy(update={"findings": good, "judged_not_vulnerable": [n for n in report.judged_not_vulnerable if n not in bad_neg]})
    return CheckResult(report=cleaned, accepted=good, rejected=rejected, problems=problems)


class RunState(TypedDict, total=False):
    messages: list[Message]
    step: int
    pending: list[ToolUseBlock]
    carry: list[ToolResultBlock]
    nudges: int
    corrections: int
    submitted: Any
    accepted: list[Any]
    rejected: list[tuple[str, str]]
    stop: str | None


@dataclass
class RuntimeResult:
    status: str  # submitted | max_steps | budget | llm_unavailable | llm_disabled | llm_error
    report: Any = None
    findings: list[Any] = field(default_factory=list)
    rejected: list[tuple[str, str]] = field(default_factory=list)
    steps: int = 0
    tool_calls: int = 0
    tools_used: list[str] = field(default_factory=list)
    tool_log: list[tuple[str, bool]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    proposals: list[ValidationProposal] = field(default_factory=list)

    @property
    def completed(self) -> bool:
        return self.status == "submitted"


def submit_spec(model: type[BaseModel] = AgentReport) -> ToolSpec:
    schema = model.model_json_schema()
    schema.pop("title", None)
    return ToolSpec(
        name=SUBMIT,
        description="Submit your final structured report. Call exactly once when the analysis is complete.",
        input_schema=schema,
    )


def compact(messages: list[Message], budget: int = CONTEXT_CHAR_BUDGET, keep_recent: int = KEEP_RECENT_TOOL_RESULTS) -> list[Message]:
    """Drop the bulk of OLD tool outputs when the history is too large. Evidence ids stay valid (ledger-side)."""

    def size(m: Message) -> int:
        return sum(len(b.text) if isinstance(b, TextBlock) else len(getattr(b, "content", "") or json.dumps(getattr(b, "input", {}))) for b in m.content)

    if sum(size(m) for m in messages) <= budget:
        return messages
    result_positions = [(mi, bi) for mi, m in enumerate(messages) for bi, b in enumerate(m.content) if isinstance(b, ToolResultBlock)]
    elide = set(result_positions[:-keep_recent]) if len(result_positions) > keep_recent else set()
    out: list[Message] = []
    for mi, m in enumerate(messages):
        blocks = []
        for bi, b in enumerate(m.content):
            if (mi, bi) in elide and isinstance(b, ToolResultBlock):
                head = b.content[:150].replace("\n", " ")
                stub = json.dumps({"elided": True, "note": "older tool output removed to save context; evidence ids remain valid; call the tool again if you need the data", "head": head})
                blocks.append(b.model_copy(update={"content": stub}))
            else:
                blocks.append(b)
        out.append(Message(role=m.role, content=blocks))
    return out


class AgentRuntime:
    def __init__(
        self,
        gateway: LLMGateway,
        registry: ToolRegistry,
        agent: AgentId,
        config: AgentLLMConfig,
        *,
        role_prompt: str,
        skills: tuple[str, ...] = (),
        tool_names: set[str] | None = None,
        report_model: type[BaseModel] = AgentReport,
        checker: Checker = check_agent_report,
    ):
        self.gateway = gateway
        self.registry = registry
        self.agent = agent
        self.config = config
        self.system = build_system_prompt(role_prompt, skills)
        self.allowed = tool_names
        self.report_model = report_model
        self.checker = checker
        self._submit = submit_spec(report_model)
        self._tools = [*registry.specs(agent, tool_names)]
        self._cache: dict[str, str] = {}
        self._tool_calls = 0
        self._tools_used: list[str] = []
        self._tool_log: list[tuple[str, bool]] = []
        self._injection_hits = 0
        self._duplicates = 0

    # ------------------------------------------------------------------ public

    def run(self, task: str, tc: ToolContext) -> RuntimeResult:
        graph = self._build(tc)
        init: RunState = {
            "messages": [Message.user(task)], "step": 0, "pending": [], "carry": [], "nudges": 0, "corrections": 0,
            "submitted": None, "accepted": [], "rejected": [], "stop": None,
        }
        final: RunState = graph.invoke(init, {"recursion_limit": self.config.max_steps * 4 + 20})
        status = "submitted" if final.get("submitted") is not None else (final.get("stop") or "max_steps")
        notes: list[str] = []
        if self._injection_hits:
            notes.append(f"{self._injection_hits} tool output(s) contained prompt-injection-like text and were treated as data")
        if self._duplicates:
            notes.append(f"{self._duplicates} duplicate tool call(s) short-circuited")
        if status != "submitted":
            notes.append(f"agent did not finish normally ({status}); findings are those validated before stopping")
        for title, why in final.get("rejected", []):
            notes.append(f"finding rejected: '{title[:60]}' - {why}")
        return RuntimeResult(
            status=status, report=final.get("submitted"), findings=list(final.get("accepted", [])), rejected=list(final.get("rejected", [])),
            steps=final.get("step", 0), tool_calls=self._tool_calls, tools_used=sorted(set(self._tools_used)), tool_log=list(self._tool_log),
            notes=notes, proposals=list(tc.proposals),
        )

    # ------------------------------------------------------------------ graph

    def _build(self, tc: ToolContext):
        g = StateGraph(RunState)
        g.add_node("reason", lambda s: self._reason(s, tc))
        g.add_node("act", lambda s: self._act(s, tc))
        g.set_entry_point("reason")
        g.add_conditional_edges("reason", self._route, {"act": "act", "reason": "reason", END: END})
        g.add_edge("act", "reason")
        return g.compile()

    @staticmethod
    def _route(state: RunState) -> str:
        if state.get("stop") or state.get("submitted") is not None:
            return END
        return "act" if state.get("pending") else "reason"

    # ------------------------------------------------------------------ reason node

    def _reason(self, state: RunState, tc: ToolContext) -> RunState:
        step = state["step"]
        messages = compact(state["messages"])
        force = step >= self.config.max_steps - 1 or state["nudges"] > MAX_TEXT_NUDGES
        if step >= self.config.max_steps:
            return {"stop": "max_steps"}
        tools = [self._submit] if force else [*self._tools, self._submit]
        choice = ToolChoice(mode="tool", name=SUBMIT) if force else ToolChoice(mode="auto")
        try:
            resp = self.gateway.chat(
                agent=self.agent, purpose=f"{self.agent.name.lower()}:step{step + 1}{'(final)' if force else ''}",
                system=self.system, messages=messages, tools=tools, tool_choice=choice, config=self.config,
            )
        except BudgetExceeded:
            return {"stop": "budget"}
        except LLMDisabled:
            return {"stop": "llm_disabled"}
        except (LLMUnavailable, LLMBadRequest) as exc:
            log.error("agent_llm_failed", agent=self.agent.value, error=str(exc)[:200])
            return {"stop": "llm_unavailable" if isinstance(exc, LLMUnavailable) else "llm_error"}
        except LLMError:  # pragma: no cover - any other gateway error
            return {"stop": "llm_error"}

        history = [*state["messages"], Message(role="assistant", content=resp.content)]
        calls = resp.tool_calls
        base: RunState = {"messages": history, "step": step + 1}
        if not calls:
            nudges = state["nudges"] + 1
            nudge = "Continue with tool calls if you need more facts, or call submit_report if you can conclude."
            return {**base, "nudges": nudges, "messages": [*history, Message.user(nudge)]}

        submit = next((c for c in calls if c.name == SUBMIT), None)
        others = [c for c in calls if c.name != SUBMIT]
        carry: list[ToolResultBlock] = []
        if submit is not None:
            outcome = self._handle_submit(submit, state, tc, force)
            if outcome.get("submitted") is not None or outcome.get("stop"):
                return {**base, **outcome, "pending": [], "carry": []}
            carry.append(outcome["error_block"])
            base = {**base, "corrections": outcome["corrections"]}
        if not others and not carry:
            return {**base, "stop": "max_steps"}
        if not others:  # only a rejected submit: hand the error back immediately
            return {**base, "messages": [*history, Message.tool_results(carry)], "pending": [], "carry": []}
        return {**base, "pending": others, "carry": carry}

    def _handle_submit(self, call: ToolUseBlock, state: RunState, tc: ToolContext, force: bool) -> dict[str, Any]:
        corrections = state["corrections"]
        can_retry = corrections < MAX_CORRECTION_ROUNDS and not force
        try:
            report = self.report_model.model_validate(call.input)
        except ValidationError as exc:
            if can_retry:
                msg = "submit_report failed schema validation. Fix and call it again: " + json.dumps(exc.errors(include_url=False, include_input=False)[:5], default=str)
                return {"error_block": ToolResultBlock(tool_use_id=call.id, content=msg, is_error=True), "corrections": corrections + 1}
            return {"submitted": None, "stop": "invalid_report", "accepted": [], "rejected": [("report", "schema validation failed")]}
        check = self.checker(report, tc)
        if check.problems and can_retry:
            msg = ("submit_report rejected: cite ONLY ids returned by tools in this audit and reference only existing items. Problems: "
                   + "; ".join(check.problems) + ". Fix them (call tools to obtain real evidence, or move the item to open_questions) and resubmit.")
            return {"error_block": ToolResultBlock(tool_use_id=call.id, content=msg, is_error=True), "corrections": corrections + 1}
        return {"submitted": check.report, "accepted": check.accepted, "rejected": check.rejected}

    # ------------------------------------------------------------------ act node

    def _act(self, state: RunState, tc: ToolContext) -> RunState:
        blocks: list[ToolResultBlock] = list(state.get("carry", []))
        for call in state["pending"]:
            key = f"{call.name}:{json.dumps(call.input, sort_keys=True, default=str)}"
            self._tool_calls += 1
            self._tools_used.append(call.name)
            if key in self._cache:
                self._duplicates += 1
                content = json.dumps({"untrusted_data_notice": NOTICE, "tool": call.name, "ok": True, "duplicate_call": True,
                                      "note": "identical call already made earlier in this run; reuse that result (evidence ids are still valid)"})
                blocks.append(ToolResultBlock(tool_use_id=call.id, content=content))
                self._tool_log.append((call.name, True))
                continue
            result = self.registry.execute(call.name, call.input, tc, self.allowed)
            if result.injection_suspected:
                self._injection_hits += 1
            if result.ok:
                self._cache[key] = result.content
            self._tool_log.append((call.name, result.ok))
            blocks.append(ToolResultBlock(tool_use_id=call.id, content=result.content, is_error=not result.ok))
        return {"messages": [*state["messages"], Message.tool_results(blocks)], "pending": [], "carry": []}
