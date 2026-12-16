"""AGENT 08 - Risk Correlation with LLM reasoning.

The deterministic pass (de-duplication, same-method chains, priority score) always runs first. The LLM then looks at the
whole finding set to add what rules cannot: cross-component attack chains, validation priorities, weak findings.

It can link and prioritise; it cannot create, confirm, dismiss or re-grade findings.
"""

from __future__ import annotations

from sentinel.agents.ai_specs import CORRELATION
from sentinel.agents.base import AgentContext, AgentResult
from sentinel.agents.correlation import CorrelationAgent
from sentinel.agents.llm_agent import _REGISTRY, build_task, llm_unavailable_reason
from sentinel.core.logging import get_logger
from sentinel.domain.enums import Actor, AgentId, Severity, ValidationState
from sentinel.domain.models import AgentTask, Chain, Finding, ValidationError_
from sentinel.llm.agent_config import resolve_agent_config
from sentinel.runtime.agent_runtime import AgentRuntime, CheckResult
from sentinel.runtime.models import CorrelationReport
from sentinel.runtime.tools import ToolContext

log = get_logger("sentinel.ai_correlation")
_ESCALATABLE = {ValidationState.POTENTIAL, ValidationState.DETECTED}


def check_correlation_report(report, tc: ToolContext) -> CheckResult:
    assert isinstance(report, CorrelationReport)
    known = {f.id for f in tc.ctx.shared.get("findings", [])}
    problems: list[str] = []
    rejected: list[tuple[str, str]] = []

    def ok_ids(ids: list[str], what: str) -> bool:
        bad = [i for i in ids if i not in known]
        if bad:
            problems.append(f"{what}: unknown finding ids {bad}")
            rejected.append((what, f"unknown finding ids {bad}"))
        return not bad

    chains = [c for c in report.chains if ok_ids(c.finding_ids, f"chain '{c.title[:40]}'") and len(set(c.finding_ids)) >= 2]
    esc = [e for e in report.escalate_for_validation if ok_ids([e.finding_id], "escalation")]
    notes = [n for n in report.priority_notes if ok_ids([n.finding_id], "priority note")]
    sus = []
    for s in report.suspected_false_positives:
        if not ok_ids([s.finding_id], "false-positive suspicion"):
            continue
        _, missing = tc.evidence.resolve(s.evidence_ids)
        if missing:
            problems.append(f"false-positive suspicion on {s.finding_id}: unknown evidence ids {missing}")
            rejected.append((f"suspicion {s.finding_id}", f"unknown evidence ids {missing}"))
            continue
        sus.append(s)
    cleaned = report.model_copy(update={"chains": chains, "escalate_for_validation": esc, "priority_notes": notes, "suspected_false_positives": sus})
    return CheckResult(report=cleaned, accepted=[cleaned], rejected=rejected, problems=problems)


def _cap_severity(proposed: Severity, linked: list[Finding]) -> Severity:
    """A chain may be one level above its worst link (combination effect), never more."""
    ceiling = min(max(f.severity.rank for f in linked) + 1, Severity.CRITICAL.rank)
    return proposed if proposed.rank <= ceiling else next(s for s in Severity if s.rank == ceiling)


class AiCorrelationAgent:
    id = AgentId.RISK_CORRELATION

    def correlate(self, ctx: AgentContext, findings: list[Finding]) -> AgentResult:
        base = CorrelationAgent().correlate(ctx, findings)
        cfg = resolve_agent_config(self.id, ctx.settings)
        why = llm_unavailable_reason(ctx, cfg)
        if not base.findings:
            why = why or "no findings to correlate"
        if why:
            base.run.notes.append(f"LLM correlation not used ({why}); deterministic correlation only.")
            return base
        assert ctx.gateway is not None

        ctx.shared["findings"] = base.findings
        skills = tuple(cfg.skills) if cfg.skills is not None else CORRELATION.skills
        runtime = AgentRuntime(
            ctx.gateway, _REGISTRY, self.id, cfg, role_prompt=CORRELATION.role_prompt, skills=skills,
            tool_names=set(CORRELATION.tools), report_model=CorrelationReport, checker=check_correlation_report,
        )
        tc = ToolContext(ctx=ctx, agent=self.id, evidence=ctx.evidence, memory=ctx.memory)
        try:
            result = runtime.run(build_task(CORRELATION, ctx), tc)
        except Exception as exc:
            log.error("ai_correlation_crashed", error=str(exc))
            base.run.notes.append(f"LLM correlation failed ({type(exc).__name__}); deterministic correlation only.")
            return base
        if result.report is None:
            base.run.notes.append(f"LLM correlation produced no report ({result.status}); deterministic correlation only.")
            return base
        self._apply(ctx, cfg.model, result.report, base, result)
        return base

    def _apply(self, ctx: AgentContext, model: str, rep: CorrelationReport, base: AgentResult, result) -> None:
        by_id = {f.id: f for f in base.findings}
        chains: list[Chain] = base.data["chains"]
        for c in rep.chains:
            linked = [by_id[i] for i in dict.fromkeys(c.finding_ids)]
            chains.append(Chain(
                title=c.title, narrative=f"{c.narrative} (LLM-proposed chain; attack hypothesis, NOT confirmed.)",
                finding_ids=[f.id for f in linked], severity=_cap_severity(c.severity, linked),
            ))
            for f in linked:
                f.correlated_with = sorted(set(f.correlated_with) | ({x.id for x in linked} - {f.id}))
                f.attributes["priority"] = f.attributes.get("priority", 0) + 3
        escalated = 0
        for e in rep.escalate_for_validation:
            f = by_id[e.finding_id]
            if f.validation.state not in _ESCALATABLE:
                continue
            try:
                f.validation.transition(ValidationState.VALIDATION_REQUIRED, Actor.CORRELATION, f"Correlation agent ({model}): {e.reason}")
                escalated += 1
            except ValidationError_:
                continue
        for n in rep.priority_notes:
            by_id[n.finding_id].attributes["correlation_note"] = n.rationale
        for s in rep.suspected_false_positives:
            by_id[s.finding_id].attributes["false_positive_suspicion"] = s.reasoning
        base.findings.sort(key=lambda f: -f.attributes.get("priority", 0))

        run = base.run
        run.tasks.append(AgentTask(
            name=f"LLM correlation ({model})",
            detail=f"{result.steps} steps; {len(rep.chains)} chain(s), {escalated} escalation(s), "
                   f"{len(rep.suspected_false_positives)} suspected false positive(s)",
        ))
        run.tools_used += [*result.tools_used, f"LLM:{model}"]
        run.notes += result.notes
        if rep.summary:
            run.notes.append(f"Correlation summary: {rep.summary[:400]}")
        if rep.suspected_false_positives:
            run.notes.append(f"{len(rep.suspected_false_positives)} finding(s) flagged as possible false positives for human review (state unchanged).")
        if result.proposals:
            base.data["validation_proposals"] = [p.model_dump(mode="json") for p in result.proposals]
