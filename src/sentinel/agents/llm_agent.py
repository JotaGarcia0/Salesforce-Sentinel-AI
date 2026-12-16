"""LLM-reasoning agents (Option A, LLM-first).

``LLMAgent`` replaces a rule agent with a ReAct loop (``AgentRuntime``): Claude decides which tools to call and judges
authorization; the tools are the deterministic parsers/analyzers; the output is a structured, evidence-verified report.

Safety net: if the LLM cannot be used (no key, audit not consented, agent disabled, budget exhausted, provider error
before any finding) the agent falls back to the deterministic rule engine and says so in the run notes. The rule
engine is also exposed to the LLM as ``heuristic_candidates`` (leads, not verdicts).
"""

from __future__ import annotations

from datetime import UTC, datetime

from sentinel.agents.ai_specs import SPECS, AgentSpec
from sentinel.agents.base import AgentContext, AgentResult, finish_run, skipped, start_run
from sentinel.agents.baseline import baseline_result, rule_agent
from sentinel.core.logging import get_logger
from sentinel.domain.enums import AgentId
from sentinel.domain.models import AgentTask, Finding
from sentinel.llm.agent_config import AgentLLMConfig, resolve_agent_config
from sentinel.runtime.agent_runtime import AgentRuntime, RuntimeResult
from sentinel.runtime.convert import proposed_to_finding
from sentinel.runtime.tools import ToolContext
from sentinel.runtime.toolset import build_default_registry

log = get_logger("sentinel.llm_agent")
_REGISTRY = build_default_registry()


def llm_unavailable_reason(ctx: AgentContext, cfg: AgentLLMConfig) -> str | None:
    if not ctx.audit.llm_enabled:
        return "LLM reasoning was not enabled for this audit"
    if ctx.gateway is None or not ctx.gateway.available:
        return "no LLM provider configured (set SENTINEL_ANTHROPIC_API_KEY)"
    if not cfg.enabled:
        return "agent disabled in configuration"
    return None


def build_task(spec: AgentSpec, ctx: AgentContext) -> str:
    art = ctx.artifacts
    avail = []
    if art.hars:
        avail.append(f"HAR traffic ({len(art.hars)} file(s))")
    if art.apex_classes:
        avail.append(f"Apex source ({len(art.apex_classes)} classes)")
    if art.lwc_components:
        avail.append(f"LWC source ({len(art.lwc_components)} components)")
    if art.sitemap:
        avail.append(f"site map ({len(art.sitemap.pages)} pages)")
    return (
        f"{spec.task}\n\nAudit mode: {ctx.audit.mode.value}. Available artifacts: {', '.join(avail) or 'none'}.\n"
        "Start with audit_get_context. Finish by calling submit_report."
    )


class LLMAgent:
    def __init__(self, spec: AgentSpec):
        self.spec = spec
        self.id: AgentId = spec.id
        self._rules = rule_agent(spec.id)

    def applicable(self, ctx: AgentContext) -> tuple[bool, str]:
        return self._rules.applicable(ctx)

    # -------------------------------------------------------------- fallback
    def _fallback(self, ctx: AgentContext, why: str) -> AgentResult:
        log.info("llm_agent_fallback", agent=self.id.value, reason=why)
        res = baseline_result(ctx, self.id)
        if res.run is not None:
            res.run.notes.append(f"LLM reasoning not used ({why}); the deterministic rule engine produced these findings.")
        return res

    # -------------------------------------------------------------- run
    def run(self, ctx: AgentContext) -> AgentResult:
        ok, reason = self.applicable(ctx)
        if not ok:
            return skipped(self.id, reason)
        cfg = resolve_agent_config(self.id, ctx.settings)
        why = llm_unavailable_reason(ctx, cfg)
        if why:
            return self._fallback(ctx, why)
        assert ctx.gateway is not None

        skills = tuple(cfg.skills) if cfg.skills is not None else self.spec.skills
        runtime = AgentRuntime(
            ctx.gateway, _REGISTRY, self.id, cfg, role_prompt=self.spec.role_prompt, skills=skills, tool_names=set(self.spec.tools),
        )
        tc = ToolContext(ctx=ctx, agent=self.id, evidence=ctx.evidence, memory=ctx.memory)
        try:
            result = runtime.run(build_task(self.spec, ctx), tc)
        except Exception as exc:  # never let an agent bug abort the audit; the rules still run
            log.error("llm_agent_crashed", agent=self.id.value, error=str(exc))
            return self._fallback(ctx, f"reasoning loop failed: {type(exc).__name__}")

        if not result.findings and not result.completed:
            return self._fallback(ctx, f"LLM run ended without a report ({result.status})")
        return self._to_result(ctx, cfg, result)

    def _to_result(self, ctx: AgentContext, cfg: AgentLLMConfig, result: RuntimeResult) -> AgentResult:
        run = start_run(self.id)
        findings: list[Finding] = []
        for i, pf in enumerate(result.findings, 1):
            findings.append(
                proposed_to_finding(pf, ctx.evidence, agent=self.id, mode=ctx.audit.mode, rule_id=f"{self.spec.rule_prefix}-{i:03d}", model=cfg.model)
            )
        report = result.report
        usage = ctx.gateway.ledger.summary()["by_agent"].get(self.id.value, {}) if ctx.gateway else {}
        run.tasks.append(AgentTask(
            name=f"LLM reasoning ({cfg.model})",
            detail=f"{result.steps} steps, {result.tool_calls} tool calls, {usage.get('calls', 0)} LLM calls, status={result.status}",
        ))
        run.tasks.append(AgentTask(name="evidence verification", detail=f"{len(findings)} finding(s) accepted, {len(result.rejected)} rejected for unverifiable evidence"))
        run.tools_used = [*result.tools_used, f"LLM:{cfg.model}"]
        run.notes += result.notes
        if report is not None and report.summary:
            run.notes.append(f"Agent summary: {report.summary[:400]}")
        if report is not None and report.open_questions:
            run.notes.append(f"{len(report.open_questions)} open question(s) need more artifacts or a validation (see report insights).")
        if not ctx.audit.inputs.actor.account_ids and not ctx.audit.inputs.actor.other_tenant_markers:
            run.notes.append("No actor context (account Ids / foreign-tenant markers): authorization judgments rely on field semantics only.")
        if not result.completed:
            run.notes.append(f"LLM run stopped early ({result.status}); only findings verified before stopping are included.")

        data: dict = {}
        try:  # regression baseline: always computed (cheap, deterministic) so dropped rule candidates stay visible to the reviewer
            cached = baseline_result(ctx, self.id)
        except Exception as exc:  # pragma: no cover - the baseline must never break an LLM run
            cached = None
            log.error("baseline_failed", agent=self.id.value, error=str(exc))
        if cached is not None:
            data.update(cached.data)  # deterministic inventories (e.g. response summary) stay available to the report
            missed = [f for f in cached.findings if not _covered(f, findings)]
            if missed:
                run.notes.append(
                    f"{len(missed)} deterministic candidate(s) were not reported by the LLM agent (reviewed and discarded, or not examined): "
                    + "; ".join(f"{f.rule_id} {f.title[:60]}" for f in missed[:5])
                )
                data["baseline_not_reported"] = [{"rule_id": f.rule_id, "title": f.title, "method": f.affected_method, "asset": f.affected_asset} for f in missed]
        if report is not None:
            data["ai_summary"] = report.summary
            data["judged_not_vulnerable"] = [n.model_dump(mode="json") for n in report.judged_not_vulnerable]
            data["open_questions"] = list(report.open_questions)
        if result.proposals:
            data["validation_proposals"] = [p.model_dump(mode="json") for p in result.proposals]
            run.notes.append(f"{len(result.proposals)} validation proposal(s) await human approval (nothing was executed).")
        run.ended_at = datetime.now(UTC)
        return AgentResult(findings=findings, run=finish_run(run, findings), data=data)


def _covered(candidate: Finding, findings: list[Finding]) -> bool:
    return any(
        (candidate.affected_method and f.affected_method == candidate.affected_method) or f.affected_asset == candidate.affected_asset
        for f in findings
    )


def llm_agent_for(agent: AgentId) -> LLMAgent:
    return LLMAgent(SPECS[agent])
