"""Experience Cloud posture analyzer (Phase 2): passive checks of the catalogue on the captured traffic.

Deterministic on purpose (header/cookie/CSP facts, not judgement calls), so it always runs, with or without an LLM,
and its observations feed the coverage matrix. It never sends requests.
"""

from __future__ import annotations

from sentinel.agents.base import AgentContext, AgentResult, finish_run, skipped, start_run
from sentinel.analyzers.posture import analyze_posture
from sentinel.domain.enums import AgentId
from sentinel.domain.models import AgentTask


class PostureAgent:
    id = AgentId.POSTURE

    def applicable(self, ctx: AgentContext) -> tuple[bool, str]:
        if ctx.artifacts.hars:
            return True, "HAR traffic available"
        return False, "needs captured traffic (HAR) to evaluate the passive Experience Cloud checks"

    def run(self, ctx: AgentContext) -> AgentResult:
        ok, reason = self.applicable(ctx)
        if not ok:
            return skipped(self.id, reason)
        run = start_run(self.id)
        findings = []
        observations = []
        facts: dict[str, dict] = {}
        for cap in ctx.artifacts.hars:
            res = analyze_posture(cap, ctx.audit.inputs.actor.identity)
            findings += res.findings
            observations += res.observations
            facts[cap.source] = res.facts
            run.notes += res.notes
            run.tasks.append(
                AgentTask(name=f"passive posture checks on {cap.source}", detail=f"{len(res.observations)} checks evaluated, {len(res.findings)} findings")
            )
        run.tools_used.append("sentinel.analyzers.posture (CSP, framing, transport, cookies, scripts, login, Apex inventory)")
        data = {"posture": [o.model_dump(mode="json") for o in observations], "facts": facts}
        return AgentResult(findings=findings, run=finish_run(run, findings), data=data)
