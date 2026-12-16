"""AGENT 02 - LWC Response Security (priority agent)."""

from __future__ import annotations

from sentinel.agents.base import AgentContext, AgentResult, finish_run, skipped, start_run
from sentinel.analyzers.har.search import HarSearch
from sentinel.analyzers.lwc_response import LwcResponseAnalyzer
from sentinel.domain.enums import AgentId
from sentinel.domain.models import AgentTask


class LwcResponseAgent:
    id = AgentId.LWC_RESPONSE

    def applicable(self, ctx: AgentContext) -> tuple[bool, str]:
        if not ctx.artifacts.hars:
            return False, "needs at least one HAR file (server responses are the subject of this agent)"
        return True, "HAR available"

    def run(self, ctx: AgentContext) -> AgentResult:
        ok, reason = self.applicable(ctx)
        if not ok:
            return skipped(self.id, reason)
        run = start_run(self.id)
        analyzer = LwcResponseAnalyzer(ctx.audit.inputs.actor, ctx.artifacts.lwc_components)
        findings = []
        summary: list[dict] = []
        for cap in ctx.artifacts.hars:
            f, inventories = analyzer.analyze_capture(cap)
            findings.extend(f)
            summary.extend(analyzer.summarize(inventories))
            n_calls = len(cap.apex_calls())
            sens = len(HarSearch(cap).sensitive())
            run.tasks.append(AgentTask(name=f"analyse {cap.source}", detail=f"{len(cap.entries)} entries, {n_calls} Apex calls, {sens} sensitive-looking values, {len(f)} findings"))
        if not ctx.artifacts.lwc_components:
            run.notes.append("No LWC source supplied: returned-vs-used comparison is limited; sensitive fields are reported as VALIDATION_REQUIRED.")
        if not ctx.audit.inputs.actor.account_ids and not ctx.audit.inputs.actor.other_tenant_markers:
            run.notes.append("No actor context (account Ids / foreign-tenant markers): cross-tenant exposure cannot be assessed.")
        run.tools_used += ["HAR parser", "Sensitivity detector", "LWC source parser"]
        return AgentResult(findings=findings, run=finish_run(run, findings), data={"response_summary": summary})
