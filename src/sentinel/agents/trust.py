"""Client-to-Server Trust analysis node (runs after the Aura agent; needs LWC + Apex source)."""

from __future__ import annotations

from sentinel.agents.base import AgentContext, AgentResult, finish_run, skipped, start_run
from sentinel.analyzers.trust import ClientServerTrustAnalyzer
from sentinel.domain.enums import AgentId
from sentinel.domain.models import AgentTask


class TrustAgent:
    id = AgentId.TRUST

    def applicable(self, ctx: AgentContext) -> tuple[bool, str]:
        if ctx.artifacts.apex_classes and ctx.artifacts.lwc_components:
            return True, "LWC and Apex source available"
        return False, "needs both LWC and Apex source to compare client and server validations"

    def run(self, ctx: AgentContext) -> AgentResult:
        ok, reason = self.applicable(ctx)
        if not ok:
            return skipped(self.id, reason)
        run = start_run(self.id)
        findings = ClientServerTrustAnalyzer(ctx.artifacts.apex_index, ctx.artifacts.lwc_components).analyze()
        sites = sum(len(c.call_sites) for c in ctx.artifacts.lwc_components)
        run.tasks.append(AgentTask(name="compare LWC checks with Apex validations", detail=f"{sites} Apex call sites, {len(findings)} findings"))
        run.tools_used += ["LWC source parser", "Apex parser"]
        return AgentResult(findings=findings, run=finish_run(run, findings))
