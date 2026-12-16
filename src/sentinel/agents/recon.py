"""AGENT 01 - Reconnaissance (passive on HAR; optional guarded active fetch of the target URL)."""

from __future__ import annotations

from sentinel.adapters.http.guarded_client import GuardedHttpClient
from sentinel.agents.base import AgentContext, AgentResult, finish_run, skipped, start_run
from sentinel.analyzers.har import HarCapture, parse_har
from sentinel.analyzers.recon import recon_capture
from sentinel.domain.enums import AgentId, RunStatus
from sentinel.domain.models import AgentTask
from sentinel.validation.scope import ScopeViolation


class ReconAgent:
    id = AgentId.RECONNAISSANCE

    def applicable(self, ctx: AgentContext) -> tuple[bool, str]:
        if ctx.artifacts.hars or ctx.audit.inputs.target_url:
            return True, "HAR traffic or target URL available"
        return False, "no HAR and no target URL"

    def run(self, ctx: AgentContext) -> AgentResult:
        ok, reason = self.applicable(ctx)
        if not ok:
            return skipped(self.id, reason)
        run = start_run(self.id)
        findings = []
        data: dict = {"recon": []}
        captures: list[HarCapture] = list(ctx.artifacts.hars)

        # Optional active step: one guarded GET of the target URL (requires scope + human approval)
        url = ctx.audit.inputs.target_url
        if url and ctx.audit.scope.active_testing_enabled:
            try:
                with GuardedHttpClient(
                    ctx.audit.scope, ctx.oplog, global_allowlist=ctx.settings.allowed_domains,
                    transport=ctx.http_transport, actor=self.id.value,
                ) as client:
                    resp = client.get(url)
                har = {
                    "log": {"entries": [{
                        "request": {"method": "GET", "url": url, "headers": []},
                        "response": {
                            "status": resp.status_code,
                            "headers": [{"name": k, "value": v} for k, v in resp.headers.multi_items()],
                            "content": {"mimeType": resp.headers.get("content-type", ""), "text": resp.text[:200_000]},
                        },
                    }]}
                }
                captures.append(parse_har(har, source=f"live:{url}"))
                run.tasks.append(AgentTask(name="active GET of target URL", detail=f"status {resp.status_code}"))
                run.tools_used.append("GuardedHttpClient(httpx)")
            except ScopeViolation as exc:
                run.tasks.append(AgentTask(name="active GET of target URL", status=RunStatus.SKIPPED, detail=str(exc)))
                run.notes.append(f"Active step blocked by scope guard: {exc}")
        elif url:
            run.notes.append("Target URL provided but active testing is disabled (passive mode): URL not contacted.")

        for cap in captures:
            summary, f = recon_capture(cap)
            findings.extend(f)
            data["recon"].append({"source": cap.source, "technologies": summary.technologies, "hosts": summary.hosts, "endpoints": summary.endpoints, "apex_methods": summary.apex_methods})
            run.tasks.append(AgentTask(name=f"passive analysis of {cap.source}", detail=f"{len(cap.entries)} entries, {len(summary.technologies)} technologies, {len(f)} findings"))
        run.tools_used.append("HAR parser (sentinel.analyzers.har)")
        return AgentResult(findings=findings, run=finish_run(run, findings), data=data)
