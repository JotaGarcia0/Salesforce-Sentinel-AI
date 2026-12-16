"""AGENT 00 - Orchestrator: LangGraph workflow.

    START -> plan -> [recon | lwc_response | aura_enabled | posture] (parallel) -> trust -> correlate -> finalize -> END

Every node always runs and decides for itself whether it is applicable (a SKIPPED run with the reason is
recorded otherwise), so the execution view and the report show exactly what was and was not analysed.
"""

from __future__ import annotations

import operator
from datetime import UTC, datetime
from typing import Annotated, Any, TypedDict

from langgraph.graph import END, START, StateGraph

from sentinel.agents.base import Agent, AgentContext
from sentinel.agents.posture import PostureAgent
from sentinel.agents.registry import build_agents
from sentinel.core.logging import get_logger
from sentinel.coverage import coverage_for_report
from sentinel.domain.enums import AgentId, AuditMode, AuditStatus, RunStatus
from sentinel.domain.models import (
    AgentRun,
    AgentTask,
    Chain,
    Finding,
    Report,
    audit_status_from_runs,
)
from sentinel.llm.gateway import LLMGateway

log = get_logger("sentinel.orchestrator")

BASE_LIMITATIONS = [
    "Findings marked DETECTED/POTENTIAL/VALIDATION_REQUIRED come from analysis only; nothing is CONFIRMED without a controlled validation run approved by a human (see 'sentinel validate' and the validation plans).",
    "Static analysis is heuristic (Apex taint model up to 3 call levels; LWC name-based field usage). See docs/limitations.md.",
    "Salesforce org metadata (profiles, permission sets, sharing rules, OWD, flows) is not analysed in this version (future white-box phase).",
]


class AuditState(TypedDict, total=False):
    plan: list[dict[str, str]]
    findings: Annotated[list[Finding], operator.add]
    runs: Annotated[list[AgentRun], operator.add]
    notes: Annotated[list[str], operator.add]
    data: Annotated[list[dict[str, Any]], operator.add]
    chains: list[Chain]
    final_findings: list[Finding]
    final_runs: list[AgentRun]
    report: Report


def planner(ctx: AgentContext) -> list[dict[str, str]]:
    """Deterministic agent selection from mode + available artifacts (explainable, testable)."""
    a, mode = ctx.artifacts, ctx.audit.mode
    plan: list[dict[str, str]] = []

    def add(agent: AgentId, selected: bool, why: str) -> None:
        plan.append({"agent": agent.value, "selected": "yes" if selected else "no", "reason": why})

    add(AgentId.RECONNAISSANCE, bool(a.hars or ctx.audit.inputs.target_url), "HAR / target URL")
    add(AgentId.LWC_RESPONSE, bool(a.hars), "HAR responses" if a.hars else "no HAR supplied")
    has_apex = bool(a.apex_classes) and mode != AuditMode.BLACK_BOX
    obs_calls = any(cap.apex_calls() for cap in a.hars)
    add(AgentId.AURA_ENABLED, has_apex or obs_calls, "Apex source" if has_apex else ("observed Apex calls (black-box candidates)" if obs_calls else "no Apex source or observed calls"))
    add(AgentId.POSTURE, bool(a.hars), "HAR traffic (passive Experience Cloud checks)" if a.hars else "no HAR supplied")
    add(AgentId.TRUST, has_apex and bool(a.lwc_components), "LWC + Apex source" if has_apex and a.lwc_components else "needs both LWC and Apex source")
    add(AgentId.RISK_CORRELATION, True, "always")
    for future in (AgentId.CONFIGURATION, AgentId.API_SECURITY, AgentId.BUSINESS_LOGIC, AgentId.APEX_CODE, AgentId.EXPLOIT_VALIDATION):
        add(future, False, "not implemented in this phase")
    return plan


def build_graph(ctx: AgentContext):
    agents = build_agents(ctx)
    recon, lwc, aura, trust = agents.recon, agents.lwc, agents.aura, agents.trust

    def plan_node(_state: AuditState) -> AuditState:
        plan = planner(ctx)
        log.info("plan", agents=[p["agent"] for p in plan if p["selected"] == "yes"])
        return {"plan": plan, "notes": list(ctx.artifacts.notes)}

    def agent_node(agent: Agent):
        def node(_state: AuditState) -> AuditState:
            try:
                res = agent.run(ctx)
            except Exception as exc:  # an agent failure must not abort the audit
                log.error("agent_failed", agent=agent.id.value, error=str(exc))
                run = AgentRun(agent=agent.id, status=RunStatus.FAILED, errors=[f"{type(exc).__name__}: {exc}"], ended_at=datetime.now(UTC))
                return {"runs": [run]}
            out: AuditState = {"findings": res.findings, "runs": [res.run] if res.run else []}
            if res.data:
                out["data"] = [{"agent": agent.id.value, **res.data}]
            return out

        return node

    def correlate_node(state: AuditState) -> AuditState:
        res = agents.correlation.correlate(ctx, list(state.get("findings", [])))
        out: AuditState = {"final_findings": res.findings, "final_runs": [res.run], "chains": res.data["chains"]}
        extra = {k: v for k, v in res.data.items() if k != "chains"}
        if extra:
            out["data"] = [{"agent": agents.correlation.id.value, **extra}]
        return out

    def finalize_node(state: AuditState) -> AuditState:
        ctx.audit.status = AuditStatus.COMPLETED
        runs = list(state.get("runs", [])) + list(state.get("final_runs", []))
        ctx.audit.status = audit_status_from_runs(runs)
        ctx.audit.completed_at = datetime.now(UTC)
        limitations = list(BASE_LIMITATIONS) + [n for n in state.get("notes", [])]
        if ctx.artifacts.sitemap:
            sm = ctx.artifacts.sitemap
            limitations += [f"Site map: {n}" for n in sm.notes] + [f"Site map: exploration stopped at {h}" for h in sm.limits_hit]
        for r in runs:
            if r.status == RunStatus.SKIPPED:
                limitations.append(f"{r.agent.value} skipped: {'; '.join(r.notes)}")
            limitations += [f"{r.agent.value}: {n}" for n in r.notes if r.status != RunStatus.SKIPPED]
        report = Report(
            audit=ctx.audit,
            findings=list(state.get("final_findings", [])),
            agent_runs=runs,
            chains=list(state.get("chains", [])),
            limitations=_unique(limitations),
            operation_log=ctx.oplog.entries,
            insights=list(state.get("data", [])),
            site_map=ctx.artifacts.sitemap.model_dump(mode="json") if ctx.artifacts.sitemap else None,
        )
        report.coverage = coverage_for_report(report).model_dump(mode="json")
        if ctx.gateway is not None and ctx.gateway.available:
            report.executive_summary = _llm_summary(ctx.gateway, report)
        if ctx.gateway is not None:
            report.llm_calls = ctx.gateway.ledger.records
            report.llm_usage = ctx.gateway.ledger.summary()
        return {"report": report}

    g = StateGraph(AuditState)
    g.add_node("plan", plan_node)
    g.add_node("recon", agent_node(recon))
    g.add_node("lwc_response", agent_node(lwc))
    g.add_node("aura_enabled", agent_node(aura))
    g.add_node("posture", agent_node(PostureAgent()))
    g.add_node("trust", agent_node(trust))
    g.add_node("correlate", correlate_node)
    g.add_node("finalize", finalize_node)
    g.add_edge(START, "plan")
    for n in ("recon", "lwc_response", "aura_enabled", "posture"):
        g.add_edge("plan", n)
    g.add_edge(["recon", "lwc_response", "aura_enabled", "posture"], "trust")
    g.add_edge("trust", "correlate")
    g.add_edge("correlate", "finalize")
    g.add_edge("finalize", END)
    return g.compile()


def run_audit(ctx: AgentContext) -> Report:
    ctx.audit.status = AuditStatus.RUNNING
    graph = build_graph(ctx)
    final = graph.invoke({"findings": [], "runs": [], "notes": [], "data": []})
    report: Report = final["report"]
    # attach the plan to the orchestrator "run" so the execution screen can show it
    orch = AgentRun(agent=AgentId.ORCHESTRATOR, status=RunStatus.COMPLETED, ended_at=datetime.now(UTC))
    for p in final.get("plan", []):
        orch.tasks.append(
            AgentTask(
                name=f"{'run' if p['selected'] == 'yes' else 'skip'} {p['agent']}",
                status=RunStatus.COMPLETED if p["selected"] == "yes" else RunStatus.SKIPPED,
                detail=p["reason"],
            )
        )
    orch.findings_count = len(report.findings)
    report.agent_runs.insert(0, orch)
    return report


def _unique(items: list[str]) -> list[str]:
    seen, out = set(), []
    for i in items:
        if i not in seen:
            seen.add(i)
            out.append(i)
    return out


def _llm_summary(gateway: LLMGateway, report: Report) -> str | None:
    """Optional, clearly labelled narrative. It only restates structured data; it creates no findings."""
    counts: dict[str, int] = {}
    for f in report.findings:
        counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
    top = [f"- [{f.severity.value}/{f.validation.state.value}] {f.title}" for f in report.findings[:10]]
    prompt = (
        "Write a 5-sentence executive summary for a Salesforce security audit report. Use ONLY the data below, "
        "do not add vulnerabilities, and state clearly that findings which are not CONFIRMED are unvalidated.\n\n"
        f"Severity counts: {counts}\nTop findings:\n" + "\n".join(top)
    )
    try:
        return gateway.complete_text(
            agent=AgentId.ORCHESTRATOR, purpose="executive_summary",
            system="You are a precise security report writer.", prompt=prompt, max_tokens=400,
        )
    except Exception as exc:  # the narrative is optional: never fail the audit because of it
        log.error("llm_summary_failed", error=str(exc))
        return None
