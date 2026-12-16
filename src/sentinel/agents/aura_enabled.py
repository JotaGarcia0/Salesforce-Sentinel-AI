"""AGENT 03 - AuraEnabled Security (priority agent).

* With Apex source (WHITE_BOX / COMBINED): full static analysis + correlation with browser calls from the HAR.
* HAR only (BLACK_BOX): inventory of invoked Apex methods and *client-controlled identifiers* that are
  candidates for manipulation tests (Phase 3 validation).
"""

from __future__ import annotations

from sentinel.agents.base import AgentContext, AgentResult, finish_run, skipped, start_run
from sentinel.analyzers.apex.aura_rules import AuraEnabledAnalyzer
from sentinel.analyzers.har.models import ApexCall
from sentinel.analyzers.sensitivity import looks_like_sf_id
from sentinel.core.redaction import mask_value
from sentinel.domain import references as refs
from sentinel.domain.enums import AgentId, AuditMode, Category, EvidenceKind, Severity, ValidationState
from sentinel.domain.factory import FindingKind, new_finding
from sentinel.domain.models import AgentTask, EvidenceRef


class AuraEnabledAgent:
    id = AgentId.AURA_ENABLED

    def applicable(self, ctx: AgentContext) -> tuple[bool, str]:
        if ctx.artifacts.apex_classes or any(c for cap in ctx.artifacts.hars for c in cap.apex_calls()):
            return True, "Apex source and/or observed Apex calls available"
        return False, "needs Apex source (white box) or a HAR with Apex calls (black box)"

    def run(self, ctx: AgentContext) -> AgentResult:
        ok, reason = self.applicable(ctx)
        if not ok:
            return skipped(self.id, reason)
        run = start_run(self.id)
        findings = []
        observed: dict[str, list[tuple[str, ApexCall]]] = {}
        for cap in ctx.artifacts.hars:
            for call in cap.apex_calls():
                observed.setdefault(call.qualified_name, []).append((cap.source, call))
        run.tasks.append(AgentTask(name="inventory of Apex calls observed in HAR", detail=f"{len(observed)} distinct methods"))

        analyzer = None
        if ctx.artifacts.apex_classes:
            analyzer = AuraEnabledAnalyzer(ctx.artifacts.apex_index, observed)
            aura = [m for c in ctx.artifacts.apex_classes for m in c.methods if m.aura_enabled]
            f = analyzer.analyze()
            findings.extend(f)
            run.tasks.append(AgentTask(name="static analysis of @AuraEnabled methods", detail=f"{len(aura)} methods, {len(f)} findings"))
            run.tools_used.append("Apex parser (tree-sitter apex grammar)")
            missing = [n for n in observed if ctx.artifacts.apex_index.find(*n.split(".", 1)) is None]
            if missing:
                run.notes.append("Apex methods seen in traffic but without source supplied: " + ", ".join(sorted(missing)))
        else:
            findings.extend(self._blackbox_candidates(observed))
            run.tasks.append(AgentTask(name="black-box candidate extraction", detail=f"{len(findings)} identifier-bearing methods"))
            run.notes.append("No Apex source: server-side authorization cannot be assessed, only test candidates are produced.")
        run.tools_used.append("HAR parser")
        data = {"facts": {k: {"queries": len(v.queries), "dml": len(v.dml), "tainted": sorted(v.tainted)} for k, v in (analyzer.facts.items() if analyzer else [])}}
        return AgentResult(findings=findings, run=finish_run(run, findings), data=data)

    @staticmethod
    def _blackbox_candidates(observed: dict[str, list[tuple[str, ApexCall]]]):
        out = []
        for name, calls in sorted(observed.items()):
            id_params: dict[str, str] = {}
            for _src, c in calls:
                for k, v in c.params.items():
                    t = looks_like_sf_id(v)
                    if t:
                        id_params[k] = t
            if not id_params:
                continue
            src, first = calls[0]
            out.append(
                new_finding(
                    rule_id="AURA-BB-001",
                    title=f"{name}: accepts record Id(s) from the client - candidate for authorization testing",
                    description=(
                        f"The browser calls {name} sending record identifiers ({', '.join(f'{k}→{t}' for k, t in id_params.items())}). "
                        "Without server-side source it is unknown whether the server verifies that the caller may access them."
                    ),
                    category=Category.IDOR_BOLA,
                    mode=AuditMode.BLACK_BOX,
                    kind=FindingKind.INSUFFICIENT_INFO,
                    state=ValidationState.VALIDATION_REQUIRED,
                    state_reason="Client-controlled identifier observed; authorization behaviour must be tested with USER_A/USER_B",
                    asset=first.classname,
                    method=name,
                    severity=Severity.INFO,
                    impact="If the server does not verify ownership, changing the Id would expose other users' records.",
                    recommendation="Run a controlled IDOR/BOLA test with two synthetic users (validation engine, Phase 3) or review the Apex source.",
                    remediation="Server must authorise every record Id received from the client.",
                    evidence=[
                        EvidenceRef(
                            kind=EvidenceKind.HTTP,
                            description="Request parameters: " + ", ".join(f"{k}={mask_value(first.params.get(k))}" for k in id_params),
                            source=src,
                            entry_index=first.entry_index,
                            request_summary=f"Apex {name}",
                            json_path="$.params",
                        )
                    ],
                    references=[refs.OWASP_API1_BOLA],
                    limitations=["Hypothesis only: nothing has been tested."],
                    produced_by=AgentId.AURA_ENABLED,
                    tags=["black-box", "idor-candidate"],
                    attributes={"id_params": id_params},
                )
            )
        return out
