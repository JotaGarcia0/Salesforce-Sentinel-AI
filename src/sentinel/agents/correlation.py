"""AGENT 08 - Risk Correlation (basic): de-duplication, cross-source links, attack chains, prioritisation.

Principles:
* Correlation can *raise attention* (POTENTIAL -> VALIDATION_REQUIRED) but can never confirm or dismiss a finding.
* Chains are factual combinations of findings that touch the same method/component; no new facts are invented.
"""

from __future__ import annotations

from collections import defaultdict

from sentinel.agents.base import AgentContext, AgentResult, finish_run, start_run
from sentinel.domain.enums import Actor, AgentId, Likelihood, Severity, ValidationState
from sentinel.domain.models import AgentTask, Chain, Finding, ValidationError_

_STATE_WEIGHT = {
    ValidationState.CONFIRMED: 5,
    ValidationState.VALIDATION_REQUIRED: 3,
    ValidationState.POTENTIAL: 2,
    ValidationState.DETECTED: 2,
}
_LIKELIHOOD_WEIGHT = {Likelihood.HIGH: 3, Likelihood.MEDIUM: 2, Likelihood.LOW: 1, Likelihood.UNKNOWN: 1}


def dedupe(findings: list[Finding]) -> tuple[list[Finding], int]:
    by_fp: dict[str, Finding] = {}
    dropped = 0
    for f in findings:
        fp = f.fingerprint
        if fp in by_fp:
            keep = by_fp[fp]
            known = {e.digest for e in keep.evidence}
            keep.evidence = [*keep.evidence, *[e for e in f.evidence if e.digest not in known]]
            dropped += 1
        else:
            by_fp[fp] = f
    return list(by_fp.values()), dropped


def _method_key(f: Finding) -> str | None:
    return f.affected_method if f.affected_method and "." in f.affected_method and "/" not in f.affected_method else None


def priority(f: Finding, bonus: int = 0) -> int:
    return f.severity.rank * 10 + _LIKELIHOOD_WEIGHT[f.exploit_likelihood] * 2 + _STATE_WEIGHT.get(f.validation.state, 1) + bonus


_EXPOSURE = {"LWC-RESP-002", "LWC-RESP-004", "AURA-EXPOSE-001"}
_AUTHZ = {"AURA-BOLA-001", "TRUST-001"}
_BIZ = {"AURA-BIZ-001", "TRUST-002", "TRUST-003"}


def correlate(findings: list[Finding]) -> tuple[list[Finding], list[Chain], int]:
    findings, dropped = dedupe(findings)
    by_method: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        k = _method_key(f)
        if k:
            by_method[k].append(f)

    chains: list[Chain] = []
    bonus: dict[str, int] = defaultdict(int)
    for method, group in by_method.items():
        if len(group) < 2:
            continue
        ids = [f.id for f in group]
        for f in group:
            f.correlated_with = sorted(set(f.correlated_with) | (set(ids) - {f.id}))

        rules = {f.rule_id for f in group}
        authz = [f for f in group if f.rule_id in _AUTHZ]
        expo = [f for f in group if f.rule_id in _EXPOSURE]
        biz = [f for f in group if f.rule_id in _BIZ]

        # runtime (HAR) evidence corroborating static (code) evidence for the same method
        if {"LWC-RESP-002", "AURA-EXPOSE-001"} <= rules:
            for f in expo:
                f.attributes["corroborated"] = "static code analysis and observed HTTP response agree on exposed fields"
                bonus[f.id] += 2

        if authz and expo:
            sev = max((f.severity for f in authz + expo), key=lambda s: s.rank)
            writes = any(f.attributes.get("has_write") for f in authz)
            if writes and sev.rank < Severity.CRITICAL.rank:
                sev = Severity.CRITICAL if any(f.severity == Severity.CRITICAL for f in authz) else sev
            chains.append(
                Chain(
                    title=f"{method}: client-controlled identifier + over-sized response",
                    narrative=(
                        f"{method} accepts an identifier from the browser without verified ownership "
                        f"({', '.join(sorted(f.rule_id for f in authz))}) and its response carries sensitive/unused data "
                        f"({', '.join(sorted(f.rule_id for f in expo))}). If the identifier can be altered to reach another user's record, "
                        "the response would deliver the full sensitive payload, not only what the UI shows. "
                        "This is an attack hypothesis built from the linked findings; it is NOT confirmed."
                    ),
                    finding_ids=[f.id for f in authz + expo],
                    severity=sev,
                )
            )
            for f in authz + expo:
                bonus[f.id] += 5
                if f.validation.state == ValidationState.POTENTIAL:
                    try:
                        f.validation.transition(
                            ValidationState.VALIDATION_REQUIRED, Actor.CORRELATION,
                            f"Correlated with {len(group) - 1} related finding(s) on {method}; prioritised for controlled validation",
                        )
                    except ValidationError_:
                        pass
        if biz and len({f.rule_id for f in biz}) >= 2:
            chains.append(
                Chain(
                    title=f"{method}: business values trusted from the client",
                    narrative=(
                        f"Client-side computed values reach persistence in {method} ({', '.join(sorted(f.rule_id for f in biz))}): "
                        "both the browser logic and the Apex code were found without server-side recalculation/validation."
                    ),
                    finding_ids=[f.id for f in biz],
                    severity=max((f.severity for f in biz), key=lambda s: s.rank),
                )
            )
            for f in biz:
                bonus[f.id] += 4

    for f in findings:
        f.attributes["priority"] = priority(f, bonus.get(f.id, 0))
    findings.sort(key=lambda f: -f.attributes["priority"])
    return findings, chains, dropped


class CorrelationAgent:
    id = AgentId.RISK_CORRELATION

    def correlate(self, ctx: AgentContext | None, findings: list[Finding]) -> AgentResult:
        run = start_run(self.id)
        out, chains, dropped = correlate(findings)
        run.tasks.append(AgentTask(name="de-duplicate findings", detail=f"{dropped} duplicate(s) merged"))
        run.tasks.append(AgentTask(name="correlate by method / component", detail=f"{len(chains)} chain(s) identified"))
        run.tasks.append(AgentTask(name="prioritise", detail="priority = severity x likelihood x validation state + chain bonus"))
        run.notes.append("Correlation never confirms or dismisses findings; only the validation engine/human can.")
        return AgentResult(findings=out, run=finish_run(run, out), data={"chains": chains})
