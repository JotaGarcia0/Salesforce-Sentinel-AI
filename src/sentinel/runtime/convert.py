"""ProposedFinding (LLM output, evidence verified) -> domain Finding. The LLM can never produce CONFIRMED."""

from __future__ import annotations

from sentinel.domain.enums import AgentId, AuditMode, ValidationState
from sentinel.domain.factory import FindingKind, new_finding
from sentinel.domain.models import Finding
from sentinel.runtime.evidence import EvidenceLedger
from sentinel.runtime.models import ProposedFinding

_KIND = {
    "vulnerability": FindingKind.VULNERABILITY,
    "insecure_config": FindingKind.INSECURE_CONFIG,
    "hardening": FindingKind.HARDENING,
    "insufficient_info": FindingKind.INSUFFICIENT_INFO,
}


def proposed_to_finding(
    pf: ProposedFinding, ledger: EvidenceLedger, *, agent: AgentId, mode: AuditMode, rule_id: str, model: str,
) -> Finding:
    evidence, missing = ledger.resolve(pf.evidence_ids)
    if missing:  # defence in depth: the runtime already filters these out
        raise ValueError(f"unresolved evidence ids {missing}")
    state = ValidationState(pf.state)
    if state == ValidationState.CONFIRMED:  # pragma: no cover - unreachable by schema, kept as a hard invariant
        raise ValueError("LLM output cannot be CONFIRMED")
    return new_finding(
        rule_id=rule_id,
        title=pf.title,
        description=pf.description,
        category=pf.category,
        mode=mode,
        kind=_KIND[pf.kind],
        state=state,
        state_reason=f"Proposed by {agent.value} through LLM reasoning ({model}); not confirmed. Confidence: {pf.confidence}.",
        asset=pf.affected_asset,
        method=pf.affected_method,
        severity=pf.severity,
        impact=pf.business_impact,
        recommendation=pf.recommendation,
        remediation=pf.remediation,
        produced_by=agent,
        evidence=evidence,
        likelihood=pf.likelihood,
        limitations=[*pf.limitations, "Produced by LLM reasoning over tool-extracted evidence; requires human review/validation."],
        tags=[*pf.tags, "ai-reasoned"],
        attributes={"authorization_reasoning": pf.authorization_reasoning, "confidence": pf.confidence, "reasoning_model": model},
    )
