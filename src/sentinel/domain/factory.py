"""Helper to build findings consistently (bucket and initial validation state)."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from sentinel.domain.enums import (
    Actor,
    AgentId,
    AuditMode,
    Category,
    Likelihood,
    ReportBucket,
    Severity,
    ValidationState,
)
from sentinel.domain.models import CvssInfo, DocRef, EvidenceRef, Finding, ValidationRecord


class FindingKind(StrEnum):
    VULNERABILITY = "vulnerability"  # not confirmed -> bucket B
    INSECURE_CONFIG = "insecure_config"  # bucket C
    HARDENING = "hardening"  # bucket D
    INSUFFICIENT_INFO = "insufficient_info"  # bucket E


_BUCKETS = {
    FindingKind.VULNERABILITY: ReportBucket.POTENTIAL_VULNERABILITY,
    FindingKind.INSECURE_CONFIG: ReportBucket.INSECURE_CONFIGURATION,
    FindingKind.HARDENING: ReportBucket.HARDENING,
    FindingKind.INSUFFICIENT_INFO: ReportBucket.INSUFFICIENT_INFORMATION,
}


def new_finding(
    *,
    rule_id: str,
    title: str,
    description: str,
    category: Category,
    mode: AuditMode,
    kind: FindingKind,
    state: ValidationState,
    state_reason: str,
    asset: str,
    method: str | None,
    severity: Severity,
    impact: str,
    recommendation: str,
    remediation: str,
    produced_by: AgentId,
    evidence: list[EvidenceRef] | None = None,
    references: list[DocRef] | None = None,
    likelihood: Likelihood = Likelihood.UNKNOWN,
    limitations: list[str] | None = None,
    tags: list[str] | None = None,
    attributes: dict[str, Any] | None = None,
    cvss: CvssInfo | None = None,
) -> Finding:
    """Analyzers can only create findings in analyzer states (never CONFIRMED)."""
    return Finding(
        rule_id=rule_id,
        title=title,
        description=description,
        category=category,
        audit_mode=mode,
        bucket=_BUCKETS[kind],
        affected_asset=asset,
        affected_method=method,
        severity=severity,
        business_impact=impact,
        exploit_likelihood=likelihood,
        evidence=evidence or [],
        references=references or [],
        validation=ValidationRecord.initial(state, state_reason, Actor.ANALYZER),
        recommendation=recommendation,
        remediation=remediation,
        limitations=limitations or [],
        produced_by=produced_by,
        tags=tags or [],
        attributes=attributes or {},
        cvss=cvss,
    )
