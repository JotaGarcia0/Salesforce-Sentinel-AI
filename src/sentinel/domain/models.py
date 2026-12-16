"""Normalised domain models shared by every agent, analyzer, adapter and report."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from sentinel.domain.enums import (
    Actor,
    AgentId,
    AuditMode,
    AuditStatus,
    Category,
    EvidenceKind,
    Likelihood,
    ReportBucket,
    RunStatus,
    Severity,
    ValidationState,
)
from sentinel.domain.ids import new_id


def utcnow() -> datetime:
    return datetime.now(UTC)


class SentinelModel(BaseModel):
    model_config = ConfigDict(validate_assignment=True, extra="forbid")


# --------------------------------------------------------------------------- evidence


class EvidenceRef(SentinelModel):
    """A pointer to concrete evidence. Excerpts are always redacted/masked."""

    id: str = Field(default_factory=lambda: new_id("EV"))
    kind: EvidenceKind
    description: str
    source: str = Field(description="HAR file name, source file path, metadata component, run id...")
    # HTTP evidence
    entry_index: int | None = None
    request_summary: str | None = None
    response_status: int | None = None
    json_path: str | None = None
    # Code evidence
    file: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    excerpt: str | None = None

    @property
    def digest(self) -> str:
        raw = f"{self.kind}|{self.source}|{self.entry_index}|{self.json_path}|{self.file}|{self.line_start}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]


class DocRef(SentinelModel):
    title: str
    url: str
    note: str | None = None


# --------------------------------------------------------------------------- validation


class Transition(SentinelModel):
    from_state: ValidationState | None
    to_state: ValidationState
    by: Actor
    reason: str
    evidence_ids: list[str] = Field(default_factory=list)
    at: datetime = Field(default_factory=utcnow)


class ValidationError_(ValueError):
    """Raised when a validation-state transition breaks the rules."""


_ANALYZER_STATES = {ValidationState.DETECTED, ValidationState.POTENTIAL, ValidationState.VALIDATION_REQUIRED}
_ALLOWED_BY_ACTOR: dict[Actor, set[ValidationState]] = {
    Actor.ANALYZER: _ANALYZER_STATES,
    Actor.CORRELATION: {ValidationState.POTENTIAL, ValidationState.VALIDATION_REQUIRED},
    Actor.EXPLOIT_VALIDATION_ENGINE: {
        ValidationState.CONFIRMED,
        ValidationState.NOT_REPRODUCIBLE,
        ValidationState.FALSE_POSITIVE,
        ValidationState.VALIDATION_REQUIRED,
    },
    Actor.HUMAN: {
        ValidationState.CONFIRMED,
        ValidationState.NOT_REPRODUCIBLE,
        ValidationState.FALSE_POSITIVE,
        ValidationState.ACCEPTED_RISK,
        ValidationState.VALIDATION_REQUIRED,
        ValidationState.POTENTIAL,
    },
}
_NEEDS_EVIDENCE = {ValidationState.CONFIRMED, ValidationState.FALSE_POSITIVE}


def check_transition(state: ValidationState | None, to: ValidationState, by: Actor, evidence_ids: list[str]) -> None:
    if to not in _ALLOWED_BY_ACTOR[by]:
        raise ValidationError_(f"{by.value} is not allowed to set state {to.value}")
    if to in _NEEDS_EVIDENCE and not evidence_ids:
        raise ValidationError_(f"{to.value} requires at least one evidence id")
    if state == to:
        raise ValidationError_(f"finding is already {to.value}")


class ValidationRecord(SentinelModel):
    state: ValidationState = ValidationState.DETECTED
    transitions: list[Transition] = Field(default_factory=list)

    @model_validator(mode="after")
    def _integrity(self) -> ValidationRecord:
        # A finding can only be CONFIRMED through an authorised transition that carries evidence.
        if self.state == ValidationState.CONFIRMED:
            last = self.transitions[-1] if self.transitions else None
            if (
                last is None
                or last.to_state != ValidationState.CONFIRMED
                or last.by not in (Actor.EXPLOIT_VALIDATION_ENGINE, Actor.HUMAN)
                or not last.evidence_ids
            ):
                raise ValueError("CONFIRMED requires a transition by the validation engine/human with evidence")
        return self

    @classmethod
    def initial(cls, state: ValidationState, reason: str, by: Actor = Actor.ANALYZER) -> ValidationRecord:
        check_transition(None, state, by, [])
        return cls(
            state=state,
            transitions=[Transition(from_state=None, to_state=state, by=by, reason=reason)],
        )

    def transition(self, to: ValidationState, by: Actor, reason: str, evidence_ids: list[str] | None = None) -> None:
        evidence_ids = evidence_ids or []
        check_transition(self.state, to, by, evidence_ids)
        tr = Transition(from_state=self.state, to_state=to, by=by, reason=reason, evidence_ids=evidence_ids)
        # validate_assignment re-runs the integrity validator on state assignment
        self.transitions = [*self.transitions, tr]
        self.state = to


# --------------------------------------------------------------------------- findings


class CvssInfo(SentinelModel):
    vector: str | None = None
    score: float | None = None
    note: str | None = None


class Finding(SentinelModel):
    id: str = Field(default_factory=lambda: new_id("SNT"))
    rule_id: str
    title: str
    description: str
    category: Category
    audit_mode: AuditMode
    bucket: ReportBucket
    affected_asset: str
    affected_method: str | None = Field(default=None, description="Apex method / endpoint, e.g. OrderController.getOrder")
    severity: Severity
    cvss: CvssInfo | None = None
    business_impact: str
    exploit_likelihood: Likelihood = Likelihood.UNKNOWN
    evidence: list[EvidenceRef] = Field(default_factory=list)
    references: list[DocRef] = Field(default_factory=list)
    validation: ValidationRecord
    recommendation: str
    remediation: str
    limitations: list[str] = Field(default_factory=list)
    produced_by: AgentId
    correlated_with: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    attributes: dict[str, Any] = Field(default_factory=dict, description="Structured, rule-specific data")
    created_at: datetime = Field(default_factory=utcnow)

    @property
    def fingerprint(self) -> str:
        loc = "|".join(sorted({e.digest for e in self.evidence if e.kind != EvidenceKind.VALIDATION_RUN}))
        raw = f"{self.rule_id}|{self.affected_asset}|{self.affected_method}|{loc}"
        return hashlib.sha256(raw.encode()).hexdigest()[:20]

    @model_validator(mode="after")
    def _bucket_consistency(self) -> Finding:
        if self.validation.state == ValidationState.CONFIRMED and self.bucket != ReportBucket.CONFIRMED_VULNERABILITY:
            raise ValueError("a CONFIRMED finding must be in report bucket A")
        if self.validation.state != ValidationState.CONFIRMED and self.bucket == ReportBucket.CONFIRMED_VULNERABILITY:
            raise ValueError("only CONFIRMED findings can be placed in report bucket A")
        return self

    def confirm(self, by: Actor, reason: str, evidence: list[EvidenceRef]) -> None:
        """Confirm a finding (engine/human only) - attaches evidence and moves it to bucket A."""
        self.evidence = [*self.evidence, *evidence]
        self.validation.transition(ValidationState.CONFIRMED, by, reason, [e.id for e in evidence])
        self.bucket = ReportBucket.CONFIRMED_VULNERABILITY


# --------------------------------------------------------------------------- audit


class AuditScope(SentinelModel):
    """Explicit definition of what may be touched. Passive by default."""

    allowed_domains: list[str] = Field(default_factory=list)
    allowed_org_ids: list[str] = Field(default_factory=list)
    active_testing_enabled: bool = False
    active_approved_by: str | None = Field(default=None, description="Human who approved active testing for this audit")
    destructive_tests_enabled: bool = False
    max_requests: int = 50
    request_timeout_seconds: float = 10.0
    max_requests_per_second: float = 2.0


class ActorContext(SentinelModel):
    """Who the captured traffic belongs to (needed to judge authorization)."""

    label: str = "USER_A"
    identity: Literal["guest", "authenticated", "unknown"] = Field(
        default="unknown", description="Kind of identity the captured traffic belongs to; guest-only checks depend on it"
    )
    user_id: str | None = None
    account_ids: list[str] = Field(default_factory=list, description="Account Ids the user legitimately belongs to")
    account_names: list[str] = Field(default_factory=list)
    other_tenant_markers: list[str] = Field(
        default_factory=list,
        description="Ids/names/emails of synthetic ACCOUNT_B data that must never be visible to this user",
    )


class ObjectExpectations(SentinelModel):
    """What a persona is MEANT to reach (declared by the client). Without it, object inventories can only be informational."""

    readable_objects: list[str] = Field(default_factory=list, description="Object API names this persona is meant to read")
    createable_objects: list[str] = Field(default_factory=list, description="Object API names this persona is meant to create")


class AuditInputs(SentinelModel):
    har_files: list[str] = Field(default_factory=list)
    apex_paths: list[str] = Field(default_factory=list)
    lwc_paths: list[str] = Field(default_factory=list)
    metadata_paths: list[str] = Field(default_factory=list)
    target_url: str | None = None
    salesforce_org_alias: str | None = None
    actor: ActorContext = Field(default_factory=ActorContext)
    sitemap_file: str | None = Field(default=None, description="Site map JSON produced by the autonomous explorer")
    expectations: dict[str, ObjectExpectations] = Field(
        default_factory=dict, description="Declared expected access per persona ('guest' | 'authenticated'), used by active validation"
    )


class AgentTask(SentinelModel):
    name: str
    status: RunStatus = RunStatus.COMPLETED
    detail: str | None = None


class AgentRun(SentinelModel):
    agent: AgentId
    status: RunStatus = RunStatus.PENDING
    tasks: list[AgentTask] = Field(default_factory=list)
    tools_used: list[str] = Field(default_factory=list)
    findings_count: int = 0
    errors: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    started_at: datetime = Field(default_factory=utcnow)
    ended_at: datetime | None = None


class Audit(SentinelModel):
    id: str = Field(default_factory=lambda: new_id("AUD"))
    name: str
    mode: AuditMode
    status: AuditStatus = AuditStatus.CREATED
    llm_enabled: bool = Field(default=False, description="Explicit per-audit consent to send (sanitised) data to the LLM provider")
    data_is_synthetic: bool = Field(default=False, description="Lab/synthetic data: allows the full_lab data policy")
    scope: AuditScope = Field(default_factory=AuditScope)
    inputs: AuditInputs = Field(default_factory=AuditInputs)
    created_at: datetime = Field(default_factory=utcnow)
    completed_at: datetime | None = None


class OperationLogEntry(SentinelModel):
    at: datetime = Field(default_factory=utcnow)
    audit_id: str | None = None
    actor: str
    operation: str
    target: str
    allowed: bool
    detail: str | None = None


class LLMCallRecord(SentinelModel):
    """One call to the LLM provider: who, why, how much. Never contains prompt text or secrets."""

    id: str = Field(default_factory=lambda: new_id("LLM"))
    at: datetime = Field(default_factory=utcnow)
    audit_id: str | None = None
    agent: str
    purpose: str
    model: str
    status: str = "ok"  # ok | error | budget_blocked | disabled | circuit_open
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    cost_usd: float | None = None
    latency_ms: int = 0
    attempts: int = 1
    redactions: dict[str, int] = Field(default_factory=dict)
    tools_requested: list[str] = Field(default_factory=list)
    error: str | None = None


class Chain(SentinelModel):
    """An attack chain / correlation group produced by the correlation agent."""

    id: str = Field(default_factory=lambda: new_id("CHN"))
    title: str
    narrative: str
    finding_ids: list[str]
    severity: Severity


class Report(SentinelModel):
    schema_version: str = "1.0"
    generated_at: datetime = Field(default_factory=utcnow)
    audit: Audit
    findings: list[Finding]
    agent_runs: list[AgentRun]
    chains: list[Chain] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    operation_log: list[OperationLogEntry] = Field(default_factory=list)
    llm_calls: list[LLMCallRecord] = Field(default_factory=list)
    llm_usage: dict[str, Any] = Field(default_factory=dict)
    insights: list[dict[str, Any]] = Field(default_factory=list, description="Per-agent structured side data (recon summary, response inventory...)")
    executive_summary: str | None = Field(default=None, description="Only present when an LLM is configured")
    site_map: dict[str, Any] | None = Field(default=None, description="Explorer site map (pages, components, actions, server calls)")
    coverage: dict[str, Any] | None = Field(default=None, description="Control coverage matrix (sentinel.coverage.CoverageMatrix as JSON)")
    validation: dict[str, Any] | None = Field(default=None, description="Active validation plans: requests, approvers and results (sentinel.validation.summary)")

    def by_bucket(self) -> dict[ReportBucket, list[Finding]]:
        out: dict[ReportBucket, list[Finding]] = {b: [] for b in ReportBucket}
        for f in self.findings:
            out[f.bucket].append(f)
        for lst in out.values():
            lst.sort(key=lambda f: -f.severity.rank)
        return out


def audit_status_from_runs(runs: list[AgentRun]) -> AuditStatus:
    if any(r.status == RunStatus.FAILED for r in runs) and not any(r.status == RunStatus.COMPLETED for r in runs):
        return AuditStatus.FAILED
    return AuditStatus.COMPLETED
