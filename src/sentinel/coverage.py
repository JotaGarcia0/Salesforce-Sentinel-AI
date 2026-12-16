"""Coverage matrix: every documented control of the catalogue and what this audit could say about it.

The matrix is the honest answer to "what did the audit actually verify?". A control is only ``MET`` when a passive
check evaluated it on the captured traffic; everything else says why not (nothing observed, needs active tests,
not visible from outside).
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import Field

from sentinel.domain.enums import AgentId
from sentinel.domain.models import Finding, Report, SentinelModel
from sentinel.domain.posture import CheckObservation, CheckStatus
from sentinel.domain.validation import ValidationPlan
from sentinel.skills.registry import Check, Observability, Skill, load_skills

VALIDATION_SOURCE_PREFIX = "validation:"  # CheckObservation.source of items run by the validation engine


class CoverageStatus(StrEnum):
    MET = "MET"  # evaluated on the capture and satisfies the documented control
    NOT_MET = "NOT_MET"  # evaluated and deviates (see findings)
    INFO = "INFO"  # evaluated as inventory / context, no pass-fail
    NOT_APPLICABLE = "NOT_APPLICABLE"  # does not apply to this capture
    NOT_OBSERVED = "NOT_OBSERVED"  # black-box verifiable, but the capture lacked what is needed
    NOT_EVALUATED = "NOT_EVALUATED"  # black-box verifiable passively, but no posture analysis ran (no traffic)
    PENDING_PHASE_3 = "PENDING_PHASE_3"  # needs active requests (read or write) under approval
    NOT_VERIFIABLE_BLACK_BOX = "NOT_VERIFIABLE_BLACK_BOX"  # needs org metadata or source: not decidable from outside


class CoverageGroup(StrEnum):
    VERIFIED = "verified"  # evaluated on this audit's traffic
    NEEDS_DATA = "needs_data"  # verifiable passively, but not enough data in this audit
    PENDING_PHASE_3 = "pending_phase_3"
    NOT_VERIFIABLE = "not_verifiable_black_box"


_GROUP = {
    CoverageStatus.MET: CoverageGroup.VERIFIED,
    CoverageStatus.NOT_MET: CoverageGroup.VERIFIED,
    CoverageStatus.INFO: CoverageGroup.VERIFIED,
    CoverageStatus.NOT_APPLICABLE: CoverageGroup.VERIFIED,
    CoverageStatus.NOT_OBSERVED: CoverageGroup.NEEDS_DATA,
    CoverageStatus.NOT_EVALUATED: CoverageGroup.NEEDS_DATA,
    CoverageStatus.PENDING_PHASE_3: CoverageGroup.PENDING_PHASE_3,
    CoverageStatus.NOT_VERIFIABLE_BLACK_BOX: CoverageGroup.NOT_VERIFIABLE,
}
# When several captures evaluated the same check, the most informative status wins (a deviation is never hidden).
_MERGE_ORDER = [CheckStatus.NOT_MET, CheckStatus.MET, CheckStatus.INFO, CheckStatus.NOT_OBSERVED, CheckStatus.NOT_APPLICABLE]


class CoverageRow(SentinelModel):
    check_id: str
    title: str
    skill_id: str
    skill_title: str
    section: str
    source_url: str
    observability: str
    confidence: str
    planned_phase: str
    status: CoverageStatus
    group: CoverageGroup
    summary: str
    inferred: bool = False
    verification: str = ""
    sources: list[str] = Field(default_factory=list)
    entry_indexes: list[int] = Field(default_factory=list)
    rule_ids: list[str] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list)


class CoverageMatrix(SentinelModel):
    rows: list[CoverageRow] = Field(default_factory=list)
    by_group: dict[str, int] = Field(default_factory=dict)
    by_status: dict[str, int] = Field(default_factory=dict)
    by_skill: dict[str, dict[str, int]] = Field(default_factory=dict)
    catalogue_retrieved_on: dict[str, str] = Field(default_factory=dict)
    caveat: str = (
        "'Verified' means a passive check evaluated the captured traffic, not that the whole site complies: only the pages, "
        "headers and cookies present in the capture were examined. NOT_OBSERVED is never a pass."
    )


def _status_for(check: Check, observed: list[CheckObservation]) -> tuple[CoverageStatus, CheckObservation | None]:
    if check.observability is Observability.NOT_OBSERVABLE:
        return CoverageStatus.NOT_VERIFIABLE_BLACK_BOX, None
    if check.observability in (Observability.ACTIVE_READ, Observability.ACTIVE_WRITE):
        # only a request this tool sent itself (approved validation item) can settle an active control
        observed = [o for o in observed if (o.source or "").startswith(VALIDATION_SOURCE_PREFIX)]
        if not observed:
            return CoverageStatus.PENDING_PHASE_3, None
    elif not observed:
        return CoverageStatus.NOT_EVALUATED, None
    for st in _MERGE_ORDER:
        hits = [o for o in observed if o.status is st]
        if hits:
            return CoverageStatus(st.value), hits[0]
    return CoverageStatus.NOT_EVALUATED, None  # pragma: no cover - defensive


def build_coverage(
    observations: list[CheckObservation], findings: list[Finding], skills: list[Skill] | None = None
) -> CoverageMatrix:
    skills = [s for s in (skills if skills is not None else load_skills()) if s.checks]
    by_check: dict[str, list[CheckObservation]] = {}
    for o in observations:
        by_check.setdefault(o.check_id, []).append(o)
    rows: list[CoverageRow] = []
    for skill in skills:
        for check in skill.checks:
            observed = by_check.get(check.id, [])
            status, main = _status_for(check, observed)
            finding_ids = sorted(
                {f.id for f in findings if check.id in f.attributes.get("check_ids", []) or (check.rule_ids and f.rule_id in check.rule_ids and not f.attributes.get("check_ids"))}
            )
            if main is not None:
                summary = main.summary
            elif status is CoverageStatus.PENDING_PHASE_3:
                summary = "Needs active requests (allowlist, rate limit, human approval): " + check.verification
            elif status is CoverageStatus.NOT_VERIFIABLE_BLACK_BOX:
                summary = "Not decidable from outside: " + check.verification
            else:
                summary = "No traffic was analysed, so this passive check was not evaluated."
            rows.append(
                CoverageRow(
                    check_id=check.id, title=check.title, skill_id=skill.id, skill_title=skill.title, section=check.section, source_url=check.source_url,
                    observability=check.observability.value, confidence=check.confidence.value, planned_phase=check.planned_phase.value,
                    status=status, group=_GROUP[status], summary=summary, inferred=main is not None and (main.inferred or check.confidence.value != "direct"),
                    verification=check.verification, sources=sorted({o.source for o in observed if o.source}),
                    entry_indexes=sorted({i for o in observed for i in o.entry_indexes})[:12], rule_ids=list(check.rule_ids), finding_ids=finding_ids,
                )
            )
    matrix = CoverageMatrix(rows=rows, catalogue_retrieved_on={s.id: s.retrieved_on or "" for s in skills})
    for r in rows:
        matrix.by_group[r.group.value] = matrix.by_group.get(r.group.value, 0) + 1
        matrix.by_status[r.status.value] = matrix.by_status.get(r.status.value, 0) + 1
        per = matrix.by_skill.setdefault(r.skill_id, {})
        per[r.group.value] = per.get(r.group.value, 0) + 1
    return matrix

def validation_observations(plans: list[ValidationPlan]) -> list[CheckObservation]:
    """Observations of executed validation items. For each check only the most recent run counts, so a re-test after a fix replaces the old result."""
    latest: dict[str, CheckObservation] = {}
    for plan in sorted((p for p in plans if p.last_run_at), key=lambda p: p.last_run_at):
        for check_id in {o.check_id for o in plan.observations}:
            latest[check_id] = _collapse(plan, check_id)
    return list(latest.values())


def _collapse(plan: ValidationPlan, check_id: str) -> CheckObservation:
    """One observation per check and plan. A control is only MET when EVERY request that covers it ran and met it."""
    obs = [o for o in plan.observations if o.check_id == check_id]
    total = sum(1 for i in plan.items if check_id in i.check_ids)
    executed = len({o.details.get("item_id") for o in obs})
    statuses = {o.status for o in obs}
    partial = executed < total
    if CheckStatus.NOT_MET in statuses:
        status = CheckStatus.NOT_MET
    elif CheckStatus.NOT_OBSERVED in statuses or partial:
        status = CheckStatus.NOT_OBSERVED
    elif CheckStatus.INFO in statuses:
        status = CheckStatus.INFO
    else:
        status = CheckStatus.MET
    key = {CheckStatus.NOT_MET: 0, CheckStatus.NOT_OBSERVED: 1, CheckStatus.INFO: 2, CheckStatus.MET: 3}
    summaries: list[str] = []
    for o in sorted(obs, key=lambda o: key.get(o.status, 4)):
        if o.summary not in summaries:
            summaries.append(o.summary)
    text = " | ".join(summaries[:4]) + (f" (+{len(summaries) - 4} more)" if len(summaries) > 4 else "")
    if partial:
        text += f" [{executed} of {total} request(s) executed: the control is not fully evaluated]"
    return CheckObservation(
        check_id=check_id, status=status, summary=text[:900], source=f"validation:{plan.id}",
        finding_rule_ids=sorted({r for o in obs for r in o.finding_rule_ids}), details={"requests": total, "executed": executed},
    )


def coverage_for_report(report: Report, plans: list[ValidationPlan] | None = None) -> CoverageMatrix:
    """Coverage of one report: passive posture observations of the audit plus the results of validation plans."""
    observations = [
        CheckObservation.model_validate(o)
        for d in report.insights
        if d.get("agent") == AgentId.POSTURE.value
        for o in d.get("posture", [])
    ]
    observations += validation_observations(plans or [])
    return build_coverage(observations, report.findings)
