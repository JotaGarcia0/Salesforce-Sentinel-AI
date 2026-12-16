"""Validation engine: runs ONLY approved plan items, through the guarded HTTP client.

Safety rules enforced here (in addition to the scope guard: allowlist, https, rate limit, request budget):
  * an item runs only if a human approved it and the approval still matches the item content (hash);
  * WRITE items additionally need a write acknowledgement and an audit declared as synthetic data;
  * sessions come from memory (``SessionStore``); an item that needs a session that is not loaded is blocked, never guessed;
  * plain-http probes are anonymous GET/HEAD only;
  * the engine may confirm a finding only with the evidence of a request it sent itself.
"""

from __future__ import annotations

import time

import httpx

from sentinel.adapters.http.guarded_client import GuardedHttpClient
from sentinel.core.config import Settings
from sentinel.core.logging import get_logger
from sentinel.core.redaction import redact_text
from sentinel.domain.enums import Actor, AgentId, AuditMode, EvidenceKind, ValidationState
from sentinel.domain.factory import new_finding
from sentinel.domain.models import Audit, EvidenceRef, Finding, utcnow
from sentinel.domain.posture import CheckObservation, CheckStatus
from sentinel.domain.validation import (
    ANONYMOUS,
    ItemKind,
    ItemResult,
    ItemStatus,
    Outcome,
    PlanItem,
    ValidationPlan,
)
from sentinel.validation.evaluators import EVALUATORS
from sentinel.validation.scope import SAFE_METHODS, OperationLog, ScopeViolation
from sentinel.validation.sessions import SessionStore

log = get_logger("sentinel.validation")

_STATUS_FOR_OUTCOME = {
    Outcome.EXPECTED: CheckStatus.MET,
    Outcome.DEVIATION: CheckStatus.NOT_MET,
    Outcome.INCONCLUSIVE: CheckStatus.NOT_OBSERVED,
    Outcome.INFORMATIONAL: CheckStatus.INFO,
}


class ValidationEngine:
    def __init__(self, audit: Audit, settings: Settings, sessions: SessionStore, oplog: OperationLog, *, transport: httpx.BaseTransport | None = None):
        self.audit = audit
        self.settings = settings
        self.sessions = sessions
        self.oplog = oplog
        self.transport = transport

    # ------------------------------------------------------------------ public
    def run(self, plan: ValidationPlan, *, run_by: str) -> tuple[ValidationPlan, list[Finding]]:
        """Execute the approved items of ``plan`` in order. Returns the updated plan and the findings the engine confirmed."""
        if not run_by.strip():
            raise ValueError("run_by is required: active validation needs a named human")
        findings: list[Finding] = []
        runnable = [i for i in plan.items if i.status == ItemStatus.APPROVED]
        plan.last_run_by, plan.last_run_at = run_by, utcnow()
        if not runnable:
            plan.notes = [*plan.notes, "Nothing to run: no approved item."]
            return plan, findings
        scope = self.audit.scope.model_copy(update={"active_testing_enabled": True, "active_approved_by": run_by, "destructive_tests_enabled": False})
        self.oplog.record(run_by, "VALIDATION run", plan.id, True, f"{len(runnable)} approved item(s); domains={scope.allowed_domains}")
        client = GuardedHttpClient(scope, self.oplog, global_allowlist=self.settings.allowed_domains, transport=self.transport, actor=run_by)
        try:
            for item in runnable:
                for finding in self._run_item(plan, item, client, scope, run_by):
                    findings.append(finding)
                    plan.new_finding_ids = [*plan.new_finding_ids, finding.id]
        finally:
            client.close()
        return plan, findings

    # ------------------------------------------------------------------ one item
    def _block(self, item: PlanItem, reason: str) -> None:
        item.status, item.block_reason = ItemStatus.BLOCKED, reason
        self.oplog.record(item.approval.by if item.approval else "engine", "VALIDATION item blocked", f"{item.id} {item.title}", False, reason)

    def _preflight(self, item: PlanItem) -> str | None:
        req = item.request
        if not item.approval_valid:
            return "the item changed after it was approved: approve it again"
        if item.evaluator not in EVALUATORS:
            return f"unknown evaluator '{item.evaluator}'"
        if req.method in SAFE_METHODS and item.kind is ItemKind.WRITE:
            return "a WRITE item must use a state-changing method"
        if req.method not in SAFE_METHODS and item.kind is ItemKind.READ:
            return f"method {req.method} is not read-only: declare the item as WRITE"
        if item.kind is ItemKind.WRITE:
            if not self.audit.data_is_synthetic:
                return "write tests need an audit declared as synthetic/lab data"
            if not (item.approval and item.approval.write_ack):
                return "write tests need an explicit write acknowledgement in the approval"
        if req.plain_http and (item.identity != ANONYMOUS or req.method not in ("GET", "HEAD")):
            return "plain-http probes must be anonymous GET/HEAD"
        if item.identity != ANONYMOUS and not self.sessions.has(item.identity):
            return f"no session loaded for {item.identity}: log in as that identity first (sessions are kept in memory only)"
        return None

    def _run_item(self, plan: ValidationPlan, item: PlanItem, client: GuardedHttpClient, scope, run_by: str) -> list[Finding]:
        reason = self._preflight(item)
        if reason:
            self._block(item, reason)
            return []
        req = item.request
        approver = item.approval.by  # type: ignore[union-attr]
        item_scope = scope.model_copy(update={"destructive_tests_enabled": item.kind is ItemKind.WRITE})
        client.guard.scope = item_scope
        client.actor = f"{run_by} (approved by {approver})"
        headers = dict(req.headers)
        if item.identity != ANONYMOUS:
            cookie = self.sessions.cookie_header(item.identity, req.url)
            if cookie is None:
                self._block(item, f"the {item.identity} session has no cookie valid for this URL")
                return []
            headers["Cookie"] = cookie
        started = time.monotonic()
        try:
            response = client.request(req.method, req.url, allow_plain_http=req.plain_http, headers=headers, content=req.body)
        except ScopeViolation as exc:
            self._block(item, str(exc))
            return []
        except httpx.HTTPError as exc:
            item.status = ItemStatus.ERROR
            item.result = ItemResult(outcome=Outcome.INCONCLUSIVE, summary=f"The request failed: {type(exc).__name__}.")
            self._observe(plan, item)
            return []
        elapsed = int((time.monotonic() - started) * 1000)

        evaluation = EVALUATORS[item.evaluator](item, response)
        evidence = EvidenceRef(
            kind=EvidenceKind.VALIDATION_RUN, description=f"{item.title} ({item.identity})", source=f"validation:{plan.id}/{item.id}",
            request_summary=redact_text(f"{req.method} {req.url}"), response_status=response.status_code,
            excerpt=redact_text(evaluation.summary)[:300],
        )
        item.status = ItemStatus.EXECUTED
        item.result = ItemResult(
            outcome=evaluation.outcome, summary=evaluation.summary, status_code=response.status_code, elapsed_ms=elapsed,
            per_check={c: v for c, v in evaluation.per_check.items() if c in item.check_ids}, observed=evaluation.observed, evidence=[evidence],
        )
        rules = [f["rule_id"] for f in evaluation.findings]
        self._observe(plan, item, rules=rules)
        for spec in evaluation.followups:
            plan.followup_items = [*plan.followup_items, PlanItem(**spec)]
        return [self._finding(item, spec, evidence, approver) for spec in evaluation.findings]

    def _finding(self, item: PlanItem, spec: dict, evidence: EvidenceRef, approver: str) -> Finding:
        spec = dict(spec)
        state = spec.pop("state", "CONFIRMED")
        finding = new_finding(
            mode=self.audit.mode if self.audit.mode != AuditMode.WHITE_BOX else AuditMode.BLACK_BOX,
            state=ValidationState.DETECTED, state_reason="Observed by an approved validation request",
            produced_by=AgentId.EXPLOIT_VALIDATION, **spec,
        )
        reason = f"Reproduced by approved validation item {item.id} ({approver})"
        if state == "CONFIRMED":
            finding.confirm(Actor.EXPLOIT_VALIDATION_ENGINE, reason, [evidence])
        else:  # the engine saw it, a human must judge whether it is a problem: evidence attached, never auto-confirmed
            finding.evidence = [*finding.evidence, evidence]
            finding.validation.transition(ValidationState.VALIDATION_REQUIRED, Actor.EXPLOIT_VALIDATION_ENGINE, reason + "; a human must judge intent", [evidence.id])
        return finding

    def _observe(self, plan: ValidationPlan, item: PlanItem, rules: list[str] | None = None) -> None:
        result = item.result
        assert result is not None
        for check_id in item.check_ids:
            verdict = result.per_check.get(check_id)
            outcome, summary = (verdict.outcome, verdict.summary) if verdict else (result.outcome, result.summary)
            plan.observations = [
                *plan.observations,
                CheckObservation(
                    check_id=check_id, status=_STATUS_FOR_OUTCOME[outcome], summary=summary, source=f"validation:{plan.id}",
                    finding_rule_ids=rules or [], details={"item_id": item.id, "identity": item.identity, "status_code": result.status_code},
                ),
            ]