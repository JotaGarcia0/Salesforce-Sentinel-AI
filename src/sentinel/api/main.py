"""FastAPI backend. Local-first: bind to 127.0.0.1 (no authentication layer in the MVP, see docs)."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, File, HTTPException, Query, Response, UploadFile
from pydantic import BaseModel, Field

from sentinel import __version__
from sentinel.core.config import get_settings
from sentinel.domain.enums import Actor, AuditMode, EvidenceKind, ValidationState
from sentinel.domain.models import (
    ActorContext,
    Audit,
    AuditInputs,
    AuditScope,
    EvidenceRef,
    Finding,
    ObjectExpectations,
    Report,
    ValidationError_,
)
from sentinel.domain.validation import ValidationPlan
from sentinel.services.audit_service import AuditService
from sentinel.services.runtime_settings import RuntimeSettings, load_runtime_settings, save_runtime_settings
from sentinel.validation.scope import OperationLog, ScopeGuard, ScopeViolation

app = FastAPI(title="Salesforce Sentinel AI", version=__version__)
_service: AuditService | None = None


def get_service() -> AuditService:
    global _service
    if _service is None:
        _service = AuditService()
    return _service


Svc = Annotated[AuditService, Depends(get_service)]


class AuditCreate(BaseModel):
    name: str
    mode: AuditMode
    target_url: str | None = None
    salesforce_org_alias: str | None = None
    actor: ActorContext = Field(default_factory=ActorContext)
    allowed_domains: list[str] = Field(default_factory=list)
    active_testing_enabled: bool = False
    active_approved_by: str | None = None
    llm_enabled: bool = False
    data_is_synthetic: bool = False
    expectations: dict[str, ObjectExpectations] = Field(default_factory=dict, description="Expected access per persona: 'guest' | 'authenticated'")


class TransitionRequest(BaseModel):
    to_state: ValidationState
    reason: str
    evidence_note: str | None = None
    approved_by: str = Field(description="Human taking the decision")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


@app.post("/audits", response_model=Audit)
def create_audit(body: AuditCreate, svc: Svc) -> Audit:
    rs = load_runtime_settings(svc.settings)
    scope = AuditScope(
        allowed_domains=body.allowed_domains or rs.allowed_domains,
        allowed_org_ids=rs.allowed_org_ids,
        active_testing_enabled=body.active_testing_enabled,
        active_approved_by=body.active_approved_by if body.active_testing_enabled else None,
        max_requests=rs.max_requests_per_audit,
        request_timeout_seconds=rs.request_timeout_seconds,
        max_requests_per_second=rs.max_requests_per_second,
    )
    inputs = AuditInputs(target_url=body.target_url, salesforce_org_alias=body.salesforce_org_alias, actor=body.actor, expectations=body.expectations)
    return svc.create_audit(body.name, body.mode, inputs, scope, llm_enabled=body.llm_enabled, data_is_synthetic=body.data_is_synthetic)


@app.get("/audits", response_model=list[Audit])
def list_audits(svc: Svc) -> list[Audit]:
    return svc.store.list_audits()


def _audit_or_404(svc: AuditService, audit_id: str) -> Audit:
    audit = svc.store.get_audit(audit_id)
    if audit is None:
        raise HTTPException(404, "audit not found")
    return audit


@app.get("/audits/{audit_id}", response_model=Audit)
def get_audit(audit_id: str, svc: Svc) -> Audit:
    return _audit_or_404(svc, audit_id)


@app.post("/audits/{audit_id}/har", response_model=Audit)
async def upload_har(audit_id: str, svc: Svc, file: UploadFile = File(...)) -> Audit:
    audit = _audit_or_404(svc, audit_id)
    try:
        return svc.add_har(audit, file.filename or "capture.har", await file.read())
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/audits/{audit_id}/source", response_model=Audit)
async def upload_source(audit_id: str, svc: Svc, kind: Annotated[str, Query(pattern="^(apex|lwc|metadata)$")], file: UploadFile = File(...)) -> Audit:
    audit = _audit_or_404(svc, audit_id)
    try:
        return svc.add_source(audit, kind, file.filename or "source", await file.read())
    except (ValueError, OSError) as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/audits/{audit_id}/sitemap", response_model=Audit)
async def upload_sitemap(audit_id: str, svc: Svc, file: UploadFile = File(...)) -> Audit:
    audit = _audit_or_404(svc, audit_id)
    try:
        return svc.add_sitemap(audit, await file.read())
    except ValueError as exc:
        raise HTTPException(400, f"not a valid site map: {exc}") from exc


class CrawlRequest(BaseModel):
    approved_by: str = Field(description="Human authorising the exploration of this site (recorded in the operation log)")
    start_url: str | None = Field(default=None, description="Defaults to the audit's target URL")
    extra_hosts: list[str] = Field(default_factory=list, description="Additional hosts the explorer may load (e.g. the CDN of the site); each must be in the global allowlist")
    max_pages: int = Field(default=15, ge=1, le=100)
    max_depth: int = Field(default=2, ge=0, le=6)
    max_seconds: int = Field(default=300, ge=30, le=1800)


_crawling: set[str] = set()
_crawling_lock = threading.Lock()


@app.post("/audits/{audit_id}/crawl")
def crawl_site(audit_id: str, body: CrawlRequest, svc: Svc) -> dict[str, Any]:
    """Explore the target site anonymously (guest) with a headless browser and attach the HAR + site map to the audit.

    Deliberately narrow: no login, no write actions, only hosts of the global allowlist (Settings), one exploration
    per audit at a time. Authenticated exploration needs a visible browser for the human login: use the CLI.
    """
    audit = _audit_or_404(svc, audit_id)
    if audit.inputs.actor.identity != "guest":
        raise HTTPException(400, "the explorer available here is anonymous: create the audit with identity 'guest' (authenticated exploration: `sentinel crawl --login` in the CLI)")
    if not body.approved_by.strip():
        raise HTTPException(400, "approved_by is required: autonomous exploration needs explicit human approval")
    start_url = (body.start_url or audit.inputs.target_url or "").strip()
    parts = urlsplit(start_url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise HTTPException(400, "a start URL (http/https) is required: fill the audit's target URL or send start_url")
    rs = load_runtime_settings(svc.settings)
    pre_guard = ScopeGuard(AuditScope(allowed_domains=[parts.hostname, *body.extra_hosts]), OperationLog(), rs.allowed_domains)
    for host in (parts.hostname, *body.extra_hosts):
        if not rs.allowed_domains or not pre_guard.is_host_allowed(host):
            raise HTTPException(400, f"host '{host}' is not in the global allowlist: add it in Settings > Guardrails (allowed domains) first")
    with _crawling_lock:
        if audit_id in _crawling:
            raise HTTPException(409, "an exploration of this audit is already running")
        _crawling.add(audit_id)
    try:
        sitemap = svc.crawl(
            audit_id, start_url, approved_by=body.approved_by.strip(), allowed_domains=[parts.hostname, *body.extra_hosts],
            global_allowlist=rs.allowed_domains, headless=True, max_pages=body.max_pages, max_depth=body.max_depth, max_seconds=body.max_seconds,
        )
    except ScopeViolation as exc:
        raise HTTPException(400, f"blocked by the scope guard: {exc}") from exc
    except RuntimeError as exc:  # e.g. Playwright/Chromium not installed
        raise HTTPException(503, str(exc)) from exc
    finally:
        with _crawling_lock:
            _crawling.discard(audit_id)
    return {"summary": sitemap.summary(), "notes": sitemap.notes}


@app.post("/audits/{audit_id}/run", response_model=Report)
def run_audit(audit_id: str, svc: Svc) -> Report:
    _audit_or_404(svc, audit_id)
    return svc.run(audit_id)


@app.get("/audits/{audit_id}/report", response_model=Report)
def get_report(audit_id: str, svc: Svc) -> Report:
    report = svc.store.get_report(audit_id)
    if report is None:
        raise HTTPException(404, "no report yet - run the audit first")
    return report


@app.get("/audits/{audit_id}/sitemap", response_model=dict)
def get_sitemap(audit_id: str, svc: Svc) -> dict:
    audit = svc.store.get_audit(audit_id)
    if audit is None or not audit.inputs.sitemap_file:
        raise HTTPException(404, "no site map for this audit (run the explorer first)")
    return json.loads(Path(audit.inputs.sitemap_file).read_text(encoding="utf-8"))


class SiteActionDecision(BaseModel):
    action_id: str
    decision: str = Field(pattern="^(approve|reject)$")
    decided_by: str = Field(description="Named human taking the decision (recorded in the operation log)")


@app.post("/audits/{audit_id}/sitemap/actions/decide", response_model=dict)
def decide_site_action(audit_id: str, body: SiteActionDecision, svc: Svc) -> dict:
    """Approve (and execute) or reject ONE write/unknown action the explorer left as PENDING_APPROVAL."""
    _audit_or_404(svc, audit_id)
    with _crawling_lock:
        if audit_id in _crawling:
            raise HTTPException(409, "an exploration or action of this audit is already running")
        _crawling.add(audit_id)
    try:
        rs = load_runtime_settings(svc.settings)
        action = svc.decide_site_action(
            audit_id, body.action_id, decided_by=body.decided_by, approve=body.decision == "approve", global_allowlist=rs.allowed_domains,
        )
    except KeyError as exc:
        raise HTTPException(404, f"not found: {exc}") from exc
    except ScopeViolation as exc:
        raise HTTPException(400, f"blocked by the scope guard: {exc}") from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(503, str(exc)) from exc
    finally:
        with _crawling_lock:
            _crawling.discard(audit_id)
    return action.model_dump(mode="json")


@app.get("/audits/{audit_id}/findings", response_model=list[Finding])
def list_findings(audit_id: str, svc: Svc) -> list[Finding]:
    return svc.store.list_findings(audit_id)


@app.get("/findings", response_model=list[Finding])
def all_findings(svc: Svc) -> list[Finding]:
    return svc.store.list_findings()


@app.post("/audits/{audit_id}/findings/{finding_id}/transition", response_model=Finding)
def transition_finding(audit_id: str, finding_id: str, body: TransitionRequest, svc: Svc) -> Finding:
    """Human decision on a finding (accept risk, mark false positive with evidence, ...). The AI cannot call this."""
    report = svc.store.get_report(audit_id)
    if report is None:
        raise HTTPException(404, "report not found")
    finding = next((f for f in report.findings if f.id == finding_id), None)
    if finding is None:
        raise HTTPException(404, "finding not found")
    evidence_ids: list[str] = []
    if body.evidence_note:
        ev = EvidenceRef(kind=EvidenceKind.VALIDATION_RUN, description=f"Manual review by {body.approved_by}: {body.evidence_note}", source="manual-review")
        finding.evidence = [*finding.evidence, ev]
        evidence_ids.append(ev.id)
    try:
        if body.to_state == ValidationState.CONFIRMED:
            raise ValidationError_("manual CONFIRMED is not exposed in the MVP; use the validation engine (Phase 3)")
        finding.validation.transition(body.to_state, Actor.HUMAN, f"{body.approved_by}: {body.reason}", evidence_ids)
    except ValidationError_ as exc:
        raise HTTPException(409, str(exc)) from exc
    svc.store.save_report(report)
    return finding


@app.get("/audits/{audit_id}/export")
def export(audit_id: str, svc: Svc, format: Annotated[str, Query(pattern="^(json|pdf)$")] = "json") -> Response:
    try:
        data, media = svc.export(audit_id, format)
    except KeyError as exc:
        raise HTTPException(404, "report not found") from exc
    return Response(content=data, media_type=media, headers={"Content-Disposition": f'attachment; filename="{audit_id}.{format}"'})


# --------------------------------------------------------------------------- active validation (Phase 3)


class ApproveRequest(BaseModel):
    approved_by: str = Field(description="Named human approving this single item")
    note: str | None = None
    write_ack: bool = Field(default=False, description="Required for WRITE items: acknowledges they may change synthetic data")


class RejectRequest(BaseModel):
    rejected_by: str
    note: str | None = None


class RunPlanRequest(BaseModel):
    run_by: str = Field(description="Named human launching the run")


def _guard(call):
    try:
        return call()
    except KeyError as exc:
        raise HTTPException(404, f"not found: {exc.args[0]}") from exc
    except (ValueError, PermissionError) as exc:  # PermissionError: the scope guard refused
        raise HTTPException(400, str(exc)) from exc


@app.post("/audits/{audit_id}/validation/plans", response_model=ValidationPlan)
def create_validation_plan(audit_id: str, svc: Svc) -> ValidationPlan:
    """Build a validation plan from the audit. Nothing is sent."""
    return _guard(lambda: svc.create_plan(audit_id))


@app.put("/audits/{audit_id}/expectations", response_model=Audit)
def put_expectations(audit_id: str, body: dict[str, ObjectExpectations], svc: Svc) -> Audit:
    """Declare what each persona is MEANT to reach; replaces the previous declaration. Turns inventories into pass/fail."""
    audit = _audit_or_404(svc, audit_id)
    bad = [k for k in body if k not in ("guest", "authenticated")]
    if bad:
        raise HTTPException(400, f"unknown persona {bad}: use 'guest' or 'authenticated'")
    audit.inputs.expectations = body
    svc.store.save_audit(audit)
    return audit


@app.get("/audits/{audit_id}/validation/plans", response_model=list[ValidationPlan])
def list_validation_plans(audit_id: str, svc: Svc) -> list[ValidationPlan]:
    _audit_or_404(svc, audit_id)
    return svc.store.list_plans(audit_id)


@app.post("/validation/plans/{plan_id}/items/{item_id}/approve", response_model=ValidationPlan)
def approve_validation_item(plan_id: str, item_id: str, body: ApproveRequest, svc: Svc) -> ValidationPlan:
    return _guard(lambda: svc.approve_item(plan_id, item_id, approved_by=body.approved_by, note=body.note, write_ack=body.write_ack))


@app.post("/validation/plans/{plan_id}/items/{item_id}/reject", response_model=ValidationPlan)
def reject_validation_item(plan_id: str, item_id: str, body: RejectRequest, svc: Svc) -> ValidationPlan:
    return _guard(lambda: svc.reject_item(plan_id, item_id, rejected_by=body.rejected_by, note=body.note))


@app.post("/validation/plans/{plan_id}/run", response_model=ValidationPlan)
def run_validation_plan(plan_id: str, body: RunPlanRequest, svc: Svc) -> ValidationPlan:
    """Send the APPROVED items (and only those) through the guarded client."""
    return _guard(lambda: svc.run_plan(plan_id, run_by=body.run_by))


@app.get("/validation/sessions", response_model=list[str])
def loaded_sessions(svc: Svc) -> list[str]:
    """Labels of the identities currently loaded in memory (never their cookies)."""
    return svc.sessions.labels()


@app.delete("/validation/sessions/{label}", response_model=list[str])
def clear_session(label: str, svc: Svc) -> list[str]:
    """Forget one identity (its cookies are dropped from memory)."""
    svc.sessions.clear(label)
    return svc.sessions.labels()


class LoginRequest(BaseModel):
    label: str = Field(description="Identity label, e.g. USER_A")
    login_url: str
    approved_by: str = Field(description="Named human who logs in and authorises the session capture")


@app.post("/audits/{audit_id}/validation/logins", response_model=dict)
def start_login(audit_id: str, body: LoginRequest, svc: Svc) -> dict[str, Any]:
    """Open a VISIBLE browser on the machine running the API; the human logs in there and then confirms (``.../finish``)."""
    return _guard(lambda: svc.start_login(audit_id, body.label, body.login_url, approved_by=body.approved_by))


@app.get("/audits/{audit_id}/validation/logins", response_model=list[dict])
def list_logins(audit_id: str, svc: Svc) -> list[dict[str, Any]]:
    _audit_or_404(svc, audit_id)
    return [s.public() for s in svc.logins.states(audit_id)]


@app.post("/audits/{audit_id}/validation/logins/{label}/finish", response_model=dict)
def finish_login(audit_id: str, label: str, svc: Svc) -> dict[str, Any]:
    """The human confirms the login is done: the cookies of the allowed hosts are read and kept in memory."""
    return _guard(lambda: svc.logins.finish(audit_id, label).public())


@app.post("/audits/{audit_id}/validation/logins/{label}/cancel", response_model=dict)
def cancel_login(audit_id: str, label: str, svc: Svc) -> dict[str, Any]:
    return _guard(lambda: svc.logins.cancel(audit_id, label).public())


@app.get("/settings", response_model=dict)
def get_runtime_settings(svc: Svc) -> dict[str, Any]:
    s = svc.settings
    rs = load_runtime_settings(s)
    return {
        "runtime": rs.model_dump(),
        "environment": {
            "database_url_configured": bool(s.database_url),
            "anthropic_api_key_configured": bool(s.anthropic_api_key),
            "llm_configured": s.llm_configured,
            "llm_provider": s.llm_provider,
            "llm_model": s.llm_model,
            "llm_data_policy": s.llm_data_policy,
            "budget_max_tokens": s.budget_max_tokens,
            "budget_max_usd": s.budget_max_usd,
            "data_dir": str(s.data_dir),
        },
        "agents": _agent_llm_settings(s),
    }


def _agent_llm_settings(s) -> list[dict[str, Any]]:
    """Resolved per-agent LLM configuration (env > agents file > defaults). Never contains secrets."""
    from sentinel.agents.ai_specs import SPECS
    from sentinel.llm.agent_config import resolve_agent_config

    out = []
    for agent_id, spec in SPECS.items():
        cfg = resolve_agent_config(agent_id, s)
        out.append({
            "agent": agent_id.value, "env_prefix": f"SENTINEL_AGENT_{agent_id.name}_", "enabled": cfg.enabled, "model": cfg.model,
            "temperature": cfg.temperature, "max_steps": cfg.max_steps, "budget_tokens": cfg.budget_tokens,
            "skills": cfg.skills if cfg.skills is not None else list(spec.skills), "skills_overridden": cfg.skills is not None,
            "tools": sorted(spec.tools),
        })
    return out


@app.put("/settings", response_model=RuntimeSettings)
def put_runtime_settings(body: RuntimeSettings, svc: Svc) -> RuntimeSettings:
    save_runtime_settings(svc.settings, body)
    return body


@app.get("/skills", response_model=list[dict])
def list_skills() -> list[dict[str, Any]]:
    from sentinel.skills.registry import load_skills

    return [s.model_dump() for s in load_skills()]


_ = get_settings
