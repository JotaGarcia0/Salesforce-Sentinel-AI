"""Application service used by the API, the CLI and (indirectly) the UI."""

from __future__ import annotations

import io
import json
import re
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

from sentinel.adapters.reporting.json_report import JsonReportWriter
from sentinel.adapters.reporting.pdf_report import PdfReportWriter
from sentinel.agents.base import AgentContext, Artifacts
from sentinel.analyzers.har.sanitize import sanitize_har
from sentinel.core.config import Settings, get_settings
from sentinel.core.logging import configure_logging
from sentinel.coverage import coverage_for_report
from sentinel.crawler.explorer import Approver, CrawlConfig, SiteExplorer
from sentinel.crawler.session_capture import capture_session_cookies
from sentinel.domain.enums import AgentId, AuditMode
from sentinel.domain.models import (
    ActorContext,
    Audit,
    AuditInputs,
    AuditScope,
    ObjectExpectations,
    OperationLogEntry,
    Report,
)
from sentinel.domain.sitemap import ActionCandidate, ActionKind, ActionStatus, SiteMap
from sentinel.domain.validation import ANONYMOUS, Approval, ItemKind, ItemStatus, ValidationPlan
from sentinel.llm.factory import build_gateway
from sentinel.llm.providers import LLMProvider
from sentinel.orchestration.graph import run_audit
from sentinel.services.runtime_settings import load_runtime_settings
from sentinel.services.session_login import SessionLoginManager
from sentinel.storage.db import Store
from sentinel.validation.engine import ValidationEngine
from sentinel.validation.planner import build_plan
from sentinel.validation.scope import OperationLog, RateLimiter, ScopeGuard
from sentinel.validation.sessions import SessionStore
from sentinel.validation.summary import validation_summary

_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]")


def _safe(name: str) -> str:
    return _SAFE_NAME.sub("_", Path(name).name) or "file"


class AuditService:
    def __init__(self, settings: Settings | None = None, store: Store | None = None, llm_provider: LLMProvider | None = None, http_transport=None):
        self.settings = settings or get_settings()
        configure_logging(self.settings.log_level)
        self.store = store or Store(self.settings.effective_database_url)
        self.llm_provider = llm_provider  # None => built from settings per audit (deterministic-only if no key)
        self.http_transport = http_transport
        self.sessions = SessionStore()  # identities for active validation: memory only, never persisted
        self.login_headless = False  # the human types credentials in a VISIBLE browser; only tests flip this
        self.login_capture_fn = None  # test seam: replaces the Playwright capture
        self.logins = SessionLoginManager(self._login_capture)

    # ------------------------------------------------------------------ audits

    def audit_dir(self, audit_id: str) -> Path:
        d = self.settings.data_dir / "audits" / audit_id
        d.mkdir(parents=True, exist_ok=True)
        return d

    def create_audit(
        self, name: str, mode: AuditMode, inputs: AuditInputs | None = None, scope: AuditScope | None = None,
        *, llm_enabled: bool = False, data_is_synthetic: bool = False,
    ) -> Audit:
        scope = scope or AuditScope(
            max_requests=self.settings.max_requests_per_audit,
            request_timeout_seconds=self.settings.request_timeout_seconds,
            max_requests_per_second=self.settings.max_requests_per_second,
        )
        audit = Audit(name=name, mode=mode, inputs=inputs or AuditInputs(), scope=scope, llm_enabled=llm_enabled, data_is_synthetic=data_is_synthetic)
        self.store.save_audit(audit)
        return audit

    def add_har(self, audit: Audit, filename: str, content: bytes) -> Audit:
        data = json.loads(content.decode("utf-8-sig"))
        if "log" not in data:
            raise ValueError("File is not a HAR (missing 'log')")
        path = self.audit_dir(audit.id) / _safe(filename)
        path.write_text(json.dumps(sanitize_har(data)), encoding="utf-8")
        audit.inputs.har_files = [*audit.inputs.har_files, str(path)]
        self.store.save_audit(audit)
        return audit

    def add_source(self, audit: Audit, kind: str, filename: str, content: bytes) -> Audit:
        """kind: 'apex' | 'lwc' | 'metadata'. ZIP archives are extracted safely (no path traversal)."""
        base = self.audit_dir(audit.id) / kind
        base.mkdir(parents=True, exist_ok=True)
        if filename.lower().endswith(".zip"):
            with zipfile.ZipFile(io.BytesIO(content)) as z:
                root = base.resolve()
                for info in z.infolist():
                    target = (base / info.filename).resolve()
                    if not str(target).startswith(str(root)):
                        raise ValueError(f"unsafe path in archive: {info.filename}")
                    if info.is_dir():
                        continue
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(z.read(info))
        else:
            (base / _safe(filename)).write_bytes(content)
        attr = {"apex": "apex_paths", "lwc": "lwc_paths", "metadata": "metadata_paths"}[kind]
        paths = list(getattr(audit.inputs, attr))
        if str(base) not in paths:
            paths.append(str(base))
        setattr(audit.inputs, attr, paths)
        self.store.save_audit(audit)
        return audit

    def add_sitemap(self, audit: Audit, content: bytes) -> Audit:
        """Attach a site map produced earlier by the explorer (``sentinel crawl``). Validated, never executed."""
        sitemap = SiteMap.model_validate_json(content.decode("utf-8-sig"))  # ValidationError is a ValueError
        path = self.audit_dir(audit.id) / "sitemap.json"
        path.write_text(sitemap.model_dump_json(indent=2), encoding="utf-8")
        audit.inputs.sitemap_file = str(path)
        self.store.save_audit(audit)
        return audit

    # ------------------------------------------------------------------ autonomous exploration

    def crawl(
        self,
        audit_id: str,
        start_url: str,
        *,
        approved_by: str,
        allowed_domains: list[str] | None = None,
        allow_write_actions: bool = False,
        login_waiter=None,
        approver: Approver | None = None,
        login_url: str | None = None,
        headless: bool = True,
        global_allowlist: list[str] | None = None,
        **limits,
    ) -> SiteMap:
        """Explore the site with a real browser, add the (sanitised) HAR + site map to the audit.

        ``approved_by`` is the human who authorises active crawling (recorded in the operation log). The
        approval is applied to a crawl-local copy of the scope: it is NOT persisted as a general permission.
        ``global_allowlist`` replaces the environment allowlist (the API passes the one edited in the UI settings);
        the crawl scope can only narrow it.
        """
        audit = self.store.get_audit(audit_id)
        if audit is None:
            raise KeyError(audit_id)
        if not approved_by.strip():
            raise ValueError("approved_by is required: autonomous crawling needs explicit human approval")
        from urllib.parse import urlsplit

        host = urlsplit(start_url).hostname or ""
        scope = audit.scope.model_copy(
            update={
                "allowed_domains": allowed_domains or audit.scope.allowed_domains or [host],
                "active_testing_enabled": True,
                "active_approved_by": approved_by,
                "destructive_tests_enabled": allow_write_actions,
            }
        )
        cfg = CrawlConfig(start_url=start_url, login_url=login_url, headless=headless, **limits)
        oplog = OperationLog(audit.id)
        oplog.record(approved_by, "CRAWL approved", start_url, True, f"allow_write_actions={allow_write_actions}; domains={scope.allowed_domains}")
        guard = ScopeGuard(scope, oplog, self._global_allowlist() if global_allowlist is None else global_allowlist)
        budget = cfg.max_pages * (2 + cfg.max_safe_clicks_per_page) + 50
        explorer = SiteExplorer(
            cfg, guard, oplog, RateLimiter(budget, self.settings.max_requests_per_second * 5),
            login_waiter=login_waiter, approver=approver, approver_name=approved_by,
        )
        result = explorer.run()  # the storage_state in the result is deliberately dropped here

        d = self.audit_dir(audit.id)
        self.add_har(audit, "crawl.har", json.dumps(result.har).encode("utf-8"))
        (d / "sitemap.json").write_text(result.sitemap.model_dump_json(indent=2), encoding="utf-8")
        (d / "crawl_oplog.json").write_text(json.dumps([e.model_dump(mode="json") for e in oplog.entries]), encoding="utf-8")
        audit.inputs.sitemap_file = str(d / "sitemap.json")
        audit.inputs.target_url = audit.inputs.target_url or start_url
        self.store.save_audit(audit)
        return result.sitemap

    def decide_site_action(
        self, audit_id: str, action_id: str, *, decided_by: str, approve: bool,
        global_allowlist: list[str] | None = None, headless: bool = True,
    ) -> ActionCandidate:
        """A named human approves (and runs) or rejects ONE write/unknown action left pending by the crawl."""
        if not decided_by.strip():
            raise ValueError("decided_by is required: approving an action needs a named human")
        audit = self._audit(audit_id)
        if not audit.inputs.sitemap_file:
            raise KeyError("no site map for this audit")
        path = Path(audit.inputs.sitemap_file)
        sitemap = SiteMap.model_validate_json(path.read_text(encoding="utf-8"))
        action = next((a for a in sitemap.all_actions() if a.id == action_id), None)
        if action is None:
            raise KeyError(action_id)
        if action.status != ActionStatus.PENDING_APPROVAL:
            raise ValueError(f"action is {action.status.value}: only a PENDING_APPROVAL action can be decided")
        if action.kind == ActionKind.FORBIDDEN:
            raise ValueError("FORBIDDEN actions are never executed")

        d = self.audit_dir(audit.id)
        oplog = OperationLog(audit.id)
        log_path = d / "crawl_oplog.json"
        if log_path.exists():
            try:
                oplog.extend([OperationLogEntry.model_validate(e) for e in json.loads(log_path.read_text(encoding="utf-8"))])
            except (OSError, ValueError):
                pass
        target = f"{action.page_url} :: {action.label}"
        if not approve:
            action.status = ActionStatus.REJECTED
            oplog.record(decided_by, "REJECT write action", target, True)
        else:
            if "Anonymous crawl" not in " ".join(sitemap.notes):
                raise ValueError("this site map was explored with a login: the session is not kept, so approve it from the CLI (`sentinel crawl --allow-write-actions`)")
            host = urlsplit(action.page_url).hostname or ""
            scope = audit.scope.model_copy(update={
                "allowed_domains": audit.scope.allowed_domains or [urlsplit(sitemap.start_url).hostname or host],
                "active_testing_enabled": True, "active_approved_by": decided_by, "destructive_tests_enabled": True,
            })
            guard = ScopeGuard(scope, oplog, self._global_allowlist() if global_allowlist is None else global_allowlist)
            if not guard.is_host_allowed(host):
                raise ValueError(f"host '{host}' is not in the audit allowlist")
            oplog.record(decided_by, "APPROVE write action", target, True, f"kind={action.kind.value}")
            explorer = SiteExplorer(
                CrawlConfig(start_url=sitemap.start_url, headless=headless, max_seconds=120), guard, oplog,
                RateLimiter(20, self.settings.max_requests_per_second * 5), approver_name=decided_by,
            )
            explorer.run_single_action(action)
        path.write_text(sitemap.model_dump_json(indent=2), encoding="utf-8")
        log_path.write_text(json.dumps([e.model_dump(mode="json") for e in oplog.entries]), encoding="utf-8")
        return action

    # ------------------------------------------------------------------ execution

    def run(self, audit_id: str) -> Report:
        audit = self.store.get_audit(audit_id)
        if audit is None:
            raise KeyError(audit_id)
        oplog = OperationLog(audit.id)
        crawl_log = self.audit_dir(audit.id) / "crawl_oplog.json"
        if crawl_log.exists():
            try:
                oplog.extend([OperationLogEntry.model_validate(e) for e in json.loads(crawl_log.read_text(encoding="utf-8"))])
            except (OSError, ValueError):
                pass
        gateway = build_gateway(self.settings, audit, self.llm_provider)
        ctx = AgentContext(audit=audit, artifacts=Artifacts.load(audit), settings=self.settings, oplog=oplog, gateway=gateway, http_transport=self.http_transport)
        previous = self.store.get_report(audit.id)
        report = run_audit(ctx)
        if previous is not None:
            self._carry_over_validation(report, previous)
        plans = self.store.list_plans(audit.id)
        report.coverage = coverage_for_report(report, plans).model_dump(mode="json")
        report.validation = validation_summary(plans)
        self.store.save_report(report)
        return report

    @staticmethod
    def _carry_over_validation(report: Report, previous: Report) -> None:
        """A new analysis must not erase what the validation engine proved (or the log of what was sent) in earlier runs."""
        known = {f.fingerprint for f in report.findings}
        report.findings = [*report.findings, *[f for f in previous.findings if f.produced_by == AgentId.EXPLOIT_VALIDATION and f.fingerprint not in known]]
        seen = {(e.at, e.actor, e.operation, e.target) for e in report.operation_log}
        report.operation_log = [*report.operation_log, *[e for e in previous.operation_log if (e.at, e.actor, e.operation, e.target) not in seen]]

    def run_new(self, name: str, mode: AuditMode, inputs: AuditInputs, scope: AuditScope | None = None, **flags) -> Report:
        audit = self.create_audit(name, mode, inputs, scope, **flags)
        return self.run(audit.id)

    # ------------------------------------------------------------------ active validation (Phase 3)

    def _global_allowlist(self) -> list[str]:
        """The hosts any audit may ever contact: the list edited in the UI settings (it starts from the environment's)."""
        return load_runtime_settings(self.settings).allowed_domains

    def _effective_settings(self) -> Settings:
        return self.settings.model_copy(update={"allowed_domains": self._global_allowlist()})

    def _audit(self, audit_id: str) -> Audit:
        audit = self.store.get_audit(audit_id)
        if audit is None:
            raise KeyError(audit_id)
        return audit

    def _plan(self, plan_id: str) -> ValidationPlan:
        plan = self.store.get_plan(plan_id)
        if plan is None:
            raise KeyError(plan_id)
        return plan

    def set_expectations(self, audit_id: str, readable: dict[str, list[str]], createable: dict[str, list[str]] | None = None) -> Audit:
        """Declare what each persona ('guest' | 'authenticated') is MEANT to read/create. Turns object inventories into pass/fail."""
        audit = self._audit(audit_id)
        createable = createable or {}
        for persona in {*readable, *createable}:
            if persona not in ("guest", "authenticated"):
                raise ValueError(f"unknown persona '{persona}': use 'guest' or 'authenticated'")
            audit.inputs.expectations[persona] = ObjectExpectations(
                readable_objects=readable.get(persona, audit.inputs.expectations.get(persona, ObjectExpectations()).readable_objects),
                createable_objects=createable.get(persona, audit.inputs.expectations.get(persona, ObjectExpectations()).createable_objects),
            )
        self.store.save_audit(audit)
        return audit

    def create_plan(self, audit_id: str) -> ValidationPlan:
        """Build (and store) a validation plan. Nothing is sent: a human must approve each item first."""
        audit = self._audit(audit_id)
        plan = build_plan(audit, Artifacts.load(audit), self._effective_settings(), self.sessions.labels())
        self.store.save_plan(plan)
        return plan

    def approve_item(self, plan_id: str, item_id: str, *, approved_by: str, note: str | None = None, write_ack: bool = False) -> ValidationPlan:
        """A named human approves ONE item. The approval is bound to the item's content hash."""
        if not approved_by.strip():
            raise ValueError("approved_by is required")
        plan = self._plan(plan_id)
        audit = self._audit(plan.audit_id)
        item = plan.item(item_id)
        if item.status not in (ItemStatus.PROPOSED, ItemStatus.APPROVED, ItemStatus.BLOCKED):
            raise ValueError(f"item is {item.status.value}: only a proposed item can be approved")
        guard = ScopeGuard(audit.scope, OperationLog(audit.id), self._global_allowlist())
        host = urlsplit(item.request.url).hostname or ""
        if not guard.is_host_allowed(host):
            raise ValueError(f"host '{host}' is not in the audit allowlist: add it to the audit scope before approving")
        if item.kind is ItemKind.WRITE:
            if not write_ack:
                raise ValueError("a WRITE item needs write_ack=true: it may change (synthetic) data")
            if not audit.data_is_synthetic:
                raise ValueError("write tests are only allowed on audits declared as synthetic/lab data")
        item.approval = Approval(by=approved_by, note=note, item_hash=item.content_hash, write_ack=write_ack and item.kind is ItemKind.WRITE)
        item.status, item.block_reason = ItemStatus.APPROVED, None
        self.store.save_plan(plan)
        return plan

    def reject_item(self, plan_id: str, item_id: str, *, rejected_by: str, note: str | None = None) -> ValidationPlan:
        if not rejected_by.strip():
            raise ValueError("rejected_by is required")
        plan = self._plan(plan_id)
        item = plan.item(item_id)
        if item.status == ItemStatus.EXECUTED:
            raise ValueError("an executed item cannot be rejected")
        item.status, item.approval = ItemStatus.REJECTED, None
        item.block_reason = f"rejected by {rejected_by}" + (f": {note}" if note else "")
        self.store.save_plan(plan)
        return plan

    def capture_session(
        self, audit_id: str, label: str, login_url: str, *, approved_by: str, login_waiter, headless: bool = False, capture_fn=None
    ) -> int:
        """Human logs in (visible browser); the session cookies of allowed hosts are kept IN MEMORY under ``label``."""
        audit = self._audit(audit_id)
        if not approved_by.strip():
            raise ValueError("approved_by is required: logging in as a synthetic identity needs a named human")
        if label == ANONYMOUS:
            raise ValueError(f"'{ANONYMOUS}' is reserved for requests without a session")
        scope = audit.scope.model_copy(update={"active_testing_enabled": True, "active_approved_by": approved_by})
        oplog = OperationLog(audit.id)
        guard = ScopeGuard(scope, oplog, self._global_allowlist())
        capture = capture_fn or self.login_capture_fn or capture_session_cookies
        try:
            cookies = capture(login_url, login_waiter, guard, oplog, actor=approved_by, label=label, headless=headless)
            cookies = [c for c in cookies if guard.is_host_allowed((c.get("domain") or "").lstrip("."))]
            kept = self.sessions.set_cookies(label, cookies)
            oplog.record(approved_by, "SESSION captured", login_url, True, f"{kept} cookie(s) of allowed hosts kept in memory for {label}; values are never stored")
            return kept
        finally:
            self._append_oplog(audit_id, oplog.entries)

    def start_login(self, audit_id: str, label: str, login_url: str, *, approved_by: str) -> dict:
        """Open a visible browser (on this machine) for a human login; the session is captured when the human confirms."""
        audit = self._audit(audit_id)
        if not approved_by.strip():
            raise ValueError("approved_by is required: logging in as a synthetic identity needs a named human")
        label = label.strip()
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,31}", label):
            raise ValueError("the label must start with a letter and use only letters, digits, '_' or '-' (for example USER_A)")
        if label == ANONYMOUS:
            raise ValueError(f"'{ANONYMOUS}' is reserved for requests without a session")
        scope = audit.scope.model_copy(update={"active_testing_enabled": True, "active_approved_by": approved_by})
        ScopeGuard(scope, OperationLog(audit.id), self._global_allowlist()).check("GET", login_url, actor=approved_by)  # refuse now, not in the background
        return self.logins.start(audit_id, label, login_url, approved_by).public()

    def _login_capture(self, audit_id: str, label: str, login_url: str, approved_by: str, login_waiter) -> int:
        return self.capture_session(audit_id, label, login_url, approved_by=approved_by, login_waiter=login_waiter, headless=self.login_headless)

    def _append_oplog(self, audit_id: str, entries: list[OperationLogEntry]) -> None:
        report = self.store.get_report(audit_id)
        if report is None or not entries:
            return
        report.operation_log = [*report.operation_log, *entries]
        report.audit = self._audit(audit_id)
        self.store.save_report(report)

    def run_plan(self, plan_id: str, *, run_by: str, transport=None) -> ValidationPlan:
        """Execute the approved items, record the results, add engine-confirmed findings and refresh the coverage matrix."""
        plan = self._plan(plan_id)
        audit = self._audit(plan.audit_id)
        report = self.store.get_report(audit.id)
        if report is None:
            raise ValueError("run the audit first: validation results are attached to its report")
        oplog = OperationLog(audit.id)
        engine = ValidationEngine(audit, self._effective_settings(), self.sessions, oplog, transport=transport or self.http_transport)
        plan, findings = engine.run(plan, run_by=run_by)
        known = {f.fingerprint for f in report.findings}
        report.findings = [*report.findings, *[f for f in findings if f.fingerprint not in known]]
        report.operation_log = [*report.operation_log, *oplog.entries]
        report.audit = audit  # the stored audit is the current one (e.g. expectations declared after the run)
        if plan.followup_items:  # what this run found out made more requests necessary: they need their own approval
            follow = ValidationPlan(
                audit_id=audit.id, parent_plan_id=plan.id, items=plan.followup_items,
                notes=[f"Follow-up of plan {plan.id}: read-only requests derived from the responses of the approved ones. Nothing runs until each is approved."],
            )
            plan.followup_plan_id, plan.followup_items = follow.id, []
            self.store.save_plan(follow)
        self.store.save_plan(plan)
        plans = self.store.list_plans(audit.id)
        report.coverage = coverage_for_report(report, plans).model_dump(mode="json")
        report.validation = validation_summary(plans)
        self.store.save_report(report)
        return plan

    # ------------------------------------------------------------------ export

    def export(self, audit_id: str, fmt: str) -> tuple[bytes, str]:
        report = self.store.get_report(audit_id)
        if report is None:
            raise KeyError(audit_id)
        report.validation = validation_summary(self.store.list_plans(audit_id))  # approvals made after the last run are part of the record
        if fmt == "json":
            return JsonReportWriter.dumps(report).encode("utf-8"), "application/json"
        if fmt == "pdf":
            return PdfReportWriter().render(report), "application/pdf"
        raise ValueError(f"unsupported format {fmt}")


__all__ = ["ActorContext", "AuditService"]
