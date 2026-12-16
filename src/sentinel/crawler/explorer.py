"""Autonomous, scope-guarded site explorer (Playwright / Chromium).

What it does: logs in through a *human-driven* browser window (credentials never touch this code), then visits
every in-scope page reachable by links, records a HAR per page, extracts components / forms / actions, clicks
read-only UI actions, and maps which server (Apex) calls each page makes.

Safety model
* Every navigation goes through ``ScopeGuard.check`` (allowlist, https, explicit human approval of active crawling).
* Browser-level request filter: out-of-allowlist hosts are aborted; state-changing HTTP methods are aborted except
  Aura/LWR read-style endpoints (those are POSTs even for reads - see limitations) and only during an
  explicitly approved write action.
* Actions classified WRITE/UNKNOWN are never clicked without a per-action human approval AND
  ``scope.destructive_tests_enabled``. FORBIDDEN ones (logout, delete account) are never clicked.
* Page/depth/per-pattern/click/time limits and a request budget; every operation lands in the OperationLog.
Limitations: only anchors and clickable controls are followed (no blind form filling, no JS route guessing);
an Aura POST fired by page load cannot be proven read-only (it is logged); closed shadow roots are invisible.
"""

from __future__ import annotations

import json
import re
import shutil
import tempfile
import time
from collections import Counter, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from sentinel.analyzers.har.models import TrafficKind
from sentinel.analyzers.har.parser import parse_har
from sentinel.analyzers.har.sanitize import sanitize_har
from sentinel.core.logging import get_logger
from sentinel.crawler.dom import DomSnapshot, take_snapshot
from sentinel.crawler.policy import classify_action, normalize_url, skip_reason, url_pattern
from sentinel.domain.sitemap import (
    ActionCandidate,
    ActionKind,
    ActionStatus,
    FormInfo,
    PageApiCall,
    PageNode,
    SiteMap,
    SkippedUrl,
)
from sentinel.validation.scope import SAFE_METHODS, OperationLog, RateLimiter, ScopeGuard, ScopeViolation

log = get_logger("sentinel.crawler")

_READ_POST = re.compile(r"/(s/sfsites/)?aura(\?|$)|/webruntime/api/", re.I)
_API_KINDS = {TrafficKind.AURA, TrafficKind.LWR_APEX, TrafficKind.REST, TrafficKind.APEX_REST, TrafficKind.SALESFORCE_OTHER}


@dataclass
class CrawlConfig:
    start_url: str
    max_pages: int = 40
    max_depth: int = 4
    max_per_pattern: int = 3
    max_safe_clicks_per_page: int = 10
    page_timeout_ms: int = 20_000
    settle_ms: int = 800
    max_seconds: int = 900
    headless: bool = True
    login_url: str | None = None
    storage_state: dict[str, Any] | None = None
    actor: str = "crawler"


@dataclass
class CrawlResult:
    sitemap: SiteMap
    har: dict[str, Any]
    storage_state: dict[str, Any] | None = None  # in memory only; callers must not persist it unprotected


Approver = Callable[[ActionCandidate], bool]


@dataclass
class _Visit:
    node: PageNode
    windows: list[tuple[float, float, str]] = field(default_factory=list)
    har_path: Path | None = None


def _require_playwright():
    try:
        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import TimeoutError as PlaywrightTimeout
        from playwright.sync_api import sync_playwright
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError(
            "The autonomous explorer needs Playwright: pip install 'salesforce-sentinel-ai[crawler]' "
            "&& python -m playwright install chromium"
        ) from exc
    return sync_playwright, PlaywrightError, PlaywrightTimeout


def _object_types(value: Any, acc: set[str] | None = None, depth: int = 0) -> set[str]:
    acc = set() if acc is None else acc
    if depth > 6:
        return acc
    if isinstance(value, dict):
        attrs = value.get("attributes")
        if isinstance(attrs, dict) and isinstance(attrs.get("type"), str):
            acc.add(attrs["type"])
        for v in value.values():
            _object_types(v, acc, depth + 1)
    elif isinstance(value, list):
        for v in value[:50]:
            _object_types(v, acc, depth + 1)
    return acc


class SiteExplorer:
    def __init__(
        self,
        cfg: CrawlConfig,
        guard: ScopeGuard,
        oplog: OperationLog,
        limiter: RateLimiter,
        *,
        login_waiter: Callable[[], None] | None = None,
        approver: Approver | None = None,
        approver_name: str = "human",
        work_dir: Path | None = None,
    ):
        self.cfg = cfg
        self.guard = guard
        self.oplog = oplog
        self.limiter = limiter
        self.login_waiter = login_waiter
        self.approver = approver
        self.approver_name = approver_name
        self._work = work_dir or Path(tempfile.mkdtemp(prefix="sentinel-crawl-"))
        self._write_allowed = False
        self._blocked_seen: set[str] = set()
        self._deadline = 0.0
        self._har_entries: list[dict[str, Any]] = []
        self._pw = self._PwError = self._PwTimeout = None
        self._main_page: Any = None
        self._sids: dict[str, str] = {}  # action id -> current in-page data-sentinel-id
        self._browser: Any = None
        self._state: dict[str, Any] | None = cfg.storage_state

    # ------------------------------------------------------------------ public

    def run(self) -> CrawlResult:
        sync_playwright, self._PwError, self._PwTimeout = _require_playwright()
        site = SiteMap(start_url=self.cfg.start_url)
        self._deadline = time.monotonic() + self.cfg.max_seconds
        self.guard.check("GET", self.cfg.start_url, actor=self.cfg.actor)  # raises ScopeViolation if not approved/in scope
        try:
            with sync_playwright() as pw:
                self._pw = pw
                if self._state is None and self.login_waiter is not None:
                    self._state = self._manual_login(pw)
                elif self._state is None:
                    site.notes.append("Anonymous crawl (no login): only what a guest can reach was mapped.")
                self._browser = pw.chromium.launch(headless=self.cfg.headless)
                try:
                    self._crawl(site)
                    self._approval_phase(site)
                finally:
                    self._browser.close()
        finally:
            shutil.rmtree(self._work, ignore_errors=True)
        site.finished_at = datetime.now(UTC)
        har = sanitize_har({"log": {"version": "1.2", "creator": {"name": "sentinel-explorer", "version": "1"}, "entries": self._har_entries}})
        return CrawlResult(site, har, self._state)

    def run_single_action(self, action: ActionCandidate) -> None:
        """Execute ONE write/unknown action a human has already approved (updates ``action`` in place).

        Used by the UI flow: the crawl leaves actions PENDING_APPROVAL and the human decides later, one by one.
        """
        sync_playwright, self._PwError, self._PwTimeout = _require_playwright()
        self._deadline = time.monotonic() + self.cfg.max_seconds
        self.guard.check("GET", action.page_url, actor=self.cfg.actor)  # raises ScopeViolation if not approved/in scope
        try:
            with sync_playwright() as pw:
                self._pw = pw
                self._browser = pw.chromium.launch(headless=self.cfg.headless)
                try:
                    action.status, action.approved_by = ActionStatus.APPROVED, self.approver_name
                    self._execute_approved(action)
                finally:
                    self._browser.close()
        finally:
            shutil.rmtree(self._work, ignore_errors=True)

    # ------------------------------------------------------------------ login (human driven)

    def _manual_login(self, pw) -> dict[str, Any]:
        login_url = self.cfg.login_url or self.cfg.start_url
        self.guard.check("GET", login_url, actor=self.cfg.actor)
        browser = pw.chromium.launch(headless=False)
        try:
            ctx = browser.new_context()  # no HAR, no request filter: the human drives; only the session is kept
            page = ctx.new_page()
            page.goto(login_url)
            self.oplog.record(self.cfg.actor, "LOGIN (manual)", login_url, True, "human-driven login window; credentials not handled by Sentinel")
            self.login_waiter()  # type: ignore[misc]  # blocks until the human confirms
            state = ctx.storage_state()
            ctx.close()
            return state
        finally:
            browser.close()

    # ------------------------------------------------------------------ crawl loop

    def _new_context(self, har_path: Path | None):
        kwargs: dict[str, Any] = {}
        if self._state:
            kwargs["storage_state"] = self._state
        if har_path is not None:
            kwargs.update(record_har_path=str(har_path), record_har_content="embed", record_har_mode="full")
        ctx = self._browser.new_context(**kwargs)
        ctx.route("**/*", self._route)
        ctx.on("page", self._on_popup)
        return ctx

    def _on_popup(self, page) -> None:
        """First page of a context is ours; any further page (target=_blank, window.open) is closed."""
        if self._main_page is None:
            self._main_page = page
            return
        try:
            page.close()
        except Exception:  # pragma: no cover - already gone
            pass

    def _route(self, route, request) -> None:
        url, method = request.url, request.method.upper()
        if url.startswith(("data:", "blob:", "about:")):
            return route.continue_()
        host = urlsplit(url).hostname or ""
        if not self.guard.is_host_allowed(host):
            self._log_blocked(method, url, f"host '{host}' is outside the audit allowlist")
            return route.abort()
        if method in SAFE_METHODS or self._write_allowed or _READ_POST.search(url):
            return route.continue_()
        self._log_blocked(method, url, "state-changing method blocked during exploration")
        return route.abort()

    def _log_blocked(self, method: str, url: str, reason: str) -> None:
        parts = urlsplit(url)
        key = f"{method} {parts.netloc}{parts.path}"
        if key not in self._blocked_seen:
            self._blocked_seen.add(key)
            self.oplog.record(self.cfg.actor, f"{method} (blocked)", url, False, reason)

    def _time_left(self) -> bool:
        return time.monotonic() < self._deadline

    def _crawl(self, site: SiteMap) -> None:
        queue: deque[tuple[str, int, str | None]] = deque([(normalize_url(self.cfg.start_url, self.cfg.start_url) or self.cfg.start_url, 0, None)])
        seen: set[str] = set()
        per_pattern: Counter[str] = Counter()
        while queue:
            if len(site.pages) >= self.cfg.max_pages:
                site.limits_hit.append(f"max_pages={self.cfg.max_pages}")
                break
            if not self._time_left():
                site.limits_hit.append(f"max_seconds={self.cfg.max_seconds}")
                break
            url, depth, parent = queue.popleft()
            if url in seen:
                continue
            seen.add(url)
            pattern = url_pattern(url)
            if per_pattern[pattern] >= self.cfg.max_per_pattern:
                site.skipped.append(SkippedUrl(url=url, reason=f"pattern limit ({self.cfg.max_per_pattern}) reached for {pattern}", found_on=parent))
                continue
            try:
                self.limiter.acquire()
                self.guard.check("GET", url, actor=self.cfg.actor)
            except ScopeViolation as exc:
                site.skipped.append(SkippedUrl(url=url, reason=f"scope: {exc}", found_on=parent))
                if "budget" in str(exc):
                    site.limits_hit.append("request budget")
                    break
                continue
            per_pattern[pattern] += 1
            visit = self._visit(url, depth, parent, pattern)
            site.pages.append(visit.node)
            seen.add(visit.node.url)
            self._classify_links(site, visit.node)
            if depth < self.cfg.max_depth:
                for link in visit.node.links:
                    if link not in seen:
                        queue.append((link, depth + 1, visit.node.url))
            elif any(link not in seen for link in visit.node.links):
                marker = f"max_depth={self.cfg.max_depth}"
                if marker not in site.limits_hit:
                    site.limits_hit.append(marker)

    def _classify_links(self, site: SiteMap, node: PageNode) -> None:
        """Filter the page's links (scope/static/forbidden); what remains stays in ``node.links`` and is queued."""
        kept: list[str] = []
        for raw in node.links:
            norm = normalize_url(raw, node.url)
            if norm is None:
                continue
            reason = skip_reason(norm)
            host = urlsplit(norm).hostname or ""
            if reason is None and not self.guard.is_host_allowed(host):
                reason = f"outside allowlist ({host})"
            if reason:
                if not any(s.url == norm for s in site.skipped):
                    site.skipped.append(SkippedUrl(url=norm, reason=reason, found_on=node.url))
            elif norm not in kept:
                kept.append(norm)
        node.links = kept

    # ------------------------------------------------------------------ one page

    def _settle(self, page) -> None:
        try:
            page.wait_for_load_state("networkidle", timeout=self.cfg.page_timeout_ms)
        except self._PwTimeout:
            pass
        page.wait_for_timeout(self.cfg.settle_ms)

    def _visit(self, url: str, depth: int, parent: str | None, pattern: str) -> _Visit:
        har_path = self._work / f"visit-{len(self._har_entries)}-{abs(hash(url))}.har"
        node = PageNode(url=url, pattern=pattern, depth=depth, discovered_from=parent)
        visit = _Visit(node=node, har_path=har_path)
        self._main_page = None
        ctx = self._new_context(har_path)
        page = ctx.new_page()
        page.set_default_timeout(self.cfg.page_timeout_ms)
        page.on("dialog", lambda d: d.dismiss())
        try:
            t0 = time.time()
            resp = page.goto(url, wait_until="load")
            self._settle(page)
            visit.windows.append((t0, time.time(), "load"))
            node.status = resp.status if resp else None
            final = normalize_url(page.url, url) or url
            if final != url:
                node.url = final
            snap = take_snapshot(page)
            self._apply_snapshot(node, snap, url)
            self._click_safe_actions(page, node, visit, url)
        except Exception as exc:  # one broken page must not stop the crawl
            node.error = f"{type(exc).__name__}: {str(exc)[:200]}"
            log.warning("page_failed", url=url, error=node.error)
        finally:
            ctx.close()  # flushes the HAR
        self._collect_har(visit)
        return visit

    def _apply_snapshot(self, node: PageNode, snap: DomSnapshot, base_url: str) -> None:
        node.title = node.title or snap.title
        node.components = sorted(set(node.components) | set(snap.components))
        for href in snap.links:
            if href not in node.links:
                node.links.append(href)
        for f in snap.forms:
            fi = FormInfo(action=f.action, method=f.method, fields=f.fields)
            if fi not in node.forms:
                node.forms.append(fi)
        known = {(a.label, a.tag) for a in node.actions}
        by_key = {(a.label, a.tag): a for a in node.actions}
        for a in snap.actions:
            if (a.label, a.tag) in known:
                self._sids[by_key[(a.label, a.tag)].id] = a.id  # element may have been re-stamped after a reload
                continue
            known.add((a.label, a.tag))
            kind, reason = classify_action(a.label, a.tag, a.role, a.type, a.inForm)
            if kind == ActionKind.SAFE and a.inForm and (a.formMethod or "GET") != "GET":
                kind, reason = ActionKind.WRITE, "button of a non-GET form"
            status = {
                ActionKind.SAFE: ActionStatus.DISCOVERED,
                ActionKind.FORBIDDEN: ActionStatus.SKIPPED,
            }.get(kind, ActionStatus.PENDING_APPROVAL)
            cand = ActionCandidate(id=f"a{len(node.actions)}@{base_url}", page_url=base_url, label=a.label, tag=a.tag, kind=kind, reason=reason, status=status)
            node.actions.append(cand)
            self._sids[cand.id] = a.id

    def _click_safe_actions(self, page, node: PageNode, visit: _Visit, base_url: str) -> None:
        clicked = 0
        while clicked < self.cfg.max_safe_clicks_per_page and self._time_left():
            nxt = next((a for a in node.actions if a.kind == ActionKind.SAFE and a.status == ActionStatus.DISCOVERED), None)
            if nxt is None:
                return
            sid = self._sids.get(nxt.id, "")
            try:
                self.limiter.acquire()
            except ScopeViolation:
                return
            self.oplog.record(self.cfg.actor, "CLICK (read-only action)", f"{node.url} :: {nxt.label}", True, nxt.reason)
            before = normalize_url(page.url, base_url)
            t0 = time.time()
            try:
                page.locator(f'[data-sentinel-id="{sid}"]').first.click(timeout=5000)
                self._settle(page)
                nxt.status = ActionStatus.EXECUTED
            except Exception as exc:
                nxt.status = ActionStatus.FAILED
                nxt.result_note = f"{type(exc).__name__}: {str(exc)[:120]}"
            visit.windows.append((t0, time.time(), f"action:{nxt.id}"))
            clicked += 1
            after = normalize_url(page.url, base_url)
            if after and after != before:
                node.links.append(after)  # the control navigated: remember the target, come back
                nxt.result_note = f"navigated to {after}"
                try:
                    page.goto(base_url, wait_until="load")
                    self._settle(page)
                except Exception:
                    return
            try:
                self._apply_snapshot(node, take_snapshot(page), base_url)
            except Exception:
                return

    # ------------------------------------------------------------------ HAR -> per-page server calls

    def _collect_har(self, visit: _Visit) -> None:
        path = visit.har_path
        if path is None or not path.exists():
            return
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        finally:
            path.unlink(missing_ok=True)
        entries = (raw.get("log") or {}).get("entries") or []
        self._har_entries.extend(entries)
        capture = parse_har(raw)
        by_action = {a.id: a for a in visit.node.actions}
        for e in capture.entries:
            if e.kind == TrafficKind.STATIC or (e.kind == TrafficKind.OTHER and "json" not in e.response_mime.lower()):
                continue
            trigger = self._trigger_for(entries[e.index].get("startedDateTime"), visit.windows)
            calls = [
                PageApiCall(
                    kind=e.kind.value, method=e.method, url_path=e.path, status=e.status, apex=c.qualified_name,
                    returned_objects=sorted(_object_types(c.return_value)), trigger=trigger,
                )
                for c in e.apex_calls
            ] or ([] if e.kind not in _API_KINDS else [PageApiCall(kind=e.kind.value, method=e.method, url_path=e.path, status=e.status, trigger=trigger)])
            if trigger.startswith("action:") and trigger[7:] in by_action:
                by_action[trigger[7:]].api_calls.extend(calls)
            else:
                visit.node.api_calls.extend(calls)

    @staticmethod
    def _trigger_for(started: str | None, windows: list[tuple[float, float, str]]) -> str:
        if not started:
            return "load"
        try:
            ts = datetime.fromisoformat(started.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return "load"
        for t0, t1, name in windows:
            if name != "load" and t0 - 0.05 <= ts <= t1 + 0.05:
                return name
        return "load"

    # ------------------------------------------------------------------ human-approved write actions

    def _approval_phase(self, site: SiteMap) -> None:
        pending = [a for a in site.all_actions() if a.status == ActionStatus.PENDING_APPROVAL]
        if not pending:
            return
        if not self.guard.scope.destructive_tests_enabled:
            site.notes.append(
                f"{len(pending)} write/unknown actions were found but NOT executed: write actions are disabled for this crawl "
                "(enable explicitly with the allow-write-actions option)."
            )
            return
        if self.approver is None:
            site.notes.append(f"{len(pending)} write/unknown actions are pending human approval (no approver attached).")
            return
        for action in pending:
            if not self._time_left():
                site.limits_hit.append(f"max_seconds={self.cfg.max_seconds}")
                return
            if not self.approver(action):
                action.status = ActionStatus.REJECTED
                self.oplog.record(self.approver_name, "REJECT write action", f"{action.page_url} :: {action.label}", True)
                continue
            action.status, action.approved_by = ActionStatus.APPROVED, self.approver_name
            self._execute_approved(action)

    def _execute_approved(self, action: ActionCandidate) -> None:
        try:
            self.limiter.acquire()
        except ScopeViolation as exc:
            action.status, action.result_note = ActionStatus.FAILED, str(exc)
            return
        har_path = self._work / f"approved-{abs(hash(action.id))}.har"
        self._main_page = None
        ctx = self._new_context(har_path)
        page = ctx.new_page()
        page.set_default_timeout(self.cfg.page_timeout_ms)
        page.on("dialog", lambda d: d.dismiss())  # confirmation dialogs are dismissed (safer default)
        node = PageNode(url=action.page_url, pattern=url_pattern(action.page_url))
        visit = _Visit(node=node, har_path=har_path)
        try:
            self.guard.check("GET", action.page_url, actor=self.cfg.actor)
            page.goto(action.page_url, wait_until="load")
            self._settle(page)
            snap = take_snapshot(page)
            target = next((a for a in snap.actions if a.label == action.label and a.tag == action.tag), None)
            if target is None:
                raise LookupError("element not found on the page anymore")
            self.oplog.record(
                self.approver_name, "CLICK (human-approved write action)", f"{action.page_url} :: {action.label}", True,
                f"approved by {self.approver_name}; kind={action.kind.value}",
            )
            t0 = time.time()
            self._write_allowed = True
            try:
                page.locator(f'[data-sentinel-id="{target.id}"]').first.click(timeout=5000)
                self._settle(page)
            finally:
                self._write_allowed = False
            visit.windows.append((t0, time.time(), f"action:{action.id}"))
            node.actions = [action]
            action.status = ActionStatus.EXECUTED
        except Exception as exc:
            action.status, action.result_note = ActionStatus.FAILED, f"{type(exc).__name__}: {str(exc)[:150]}"
        finally:
            self._write_allowed = False
            ctx.close()
        before = len(action.api_calls)
        self._collect_har(visit)
        action.result_note = action.result_note or f"{len(action.api_calls) - before} server calls observed"

