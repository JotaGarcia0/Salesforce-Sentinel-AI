import pytest

pytest.importorskip("playwright")

from sentinel.crawler.explorer import CrawlConfig, SiteExplorer  # noqa: E402
from sentinel.domain.models import AuditScope  # noqa: E402
from sentinel.domain.sitemap import ActionKind, ActionStatus  # noqa: E402
from sentinel.validation.scope import OperationLog, RateLimiter, ScopeGuard, ScopeViolation  # noqa: E402
from tests.integration.lab_site import LabSite  # noqa: E402


def _explore(base, *, destructive=False, approver=None, approved=True, **cfg):
    scope = AuditScope(
        allowed_domains=["127.0.0.1"], active_testing_enabled=True, active_approved_by="auditor@example.com" if approved else None,
        destructive_tests_enabled=destructive, max_requests=200, max_requests_per_second=100,
    )
    oplog = OperationLog("t")
    guard = ScopeGuard(scope, oplog)
    config = CrawlConfig(start_url=base + "/", settle_ms=200, page_timeout_ms=8000, **cfg)
    explorer = SiteExplorer(config, guard, oplog, RateLimiter(200, 100), approver=approver, approver_name="auditor@example.com")
    return explorer.run(), oplog


def test_crawl_requires_human_approval_of_active_crawling(browser_ok):
    with LabSite() as site, pytest.raises(ScopeViolation, match="approval"):
        _explore(site.base, approved=False)
    assert site.hits == []  # nothing was requested


def test_maps_site_without_writing_or_leaving_scope(browser_ok):
    with LabSite() as site:
        result, oplog = _explore(site.base)
    sm = result.sitemap
    urls = {p.url.replace(site.base, "") for p in sm.pages}
    assert {"/", "/products", "/orders"} <= urls
    assert sum(1 for p in sm.pages if p.pattern.endswith("/order/{id}")) == 3  # per-pattern limit
    # never touched: logout, external host, static document
    assert "/logout" not in site.paths("GET")
    assert not any("example.org" in s.url and s.reason == "" for s in sm.skipped)
    assert any("logout" in s.url and "session-ending" in s.reason for s in sm.skipped)
    assert any(s.url.endswith("doc.pdf") for s in sm.skipped)
    # no write endpoint was hit, and the Log out button was never clicked
    assert "/api/delete" not in site.paths("POST") and "/api/logout" not in site.paths("POST") and "/api/save" not in site.paths("POST")

    home = sm.page(site.base + "/")
    assert "c-home-banner" in home.components
    products = sm.page(site.base + "/products")
    assert "c-product-list" in products.components
    kinds = {a.label: a.kind for a in products.actions}
    assert kinds["Filter"] == ActionKind.SAFE and kinds["Next"] == ActionKind.SAFE
    assert kinds["Delete product"] == ActionKind.WRITE and kinds["Log out"] == ActionKind.FORBIDDEN
    assert kinds["Save"] == ActionKind.WRITE
    assert next(a for a in products.actions if a.label == "Filter").status == ActionStatus.EXECUTED
    assert next(a for a in products.actions if a.label == "Delete product").status == ActionStatus.PENDING_APPROVAL

    # server calls mapped to pages and to the action that triggered them
    assert any(c.apex == "ProductSearchController.search" and c.returned_objects == ["Product2"] for c in products.api_calls)
    filt = next(a for a in products.actions if a.label == "Filter")
    assert any(c.apex == "ProductSearchController.filter" for c in filt.api_calls)
    assert "ProductSearchController.search" in sm.apex_methods()
    assert sm.summary()["actions_pending_approval"] >= 2
    assert any("NOT executed" in n for n in sm.notes)

    # merged HAR is usable by the existing analyzers and has no secrets
    assert any("/aura" in e["request"]["url"] for e in result.har["log"]["entries"])
    # browser-level filter: a POST fired by page load and a cross-origin request were aborted and logged
    blocked = [e for e in oplog.entries if not e.allowed]
    assert any("/api/track" in e.target for e in blocked) and any("example.org" in e.target for e in blocked)
    assert "/api/track" not in site.paths("POST")


def test_approved_write_action_runs_only_after_human_approval(browser_ok):
    seen = []

    def approver(action):
        seen.append(action.label)
        return action.label == "Delete product"

    with LabSite() as site:
        result, oplog = _explore(site.base, destructive=True, approver=approver, max_pages=3)
    products = result.sitemap.page(site.base + "/products")
    deleted = next(a for a in products.actions if a.label == "Delete product")
    assert deleted.status == ActionStatus.EXECUTED and deleted.approved_by == "auditor@example.com"
    assert site.paths("POST").count("/api/delete") == 1
    assert "/api/logout" not in site.paths("POST") and "/api/save" not in site.paths("POST")
    assert "Log out" not in seen  # forbidden actions are never even offered
    assert any(e.operation.startswith("CLICK (human-approved") for e in oplog.entries)
    save = next(a for a in products.actions if a.label == "Save")
    assert save.status == ActionStatus.REJECTED


def test_write_actions_stay_pending_when_not_enabled(browser_ok):
    with LabSite() as site:
        _explore(site.base, destructive=False, approver=lambda a: True, max_pages=3)
    assert "/api/delete" not in site.paths("POST")
