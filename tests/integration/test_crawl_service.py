
import json

import pytest

pytest.importorskip("playwright")

from sentinel.domain.enums import AuditMode  # noqa: E402
from sentinel.domain.models import AuditInputs  # noqa: E402
from sentinel.services.audit_service import AuditService  # noqa: E402
from tests.integration.lab_site import LabSite  # noqa: E402


def test_crawl_then_audit_end_to_end(settings, browser_ok):
    svc = AuditService(settings)
    audit = svc.create_audit("crawl", AuditMode.BLACK_BOX, AuditInputs())
    with pytest.raises(ValueError, match="approved_by"):
        svc.crawl(audit.id, "http://127.0.0.1:1/", approved_by=" ")

    with LabSite() as site:
        sitemap = svc.crawl(audit.id, site.base + "/", approved_by="auditor@example.com", max_pages=6, settle_ms=200)
    assert len(sitemap.pages) >= 3

    stored = svc.store.get_audit(audit.id)
    assert stored.inputs.sitemap_file and stored.inputs.har_files and stored.inputs.target_url
    # the approval was NOT persisted as a general permission on the audit
    assert stored.scope.active_testing_enabled is False and stored.scope.active_approved_by is None

    report = svc.run(audit.id)
    assert report.site_map and len(report.site_map["pages"]) == len(sitemap.pages)
    assert any(e.operation == "CRAWL approved" and e.actor == "auditor@example.com" for e in report.operation_log)
    # the crawl HAR flows through the existing analyzers (Apex call seen in the traffic is inventoried)
    assert "ProductSearchController" in json.dumps(report.insights)
    data, _ = svc.export(audit.id, "pdf")
    assert data.startswith(b"%PDF")
