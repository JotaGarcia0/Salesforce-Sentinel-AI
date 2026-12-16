"""Guest exploration through the API and the New Audit page (no login, no write actions, global allowlist, human approval)."""

from pathlib import Path
from urllib.parse import urlsplit

import pytest

pytest.importorskip("streamlit")
pytest.importorskip("playwright")
from fastapi.testclient import TestClient  # noqa: E402
from streamlit.testing.v1 import AppTest  # noqa: E402

from sentinel.api import main as api_main  # noqa: E402
from sentinel.api.main import app, get_service  # noqa: E402
from sentinel.domain.enums import AuditMode  # noqa: E402
from sentinel.domain.models import ActorContext, AuditInputs  # noqa: E402
from sentinel.services.audit_service import AuditService  # noqa: E402
from sentinel.services.runtime_settings import load_runtime_settings, save_runtime_settings  # noqa: E402
from tests.integration.lab_site import LabSite  # noqa: E402

APP = str(Path(__file__).resolve().parents[2] / "src" / "sentinel" / "ui" / "app.py")
BY = "auditor@example.com"


@pytest.fixture
def svc(settings):
    service = AuditService(settings)
    app.dependency_overrides[get_service] = lambda: service
    yield service
    app.dependency_overrides.clear()


@pytest.fixture
def http(svc):
    return TestClient(app, base_url="http://testserver")


def allow(svc, *hosts):
    rs = load_runtime_settings(svc.settings)
    save_runtime_settings(svc.settings, rs.model_copy(update={"allowed_domains": list(hosts)}))


def new_audit(svc, identity="guest", target=None):
    return svc.create_audit("guest crawl", AuditMode.BLACK_BOX, AuditInputs(target_url=target, actor=ActorContext(label="GUEST", identity=identity)))


# ----------------------------------------------------------------------------- API: refusals (no browser needed)

def test_only_guest_audits_can_use_the_anonymous_explorer(svc, http):
    audit = new_audit(svc, identity="authenticated")
    r = http.post(f"/audits/{audit.id}/crawl", json={"approved_by": BY, "start_url": "https://shop.example.com/"})
    assert r.status_code == 400 and "guest" in r.json()["detail"]


def test_exploration_needs_a_named_human_and_a_start_url(svc, http):
    audit = new_audit(svc)
    allow(svc, "shop.example.com")
    r = http.post(f"/audits/{audit.id}/crawl", json={"approved_by": "  ", "start_url": "https://shop.example.com/"})
    assert r.status_code == 400 and "approved_by" in r.json()["detail"]
    r = http.post(f"/audits/{audit.id}/crawl", json={"approved_by": BY})
    assert r.status_code == 400 and "start URL" in r.json()["detail"]
    r = http.post(f"/audits/{audit.id}/crawl", json={"approved_by": BY, "start_url": "file:///etc/passwd"})
    assert r.status_code == 400


def test_a_host_outside_the_global_allowlist_is_refused_before_any_browser_starts(svc, http):
    audit = new_audit(svc, target="https://shop.example.com/")
    for allowed in ([], ["other.example.com"]):
        allow(svc, *allowed)
        r = http.post(f"/audits/{audit.id}/crawl", json={"approved_by": BY})
        assert r.status_code == 400 and "Settings" in r.json()["detail"], allowed
    allow(svc, "shop.example.com")
    r = http.post(f"/audits/{audit.id}/crawl", json={"approved_by": BY, "extra_hosts": ["cdn.evil.example"]})
    assert r.status_code == 400 and "cdn.evil.example" in r.json()["detail"]  # extra hosts cannot widen the allowlist
    assert not svc.store.get_audit(audit.id).inputs.har_files


def test_a_second_exploration_of_the_same_audit_is_refused(svc, http, monkeypatch):
    audit = new_audit(svc, target="https://shop.example.com/")
    allow(svc, "shop.example.com")
    monkeypatch.setattr(api_main, "_crawling", {audit.id})
    assert http.post(f"/audits/{audit.id}/crawl", json={"approved_by": BY}).status_code == 409


def test_unknown_audit_is_404(svc, http):
    assert http.post("/audits/AUD-NOPE/crawl", json={"approved_by": BY}).status_code == 404


# ----------------------------------------------------------------------------- API: real exploration of the synthetic lab site

def test_guest_exploration_attaches_traffic_and_site_map_then_audits(svc, http, browser_ok):
    audit = new_audit(svc)
    allow(svc, "127.0.0.1")
    with LabSite() as site:
        r = http.post(f"/audits/{audit.id}/crawl", json={"approved_by": BY, "start_url": site.base + "/", "max_pages": 6, "max_depth": 2, "max_seconds": 60})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["summary"]["pages"] >= 3 and any("Anonymous crawl" in n for n in body["notes"])
    stored = svc.store.get_audit(audit.id)
    assert stored.inputs.har_files and stored.inputs.sitemap_file and stored.inputs.target_url
    assert stored.scope.active_testing_enabled is False and stored.scope.active_approved_by is None  # approval is not persisted
    report = http.post(f"/audits/{audit.id}/run").json()
    log = report["operation_log"]
    assert any(e["operation"] == "CRAWL approved" and e["actor"] == BY and "allow_write_actions=False" in e["detail"] for e in log)
    assert report["site_map"]["pages"]
    # the lab site has a delete button, a save form and a logout action: a guest exploration never triggers them
    forbidden = {"/api/delete", "/api/save", "/api/logout", "/logout"}
    assert not [h for h in site.hits if urlsplit(h[1]).path in forbidden], site.hits


def test_exploration_outside_the_allowlist_never_reaches_the_site(svc, http, browser_ok):
    audit = new_audit(svc)
    allow(svc, "shop.example.com")
    with LabSite() as site:
        r = http.post(f"/audits/{audit.id}/crawl", json={"approved_by": BY, "start_url": site.base + "/"})
        assert r.status_code == 400 and urlsplit(site.base).hostname in r.json()["detail"]
    assert site.hits == []  # the lab site was never contacted


# ----------------------------------------------------------------------------- UI: New Audit

@pytest.fixture
def ui(svc, http, monkeypatch):
    monkeypatch.setattr("sentinel.ui.common.make_http_client", lambda: http)
    return svc


def new_audit_page() -> AppTest:
    at = AppTest.from_file(APP, default_timeout=120)
    at.session_state["page"] = "New Audit"
    return at.run()


def fill_form(at: AppTest, *, name="Cervantes guest", target="", identity="guest", explore=True, by=BY):
    at.text_input[0].input(name)
    at.text_input[1].input(target)
    at.selectbox[1].select(identity)
    if explore:
        at.checkbox(key="explore_on_create").check()
    at.text_input(key="explore_by").input(by)
    return at


def click_create(at: AppTest) -> AppTest:
    return next(b for b in at.button if b.label == "Create audit").click().run()


def test_explorer_option_requires_guest_identity_target_and_a_name(ui):
    for kwargs, expected in [
        ({"identity": "authenticated", "target": "https://shop.example.com/"}, "guest"),
        ({"target": ""}, "Target URL"),
        ({"target": "https://shop.example.com/", "by": ""}, "your name"),
    ]:
        at = click_create(fill_form(new_audit_page(), **kwargs))
        assert not at.exception
        assert any("Autonomous explorer" in e.value and expected in e.value for e in at.error), (kwargs, [e.value for e in at.error])
    assert not ui.store.list_audits()  # nothing was created on a refused request


def test_explorer_stays_off_unless_ticked(ui):
    at = click_create(fill_form(new_audit_page(), target="https://shop.example.com/", explore=False, by=""))
    assert not at.exception and not at.error
    created = ui.store.list_audits()[0]
    assert not created.inputs.har_files and created.inputs.actor.identity == "guest"


def test_blocked_host_leaves_the_audit_created_and_explains_why(ui):
    allow(ui, "lab.example.com")  # the target below is not in the global allowlist
    at = click_create(fill_form(new_audit_page(), target="https://shop.example.com/"))
    assert not at.exception
    assert len(ui.store.list_audits()) == 1 and not ui.store.list_audits()[0].inputs.har_files
    assert any("Exploration failed" in e.value and "Settings" in e.value for e in at.error)


def test_create_explore_and_audit_in_one_step(ui, browser_ok):
    allow(ui, "127.0.0.1")
    with LabSite() as site:
        at = click_create(fill_form(new_audit_page(), target=site.base + "/"))
    assert not at.exception, [e.value for e in at.exception]
    audit = ui.store.list_audits()[0]
    assert audit.inputs.har_files and audit.inputs.sitemap_file
    assert ui.store.get_report(audit.id) is not None  # the audit ran right after the exploration
    assert at.session_state["page"] == "Findings"
    assert any("Explorer visited" in s.value for s in at.success)


def test_explorer_tab_of_an_existing_audit(ui, browser_ok):
    guest = new_audit(ui)
    other = ui.create_audit("logged in", AuditMode.BLACK_BOX, AuditInputs(actor=ActorContext(label="USER_A", identity="authenticated")))
    at = AppTest.from_file(APP, default_timeout=120)
    at.session_state["page"], at.session_state["audit_id"] = "New Audit", other.id
    at.run()
    assert any("anonymous" in i.value for i in at.info)  # no form for an authenticated audit
    allow(ui, "127.0.0.1")
    at = AppTest.from_file(APP, default_timeout=120)
    at.session_state["page"], at.session_state["audit_id"] = "New Audit", guest.id
    at.run()
    with LabSite() as site:
        at.text_input(key=f"ex_url_{guest.id}").input(site.base + "/")
        at.text_input(key=f"ex_by_{guest.id}").input(BY)
        at.checkbox(key=f"ex_run_{guest.id}").uncheck()
        next(b for b in at.button if b.label == "Explore the site").click().run()
    assert not at.exception, [e.value for e in at.exception]
    stored = ui.store.get_audit(guest.id)
    assert stored.inputs.har_files and ui.store.get_report(guest.id) is None  # explored only: the audit was not run
