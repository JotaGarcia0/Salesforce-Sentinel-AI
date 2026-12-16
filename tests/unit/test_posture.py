"""Passive Experience Cloud posture checks (Phase 2) on synthetic captures."""

from __future__ import annotations

import json

import pytest

from sentinel.analyzers.har import parse_har
from sentinel.analyzers.posture import analyze_posture, framing_of
from sentinel.analyzers.posture import csp as cspmod
from sentinel.analyzers.posture.csp import ScriptLevel, parse_csp
from sentinel.domain.enums import ReportBucket, ValidationState
from sentinel.domain.posture import CheckStatus

SITE = "https://shop.my.site.com"


def _entry(url: str, *, status=200, mime="text/html", headers=None, body="", method="GET", req_body=None, cookies=None):
    hdrs = [{"name": k, "value": v} for k, v in (headers or {}).items()]
    hdrs += [{"name": "Set-Cookie", "value": c} for c in (cookies or [])]
    req = {"method": method, "url": url, "headers": []}
    if req_body is not None:
        req["postData"] = {"text": req_body}
    return {"request": req, "response": {"status": status, "headers": hdrs, "content": {"mimeType": mime, "text": body}}}


def _har(*entries):
    return parse_har({"log": {"entries": list(entries)}}, source="synthetic.har")


AURA_PING = _entry(f"{SITE}/s/sfsites/aura?r=1", method="POST", mime="application/json", body='{"actions":[]}', req_body="message=%7B%22actions%22%3A%5B%5D%7D")

WEAK_HTML = """<html><head>
<script src="https://cdn.example.org/lib.js"></script>
<script>var x = 1;</script>
</head><body><form method="post" action="/s/login"><input type="password" name="pw"></form>
<a href="/s/login/SelfRegister">Sign up</a><a href="/s/login/ForgotPassword">Forgot your password?</a>
</body></html>"""


def weak_entries():
    return [
        _entry(
            f"{SITE}/s/", headers={"Content-Security-Policy": "default-src *; script-src 'self' 'unsafe-inline' https://cdn.example.org"}, body=WEAK_HTML,
            cookies=["sid=abc; Path=/", "pref=1; Path=/; Secure; HttpOnly; SameSite=None"],
        ),
        AURA_PING,
        _entry("http://tracker.example.net/pixel.gif", mime="image/gif"),
        _entry(f"{SITE}/s/Foo?pw=abc123", mime="text/plain"),
    ]


def weak_capture():
    return _har(*weak_entries())

def strong_capture():
    return _har(
        _entry(
            f"{SITE}/s/",
            headers={
                "Content-Security-Policy": "default-src 'self'; script-src 'self' https://cdn.example.org/lib/; img-src 'self' https://*.force.com; frame-ancestors 'self'",
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            },
            body="<html><head></head><body></body></html>",
            cookies=["sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax"],
        ),
        AURA_PING,
    )


def obs(result, check_id):
    return next(o for o in result.observations if o.check_id == check_id)


def rules(result):
    return {f.rule_id for f in result.findings}


# ----------------------------------------------------------------------------------------- CSP parsing
def test_csp_parsing_and_levels():
    assert cspmod.script_level(parse_csp("script-src 'self' https://a.example.com/x/")) is ScriptLevel.STRICT
    assert cspmod.script_level(parse_csp("script-src 'self' 'unsafe-inline'")) is ScriptLevel.RELAXED
    assert cspmod.script_level(parse_csp("script-src * 'unsafe-inline'")) is ScriptLevel.PERMISSIVE
    assert cspmod.script_level(parse_csp("script-src https:")) is ScriptLevel.WIDE_HOSTS
    assert cspmod.script_level(parse_csp("img-src *")) is ScriptLevel.NONE  # no script restriction at all
    assert cspmod.script_level([]) is ScriptLevel.NONE
    # nonce cancels unsafe-inline; several policies: the most restrictive wins
    assert cspmod.script_level(parse_csp("script-src 'self' 'unsafe-inline' 'nonce-abc'")) is ScriptLevel.STRICT
    assert cspmod.script_level(parse_csp("script-src *\nscript-src 'self'")) is ScriptLevel.STRICT


def test_csp_default_src_fallback_and_broad_hosts():
    p = parse_csp("default-src 'self' https://cdn.example.org https://x.example.org/lib/ *.force.com")[0]
    assert p.script_sources() == ["'self'", "https://cdn.example.org", "https://x.example.org/lib/", "*.force.com"]
    assert cspmod.broad_third_party_hosts(p.script_sources()) == ["https://cdn.example.org"]  # folder-scoped and Salesforce-owned are fine
    assert cspmod.source_allows_host(p.script_sources(), "cdn.example.org", "shop.my.site.com")
    assert not cspmod.source_allows_host(p.script_sources(), "evil.example.net", "shop.my.site.com")


@pytest.mark.parametrize(
    ("headers", "level"),
    [
        ({}, "absent"),
        ({"content-security-policy": "frame-ancestors 'self'"}, "self"),
        ({"content-security-policy": "frame-ancestors 'none'"}, "none"),
        ({"content-security-policy": "frame-ancestors *"}, "any"),
        ({"content-security-policy": "frame-ancestors 'self' https://partner.example.com"}, "list"),
        ({"x-frame-options": "SAMEORIGIN"}, "self"),
        ({"x-frame-options": "DENY", "content-security-policy": "frame-ancestors *"}, "none"),  # both enforced: most restrictive
    ],
)
def test_framing_levels(headers, level):
    assert framing_of(headers)[0] == level


# ----------------------------------------------------------------------------------------- weak site
def test_weak_site_raises_the_expected_findings_in_analyzer_states_only():
    res = analyze_posture(weak_capture(), identity="guest")
    expected = {"POSTURE-CSP-004", "POSTURE-CSP-006", "POSTURE-CSP-007", "POSTURE-CLICK-001", "POSTURE-TLS-001", "POSTURE-TLS-002", "POSTURE-COOKIE-001", "POSTURE-SCRIPT-001", "POSTURE-AUTH-002"}
    assert expected <= rules(res)
    assert all(f.validation.state in (ValidationState.DETECTED, ValidationState.POTENTIAL) for f in res.findings)
    assert all(f.bucket is not ReportBucket.CONFIRMED_VULNERABILITY for f in res.findings)
    for f in res.findings:
        assert f.evidence and f.attributes["check_ids"]


def test_weak_site_observations():
    res = analyze_posture(weak_capture(), identity="guest")
    assert obs(res, "XC-CSP-001").status is CheckStatus.MET
    assert obs(res, "XC-CSP-004").status is CheckStatus.NOT_MET and obs(res, "XC-CSP-004").inferred
    assert obs(res, "XC-CLICK-001").status is CheckStatus.NOT_MET
    assert obs(res, "XC-ENC-001").status is CheckStatus.NOT_MET
    # Locker/LWS can not be assumed on when CSP is not strict: not observed, never a pass
    assert obs(res, "XC-LOCK-002").status is CheckStatus.NOT_OBSERVED
    assert "cdn.example.org" in obs(res, "XC-CSP-008").details["hosts"]
    login = obs(res, "XC-AUTH-001")
    assert login.status is CheckStatus.INFO and login.details["options"]["self_registration_link"] and login.details["options"]["forgot_password_link"]
    assert res.facts["site_types"] == ["aura"]


def test_secret_values_never_reach_findings_or_observations():
    res = analyze_posture(weak_capture(), identity="guest")
    blob = json.dumps([f.model_dump(mode="json") for f in res.findings] + [o.model_dump(mode="json") for o in res.observations])
    assert "abc123" not in blob and "sid=abc" not in blob


# ----------------------------------------------------------------------------------------- strong site
def test_strong_site_has_no_csp_clickjack_or_transport_findings():
    res = analyze_posture(strong_capture(), identity="authenticated")
    assert not {r for r in rules(res) if r.startswith(("POSTURE-CSP", "POSTURE-CLICK", "POSTURE-TLS", "POSTURE-COOKIE"))}
    for cid in ("XC-CSP-001", "XC-CSP-003", "XC-CSP-004", "XC-CSP-005", "XC-CSP-006", "XC-CSP-007", "XC-CLICK-001", "XC-CLICK-002", "XC-ENC-001", "XC-COOKIE-001", "XC-COOKIE-002"):
        assert obs(res, cid).status is CheckStatus.MET, cid
    lock = obs(res, "XC-LOCK-002")
    assert lock.status is CheckStatus.MET and lock.inferred  # derived from the documented rule, flagged as inference


# ----------------------------------------------------------------------------------------- missing data is never a pass
def test_capture_without_documents_marks_everything_not_observed():
    res = analyze_posture(_har(_entry("https://static.example.org/a.png", mime="image/png")), identity="unknown")
    assert not res.findings
    for cid in ("XC-CSP-001", "XC-CSP-004", "XC-CLICK-001", "XC-ENC-001", "XC-COOKIE-001", "XC-AUTH-001", "XC-LOCK-002", "XC-APEX-001"):
        assert obs(res, cid).status is CheckStatus.NOT_OBSERVED, cid
    assert not any(o.status is CheckStatus.MET for o in res.observations)


def test_every_passive_phase2_check_is_evaluated():
    from sentinel.skills.registry import Observability, PlannedPhase, load_skills

    passive = {c.id for s in load_skills() for c in s.checks if c.observability is Observability.PASSIVE and c.planned_phase is PlannedPhase.PHASE_2}
    seen = {o.check_id for o in analyze_posture(weak_capture(), identity="guest").observations}
    assert passive <= seen, sorted(passive - seen)
    assert seen <= {c.id for s in load_skills() for c in s.checks}  # no observation for an unknown check


# ----------------------------------------------------------------------------------------- guest + query errors
def _lwr_call(params, *, body='{"returnValue": {}}'):
    return _entry(
        f"{SITE}/webruntime/api/apex/execute", method="POST", mime="application/json", body=body,
        req_body=json.dumps({"classname": "CaseController", "method": "getCase", "params": params}),
    )


def test_guest_raw_record_id_is_a_potential_lead_only_for_guest_captures():
    cap = _har(_entry(f"{SITE}/s/", headers={}), _lwr_call({"recordId": "500xx000000AbCd"}))
    guest = analyze_posture(cap, identity="guest")
    f = next(f for f in guest.findings if f.rule_id == "POSTURE-GUEST-001")
    assert f.validation.state is ValidationState.POTENTIAL and f.bucket is ReportBucket.POTENTIAL_VULNERABILITY
    assert obs(guest, "XC-GUIDE-001").status is CheckStatus.NOT_MET
    assert obs(analyze_posture(cap, identity="unknown"), "XC-GUIDE-001").status is CheckStatus.NOT_OBSERVED
    assert obs(analyze_posture(cap, identity="authenticated"), "XC-GUIDE-001").status is CheckStatus.NOT_APPLICABLE
    assert "POSTURE-GUEST-001" not in rules(analyze_posture(cap, identity="authenticated"))


def test_query_error_text_is_a_potential_lead_not_a_confirmed_injection():
    cap = _har(_lwr_call({"q": "x"}, body='{"message":"System.QueryException: unexpected token: \'\'\'"}'))
    res = analyze_posture(cap, identity="guest")
    f = next(f for f in res.findings if f.rule_id == "POSTURE-ERR-001")
    assert f.validation.state is ValidationState.POTENTIAL
    assert obs(res, "XC-SOQLI-002").status is CheckStatus.NOT_MET


def test_storefront_on_lwr_adds_the_lws_note():
    cap = _har(
        _entry(f"{SITE}/s/", headers={}),
        _entry(f"{SITE}/webruntime/api/apex/execute", method="POST", mime="application/json", body="{}", req_body="{}"),
        _entry(f"{SITE}/services/data/v62.0/commerce/webstores/0ZE000000000001/products", mime="application/json", body="{}"),
    )
    res = analyze_posture(cap)
    assert obs(res, "XC-LOCK-004").status is CheckStatus.INFO
    assert any("cannot be enabled" in n for n in res.notes)
