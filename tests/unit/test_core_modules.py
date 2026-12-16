"""Unit tests for the safety-critical foundations: redaction, scope guard, validation state machine, sensitivity, HAR."""

import json
from pathlib import Path

import pytest

from sentinel.analyzers.har import load_har
from sentinel.analyzers.har.sanitize import sanitize_har
from sentinel.analyzers.sensitivity import SensitivityClass, classify_name, classify_value, scan_json
from sentinel.core.redaction import mask_value, redact_headers, redact_text
from sentinel.domain.enums import Actor, AuditMode, Category, ReportBucket, Severity, ValidationState
from sentinel.domain.factory import FindingKind, new_finding
from sentinel.domain.models import AuditScope, ValidationError_, ValidationRecord, check_transition
from sentinel.skills.registry import load_skills
from sentinel.validation.scope import OperationLog, RateLimiter, ScopeGuard, ScopeViolation

FIX = Path(__file__).resolve().parents[2] / "fixtures"

# Obviously synthetic secrets: they only need to match the *shape* the redactor looks for.
FAKE_JWT = "eyJFAKEFAKEFAKE.eyJFAKEFAKEFAKE.FAKESIGNATUREFAKE"
FAKE_SESSION = "00DFAKEFAKEFAKE0!" + "A" * 24


# ------------------------------------------------------------------------------------------ redaction
def test_redact_text_removes_tokens_but_keeps_context():
    out = redact_text(f"GET /x?access_token=abc123&ok=1 Authorization: Bearer {FAKE_JWT} sid={FAKE_SESSION}")
    assert "abc123" not in out and FAKE_JWT not in out and FAKE_SESSION not in out
    assert "ok=1" in out and "[REDACTED" in out


def test_redact_headers_hides_credentials_only():
    out = redact_headers([{"name": "Cookie", "value": "sid=zzz"}, {"name": "Content-Type", "value": "application/json"}, {"name": "X-Api-Key", "value": "k"}])
    assert out[0]["value"] == "[REDACTED]" and out[2]["value"] == "[REDACTED]" and out[1]["value"] == "application/json"


def test_mask_value_hides_content_and_emails():
    assert mask_value("customer@example.com") == "c***@e***.com"
    masked = mask_value("1234567890123456")
    assert masked.startswith("12") and masked.endswith("56") and "345678" not in masked
    assert mask_value("abc") == "***"


def test_sanitize_har_strips_credentials_before_storage():
    har = {"log": {"entries": [{
        "request": {"method": "POST", "url": "https://x.example.com/a?token=SECRETVALUE", "headers": [{"name": "Authorization", "value": "Bearer zzz"}],
                    "cookies": [{"name": "sid", "value": "SECRETCOOKIE"}], "queryString": [{"name": "token", "value": "SECRETVALUE"}],
                    "postData": {"text": "message=%7B%7D&aura.token=SECRETAURA&x=1"}},
        "response": {"headers": [{"name": "Set-Cookie", "value": "sid=SECRETCOOKIE"}], "content": {"text": "{}"}},
    }]}}
    blob = json.dumps(sanitize_har(har))
    for secret in ("SECRETVALUE", "SECRETCOOKIE", "SECRETAURA", "Bearer zzz"):
        assert secret not in blob
    assert "x=1" in blob


# ------------------------------------------------------------------------------------------ scope guard
def guard(**scope):
    scope = {"allowed_domains": ["lab.example.com"], "active_testing_enabled": True, "active_approved_by": "auditor", **scope}
    log = OperationLog("AUD-1")
    return ScopeGuard(AuditScope(**scope), log), log


@pytest.mark.parametrize(("method", "url", "why"), [
    ("GET", "http://lab.example.com/", "https"),
    ("GET", "https://evil.example.org/", "allowlist"),
    ("GET", "https://lab.example.com.evil.org/", "allowlist"),
    ("POST", "https://lab.example.com/", "destructive"),
    ("DELETE", "https://lab.example.com/x", "destructive"),
])
def test_scope_guard_denies_and_logs(method, url, why):
    g, log = guard()
    with pytest.raises(ScopeViolation, match=why if why != "destructive" else "not allowed"):
        g.check(method, url, actor="t")
    assert log.entries[-1].allowed is False


def test_scope_guard_is_passive_by_default_and_needs_a_named_approver():
    g, _ = guard(active_testing_enabled=False)
    with pytest.raises(ScopeViolation, match="passive"):
        g.check("GET", "https://lab.example.com/", actor="t")
    g.check("GET", "https://lab.example.com/", actor="t", active=False)  # passive reads of local data are fine
    g, _ = guard(active_approved_by=None)
    with pytest.raises(ScopeViolation, match="human approval"):
        g.check("GET", "https://lab.example.com/", actor="t")


def test_scope_guard_allows_safe_methods_and_wildcards_but_global_list_only_narrows():
    g, log = guard(allowed_domains=["*.example.com"])
    g.check("GET", "https://a.example.com/", actor="t")
    g.check("HEAD", "https://a.example.com/", actor="t")
    with pytest.raises(ScopeViolation):
        g.check("GET", "https://example.com/", actor="t")  # *.x does not match the bare domain
    assert log.entries[0].allowed is True
    narrowed = ScopeGuard(AuditScope(allowed_domains=["*.example.com"], active_testing_enabled=True, active_approved_by="a"), OperationLog(), ["only.example.com"])
    narrowed.check("GET", "https://only.example.com/", actor="t")
    with pytest.raises(ScopeViolation):
        narrowed.check("GET", "https://other.example.com/", actor="t")


def test_operation_log_redacts_secrets():
    log = OperationLog()
    log.record("t", "GET", "https://x.example.com/?access_token=TOPSECRET", True, "Bearer abcdefghijklmnop")
    e = log.entries[0]
    assert "TOPSECRET" not in e.target and "abcdefghijklmnop" not in (e.detail or "")


def test_rate_limiter_enforces_the_request_budget():
    rl = RateLimiter(max_requests=2, max_per_second=0)
    rl.acquire()
    rl.acquire()
    with pytest.raises(ScopeViolation, match="budget"):
        rl.acquire()


# ------------------------------------------------------------------------------------------ validation state machine
@pytest.mark.parametrize("by", [Actor.ANALYZER, Actor.CORRELATION])
def test_only_engine_or_human_can_confirm(by):
    with pytest.raises(ValidationError_):
        check_transition(ValidationState.POTENTIAL, ValidationState.CONFIRMED, by, ["EV-1"])


@pytest.mark.parametrize("to", [ValidationState.CONFIRMED, ValidationState.FALSE_POSITIVE])
def test_confirming_or_dismissing_requires_evidence(to):
    with pytest.raises(ValidationError_, match="evidence"):
        check_transition(ValidationState.POTENTIAL, to, Actor.HUMAN, [])
    check_transition(ValidationState.POTENTIAL, to, Actor.HUMAN, ["EV-1"])


def test_state_record_rejects_forged_confirmation_and_repeated_state():
    with pytest.raises(ValueError, match="CONFIRMED requires"):
        ValidationRecord(state=ValidationState.CONFIRMED)
    rec = ValidationRecord()
    rec.transition(ValidationState.POTENTIAL, Actor.ANALYZER, "r")
    with pytest.raises(ValidationError_, match="already"):
        rec.transition(ValidationState.POTENTIAL, Actor.ANALYZER, "again")
    assert [t.to_state for t in rec.transitions] == [ValidationState.POTENTIAL]


def test_findings_start_unconfirmed_and_bucket_follows_state():
    f = new_finding(
        rule_id="T-1", title="t", description="d", category=Category.DATA_EXPOSURE, mode=AuditMode.COMBINED, kind=FindingKind.VULNERABILITY,
        state=ValidationState.POTENTIAL, state_reason="r", asset="a", method=None, severity=Severity.HIGH, impact="i", recommendation="r", remediation="x", produced_by="AGENT_02_LWC_RESPONSE_SECURITY",
    )
    assert f.bucket == ReportBucket.POTENTIAL_VULNERABILITY and f.validation.state != ValidationState.CONFIRMED
    with pytest.raises(ValueError):
        f.bucket = ReportBucket.CONFIRMED_VULNERABILITY
        f.model_validate(f.model_dump())  # bucket A is only reachable through confirm()


# ------------------------------------------------------------------------------------------ sensitivity
@pytest.mark.parametrize(("name", "cls"), [
    ("Password__c", SensitivityClass.CREDENTIAL), ("Cost__c", SensitivityClass.COMMERCIAL), ("Margin__c", SensitivityClass.COMMERCIAL),
    ("Email", SensitivityClass.PII), ("OwnerId", SensitivityClass.INTERNAL), ("IBAN__c", SensitivityClass.FINANCIAL),
])
def test_classify_name(name, cls):
    assert classify_name(name)[0] == cls


@pytest.mark.parametrize("name", ["Name", "Quantity", "Status", "OrderNumber"])
def test_ordinary_names_are_not_sensitive(name):
    assert classify_name(name) is None


def test_classify_value_checks_real_checksums_not_just_shapes():
    assert classify_value("4111111111111111")[0] == SensitivityClass.FINANCIAL  # Luhn-valid test card number
    assert classify_value("4111111111111112") is None  # same shape, invalid checksum
    assert classify_value("ES9121000418450200051332")[0] == SensitivityClass.FINANCIAL
    assert classify_value("ES9121000418450200051333") is None
    assert classify_value("someone@example.com")[0] == SensitivityClass.PII
    assert classify_value(FAKE_JWT)[0] == SensitivityClass.CREDENTIAL


def test_scan_json_returns_masked_samples_only():
    hits = list(scan_json({"Email": "someone@example.com", "Cost__c": 1234.5, "Name": "Widget", "Nested": {"Password": "hunter2hunter2"}}))
    assert {h.path for h in hits} >= {"$.Email", "$.Cost__c", "$.Nested.Password"} and "$.Name" not in {h.path for h in hits}
    assert not any("hunter2hunter2" in str(h) or "someone@example.com" in str(h) for h in hits)


# ------------------------------------------------------------------------------------------ HAR + skills
def test_lab_har_parses_aura_calls_with_apex_names_and_sf_types():
    cap = load_har(FIX / "har" / "lab_user_a.har")
    calls = cap.apex_calls()
    names = {c.qualified_name for c in calls}
    assert {"OrderPortalController.getMyOrders", "OrderPortalController.getOrderDetail", "OrderPortalController.placeOrder"} <= names
    assert all(isinstance(c.entry_index, int) for c in calls)


def test_har_parser_tolerates_garbage():
    from sentinel.analyzers.har import parse_har

    cap = parse_har({"log": {"entries": [{"request": {"method": "GET", "url": "https://x.example.com/"}, "response": {"status": 200, "content": {"text": "{not json"}}}, {}]}})
    assert len(cap.entries) >= 1


def test_skills_load_and_are_well_formed():
    skills = load_skills()
    ids = [s.id for s in skills]
    assert len(skills) == 18 and len(set(ids)) == 18  # 15 schema-v1 manifests + 3 Experience Cloud catalogues (v2)
    assert all(s.title and s.description and s.audit_guidance for s in skills)
    assert {"salesforce_lwc_security", "salesforce_aura_enabled_security", "sensitive_data_exposure", "vulnerability_validation"} <= set(ids)
