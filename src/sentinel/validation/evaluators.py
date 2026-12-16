"""Deterministic judges for validation items: one response in, one outcome out. No AI involved.

An evaluator never decides to send anything; it only reads the single response the approved request produced. It may
*propose* follow-up requests (they land in a new plan that needs its own approval) and findings (the engine attaches
the evidence and decides the state through the validation state machine).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from sentinel.domain.enums import Category, Likelihood, Severity
from sentinel.domain.factory import FindingKind
from sentinel.domain.references import XC_GUEST_GUIDELINES, XC_SESSION_SETTINGS, XC_UI_API_OBJECT_INFO
from sentinel.domain.validation import CheckVerdict, ItemKind, Outcome, PlanItem, PlannedRequest
from sentinel.validation.uiapi import MAX_OBJECTS, LwrEndpoint, chunks, safe_object_names

CONFIRMED = "CONFIRMED"
NEEDS_REVIEW = "VALIDATION_REQUIRED"  # a human must judge: the engine saw it, but whether it is a problem depends on intent


@dataclass
class Evaluation:
    outcome: Outcome
    summary: str
    observed: dict[str, Any] = field(default_factory=dict)
    per_check: dict[str, CheckVerdict] = field(default_factory=dict)
    findings: list[dict[str, Any]] = field(default_factory=list)  # kwargs for new_finding plus "state" (CONFIRMED | VALIDATION_REQUIRED)
    followups: list[dict[str, Any]] = field(default_factory=list)  # kwargs for PlanItem


Evaluator = Callable[[PlanItem, httpx.Response], Evaluation]
_REDIRECTS = {301, 302, 303, 307, 308}

# Standard objects whose exposure to a guest/external user deserves a human look. A review list, not a verdict.
REVIEW_OBJECTS = {
    "User", "Contact", "Account", "Lead", "Case", "Opportunity", "Order", "OrderItem", "Contract", "Quote", "Asset",
    "ContentDocument", "ContentVersion", "ContentDocumentLink", "Attachment", "Document", "EmailMessage", "Task", "Event",
}


def _names(values: list[str], limit: int = 25) -> str:
    shown = ", ".join(values[:limit])
    return shown + (f" and {len(values) - limit} more" if len(values) > limit else "")


def _json(response: httpx.Response) -> Any:
    try:
        return response.json()
    except ValueError:
        return None


def _lower(values: list[str] | None) -> set[str]:
    return {v.lower() for v in (values or [])}


# ------------------------------------------------------------------------------------------------ XC-ENC-002
def http_redirects_to_https(item: PlanItem, response: httpx.Response) -> Evaluation:
    """XC-ENC-002: a plain-HTTP request must be answered with a redirect to https://."""
    host = urlsplit(item.request.url).hostname or ""
    status = response.status_code
    location = response.headers.get("location", "")
    target = urlsplit(location)
    observed: dict[str, Any] = {"status": status, "location_scheme": target.scheme or None, "location_host": target.hostname}
    if status in _REDIRECTS and target.scheme == "https":
        same = (target.hostname or host).lower() == host.lower()
        note = "" if same else f" (to a different host: {target.hostname})"
        return Evaluation(Outcome.EXPECTED, f"HTTP {status} redirect to https://{note}.", observed)
    if status in _REDIRECTS:
        return Evaluation(Outcome.INCONCLUSIVE, f"HTTP {status} redirect to a relative or non-https location; not decidable from this response.", observed)
    if 200 <= status < 300:
        return Evaluation(
            Outcome.DEVIATION,
            f"The site answered a plain-HTTP request with HTTP {status} and content instead of redirecting to HTTPS.",
            observed,
            findings=[{
                "state": CONFIRMED,
                "rule_id": "ACTIVE-ENC-001",
                "title": "Site serves content over plain HTTP instead of redirecting to HTTPS",
                "description": f"A single GET to http://{host}/ returned HTTP {status} with content and no redirect to HTTPS.",
                "category": Category.CONFIGURATION,
                "kind": FindingKind.INSECURE_CONFIG,
                "asset": host,
                "method": urlsplit(item.request.url).path or "/",
                "severity": Severity.MEDIUM,
                "impact": "A user who types the bare address or follows an http:// link is exposed to interception and downgrade on the first request.",
                "recommendation": "Require HTTPS for the site and redirect every http:// request to the https:// equivalent.",
                "remediation": "Enable the site's HTTPS requirement (Setup > Sites / Experience Cloud) and keep HSTS enabled on the domain.",
                "references": [XC_SESSION_SETTINGS],
                "limitations": ["One request to the site root; other paths or hosts were not probed."],
                "tags": ["active-validation", "xc-transport"],
                "attributes": {"check_ids": ["XC-ENC-002"]},
            }],
        )
    return Evaluation(Outcome.INCONCLUSIVE, f"HTTP {status}: neither a redirect nor content; the control cannot be judged from this response.", observed)


# ------------------------------------------------------------------------------------------------ UI API (LWR)
def _uiapi_finding(item: PlanItem, rule_id: str, title: str, description: str, *, severity: Severity, impact: str, recommendation: str,
                   remediation: str, check_ids: list[str], state: str, limitations: list[str], category: Category = Category.DATA_EXPOSURE) -> dict[str, Any]:
    persona = item.params.get("persona", "")
    batch = item.params.get("objects")
    method = f"UI API ({persona})" + (f" [{batch[0]}..{batch[-1]}]" if batch else "")  # one finding per batch: keeps their fingerprints distinct
    return {
        "state": state, "rule_id": rule_id, "title": title, "description": description, "category": category,
        "kind": FindingKind.VULNERABILITY, "asset": urlsplit(item.request.url).hostname or "", "method": method,
        "severity": severity, "impact": impact, "recommendation": recommendation, "remediation": remediation,
        "references": [XC_UI_API_OBJECT_INFO, XC_GUEST_GUIDELINES], "limitations": limitations, "tags": ["active-validation", "ui-api", persona],
        "attributes": {"check_ids": check_ids, "persona": persona}, "likelihood": Likelihood.UNKNOWN,
    }


def _denied(item: PlanItem, response: httpx.Response, check_ids: list[str]) -> Evaluation | None:
    """401/403 for a guest = the public API is closed or the object is not granted: nothing is enumerable through this channel."""
    persona = item.params.get("persona")
    if response.status_code not in (401, 403):
        return None
    if persona != "guest":
        return Evaluation(
            Outcome.INCONCLUSIVE, f"HTTP {response.status_code} for an authenticated identity: the session may have expired or lacks access; not a pass.",
            {"status": response.status_code},
        )
    msg = f"HTTP {response.status_code}: the UI API did not serve this guest request (public API access disabled or access denied). Nothing is enumerable through this channel."
    return Evaluation(Outcome.EXPECTED, msg, {"status": response.status_code}, per_check={c: CheckVerdict(outcome=Outcome.EXPECTED, summary=msg) for c in check_ids})


def uiapi_object_directory(item: PlanItem, response: httpx.Response) -> Evaluation:
    """GET /ui-api/object-info/: which objects can this identity reach through the UI API at all?"""
    persona = item.params.get("persona", "authenticated")
    expected = item.params.get("expected_readable")  # None = nothing declared
    denied = _denied(item, response, item.check_ids)
    if denied:
        return denied
    body = _json(response)
    objects = body.get("objects") if isinstance(body, dict) else None
    if response.status_code != 200 or not isinstance(objects, dict):
        return Evaluation(
            Outcome.INCONCLUSIVE,
            f"HTTP {response.status_code} without an object directory: the site may not be an LWR site or the runtime path differs. Not a pass.",
            {"status": response.status_code},
        )
    names = sorted(str(k) for k in objects)
    review = sorted(n for n in names if n in REVIEW_OBJECTS)
    observed = {"status": 200, "object_count": len(names), "objects": names[:500], "review_objects": review}
    verdicts: dict[str, CheckVerdict] = {}
    findings: list[dict[str, Any]] = []
    asset = urlsplit(item.request.url).hostname or ""

    if "XC-DECL-001" in item.check_ids:
        if expected is not None:
            extra = sorted(n for n in names if n.lower() not in _lower(expected))
            if extra:
                verdicts["XC-DECL-001"] = CheckVerdict(outcome=Outcome.DEVIATION, summary=f"{len(extra)} object(s) reachable beyond the declared expectation: {_names(extra)}.")
                findings.append(_uiapi_finding(
                    item, "ACTIVE-DECL-001", f"{persona.capitalize()} identity reaches objects outside its declared access ({len(extra)})",
                    f"The UI API object directory for the {persona} identity on {asset} lists {len(extra)} object(s) that are not in the declared "
                    f"expected set: {_names(extra)}. Object-level reach is confirmed; which records are visible depends on sharing.",
                    severity=Severity.MEDIUM,
                    impact="An external identity can reach objects the client did not intend to expose, widening the data a sharing or field-level mistake could leak.",
                    recommendation="Remove object and field access that the persona does not need, then repeat the enumeration.",
                    remediation="Review the guest/external profile and permission sets (Setup > Profiles / Permission Sets) and remove read access to the listed objects.",
                    check_ids=["XC-DECL-001"], state=CONFIRMED,
                    limitations=["Object-level reach only: records returned depend on sharing rules; compare against the declared expectation supplied by the client."],
                ))
            else:
                verdicts["XC-DECL-001"] = CheckVerdict(outcome=Outcome.EXPECTED, summary=f"All {len(names)} reachable object(s) are inside the declared expectation.")
        else:
            verdicts["XC-DECL-001"] = CheckVerdict(
                outcome=Outcome.INFORMATIONAL, summary=f"{len(names)} object(s) reachable; no expectation was declared, so this is an inventory for review: {_names(names, 15)}.")

    if "XC-GUIDE-002" in item.check_ids:
        if review and expected is None:
            verdicts["XC-GUIDE-002"] = CheckVerdict(outcome=Outcome.INFORMATIONAL, summary=f"Guest can reach objects that usually hold sensitive data: {_names(review)}. Confirm this is intentional.")
            findings.append(_uiapi_finding(
                item, "ACTIVE-GUIDE-001", f"Guest identity reaches sensitive-by-default objects ({len(review)}) through the UI API",
                f"The UI API object directory for an unauthenticated guest on {asset} includes {_names(review)}. This only proves object-level reach; "
                "whether any record is visible depends on guest sharing rules. A human must confirm the exposure is intended.",
                severity=Severity.LOW, impact="If sharing rules or field access are broader than intended, personal or customer data could be readable without logging in.",
                recommendation="Confirm each object is meant to be public; otherwise remove it from the guest profile and permission sets.",
                remediation="Review Guest User Profile object permissions and guest sharing rules for the listed objects.",
                check_ids=["XC-GUIDE-002"], state=NEEDS_REVIEW,
                limitations=["Object-level reach only; no record was read. List derived from a review list of commonly sensitive standard objects."],
            ))
        elif review:
            uncovered = sorted(n for n in review if n.lower() not in _lower(expected))
            if uncovered:
                verdicts["XC-GUIDE-002"] = CheckVerdict(outcome=Outcome.DEVIATION, summary=f"Sensitive-by-default objects reachable beyond the declared expectation: {_names(uncovered)}.")
            else:
                verdicts["XC-GUIDE-002"] = CheckVerdict(outcome=Outcome.EXPECTED, summary=f"Sensitive-by-default objects reachable are all declared as intended: {_names(review)}.")
        else:
            verdicts["XC-GUIDE-002"] = CheckVerdict(outcome=Outcome.EXPECTED, summary="No sensitive-by-default object appears in the guest directory (review list only).")

    if "XC-SHARE-004" in item.check_ids:
        if "User" in names:
            verdicts["XC-SHARE-004"] = CheckVerdict(
                outcome=Outcome.INFORMATIONAL, summary="The User object is reachable by the guest through the UI API. Whether users can be listed needs a record-level test.")
        else:
            verdicts["XC-SHARE-004"] = CheckVerdict(outcome=Outcome.EXPECTED, summary="The User object is not in the guest's UI API directory (this channel only).")

    worst = _worst([v.outcome for v in verdicts.values()]) if verdicts else Outcome.INFORMATIONAL
    summary = f"{len(names)} object(s) reachable by the {persona} identity."
    followups = _batch_followups(item, names, persona) if names else []
    return Evaluation(worst, summary, observed, verdicts, findings, followups)


def _worst(outcomes: list[Outcome]) -> Outcome:
    for o in (Outcome.DEVIATION, Outcome.INCONCLUSIVE, Outcome.INFORMATIONAL, Outcome.EXPECTED):
        if o in outcomes:
            return o
    return Outcome.INCONCLUSIVE


def _batch_followups(item: PlanItem, names: list[str], persona: str) -> list[dict[str, Any]]:
    endpoint = LwrEndpoint.from_params(item.params)
    safe = safe_object_names(names)[:MAX_OBJECTS]
    checks = ["XC-DECL-002"] + (["XC-GUIDE-003", "XC-SHARE-003"] if persona == "guest" else [])
    out = []
    for n, group in enumerate(chunks(safe), start=1):
        out.append({
            "title": f"Object permissions ({persona}) batch {n}: {group[0]} ... {group[-1]} ({len(group)})",
            "hypothesis": "Documented controls XC-DECL-002 / XC-GUIDE-003 / XC-SHARE-003: object-level create/update/delete flags of the identity match what its persona needs.",
            "kind": ItemKind.READ, "identity": item.identity,
            "request": PlannedRequest(method="GET", url=endpoint.batch_url(group, persona)),
            "evaluator": "uiapi_object_permissions",
            "params": {"persona": persona, "endpoint": endpoint.as_params(), "expected_createable": item.params.get("expected_createable"), "objects": group},
            "check_ids": checks,
        })
    return out


def _results(body: Any) -> list[dict[str, Any]]:
    """Batch Results: {"hasErrors": bool, "results": [{"statusCode": int, "result": ObjectInfo}]} (User Interface API Developer Guide)."""
    items = body.get("results") if isinstance(body, dict) else None
    out = []
    for it in items or []:
        if isinstance(it, dict) and it.get("statusCode") == 200 and isinstance(it.get("result"), dict) and it["result"].get("apiName"):
            out.append(it["result"])
    return out


def uiapi_object_permissions(item: PlanItem, response: httpx.Response) -> Evaluation:
    """GET /ui-api/object-info/batch/...: object-level createable / updateable / deletable flags per object."""
    persona = item.params.get("persona", "authenticated")
    denied = _denied(item, response, item.check_ids)
    if denied:
        return denied
    infos = _results(_json(response))
    if response.status_code != 200 or not infos:
        return Evaluation(Outcome.INCONCLUSIVE, f"HTTP {response.status_code} without usable object metadata. Not a pass.", {"status": response.status_code})
    asked = item.params.get("objects", [])
    createable = sorted(i["apiName"] for i in infos if i.get("createable"))
    updateable = sorted(i["apiName"] for i in infos if i.get("updateable"))
    deletable = sorted(i["apiName"] for i in infos if i.get("deletable") or i.get("deleteable"))
    queryable = sorted(i["apiName"] for i in infos if i.get("queryable"))
    missing = sorted(set(asked) - {i["apiName"] for i in infos})
    observed = {"status": 200, "objects_returned": len(infos), "objects_asked": len(asked), "not_returned": missing[:50], "createable": createable,
                "updateable": updateable, "deletable": deletable, "queryable_count": len(queryable)}
    verdicts: dict[str, CheckVerdict] = {}
    findings: list[dict[str, Any]] = []
    expected_create = item.params.get("expected_createable")
    asset = urlsplit(item.request.url).hostname or ""
    scope_note = f"{len(infos)} of {len(asked)} requested object(s) returned metadata" + (f" ({len(missing)} not returned)" if missing else "")

    if persona == "guest":
        writes = sorted(set(updateable) | set(deletable))
        if "XC-SHARE-003" in item.check_ids:
            if writes:
                verdicts["XC-SHARE-003"] = CheckVerdict(outcome=Outcome.DEVIATION, summary=f"Guest has update/delete on {len(writes)} object(s): {_names(writes)}.")
                findings.append(_uiapi_finding(
                    item, "ACTIVE-SHARE-001", f"Guest identity can update or delete {len(writes)} object(s) according to the UI API",
                    f"Object metadata served to an unauthenticated guest on {asset} reports updateable/deletable = true for {_names(writes)}. "
                    "Salesforce guest user policy states that guests cannot have update or delete permissions on objects.",
                    severity=Severity.HIGH, impact="A guest able to modify or delete records without logging in can corrupt or destroy business data.",
                    recommendation="Remove update and delete access for the guest user profile and any permission set granted to it, then repeat the test.",
                    remediation="Setup > Sites > Public Access Settings: set object permissions to read-only (or none) and remove update/delete grants.",
                    check_ids=["XC-SHARE-003", "XC-DECL-002"], state=CONFIRMED, category=Category.BROKEN_ACCESS_CONTROL,
                    limitations=["Object-level flags only: no record was changed. Actual effect also depends on sharing and field-level security."]))
            else:
                verdicts["XC-SHARE-003"] = CheckVerdict(outcome=Outcome.EXPECTED, summary=f"No object reports update/delete for the guest ({scope_note}).")
        if "XC-GUIDE-003" in item.check_ids:
            if expected_create is not None:
                extra = sorted(n for n in createable if n.lower() not in _lower(expected_create))
                if extra:
                    verdicts["XC-GUIDE-003"] = CheckVerdict(outcome=Outcome.DEVIATION, summary=f"Guest can create {len(extra)} object(s) beyond the declared expectation: {_names(extra)}.")
                    findings.append(_uiapi_finding(
                        item, "ACTIVE-GUIDE-002", f"Guest identity can create records on {len(extra)} object(s) outside its declared access",
                        f"Object metadata for an unauthenticated guest on {asset} reports createable = true for {_names(extra)}, which are not in the declared set.",
                        severity=Severity.MEDIUM, impact="Anonymous visitors could insert records (spam, data pollution, abuse of automation triggered by inserts).",
                        recommendation="Limit guest create access to the objects the site truly needs and protect them with validation and rate controls.",
                        remediation="Remove Create on the guest profile for the listed objects.", check_ids=["XC-GUIDE-003", "XC-DECL-002"], state=CONFIRMED,
                        category=Category.BROKEN_ACCESS_CONTROL, limitations=["Object-level flag only: no record was created."]))
                else:
                    verdicts["XC-GUIDE-003"] = CheckVerdict(outcome=Outcome.EXPECTED, summary=f"Guest create access is inside the declared set ({scope_note}).")
            elif createable:
                verdicts["XC-GUIDE-003"] = CheckVerdict(outcome=Outcome.INFORMATIONAL, summary=f"Guest can create on {len(createable)} object(s): {_names(createable)}. Confirm this is intended.")
                findings.append(_uiapi_finding(
                    item, "ACTIVE-GUIDE-002", f"Guest identity can create records on {len(createable)} object(s)",
                    f"Object metadata for an unauthenticated guest on {asset} reports createable = true for {_names(createable)}. No expectation was declared, so a human must judge it.",
                    severity=Severity.LOW, impact="Anonymous visitors could insert records on these objects.",
                    recommendation="Confirm each object is meant to accept anonymous creates and protect it against abuse.",
                    remediation="Remove Create on the guest profile for objects that do not need it.", check_ids=["XC-GUIDE-003"], state=NEEDS_REVIEW,
                    category=Category.BROKEN_ACCESS_CONTROL, limitations=["Object-level flag only: no record was created."]))
            else:
                verdicts["XC-GUIDE-003"] = CheckVerdict(outcome=Outcome.EXPECTED, summary=f"No object is createable by the guest ({scope_note}).")
        if "XC-DECL-002" in item.check_ids:
            bad = [verdicts[c].outcome for c in ("XC-SHARE-003", "XC-GUIDE-003") if c in verdicts]
            verdicts["XC-DECL-002"] = CheckVerdict(
                outcome=_worst(bad) if bad else Outcome.INFORMATIONAL,
                summary=f"{len(createable)} createable, {len(updateable)} updateable, {len(deletable)} deletable object(s) ({scope_note}).")
    elif "XC-DECL-002" in item.check_ids:
        verdicts["XC-DECL-002"] = CheckVerdict(
            outcome=Outcome.INFORMATIONAL,
            summary=f"{len(createable)} createable, {len(updateable)} updateable, {len(deletable)} deletable object(s) ({scope_note}); compare with the persona's expected permissions.")

    worst = _worst([v.outcome for v in verdicts.values()]) if verdicts else Outcome.INFORMATIONAL
    return Evaluation(worst, f"Permission flags read for {len(infos)} object(s) as {persona}.", observed, verdicts, findings)


EVALUATORS: dict[str, Evaluator] = {
    "http_redirects_to_https": http_redirects_to_https,
    "uiapi_object_directory": uiapi_object_directory,
    "uiapi_object_permissions": uiapi_object_permissions,
}
