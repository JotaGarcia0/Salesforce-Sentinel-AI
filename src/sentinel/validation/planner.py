"""Builds validation plans: the list of exact requests a human is asked to approve.

Nothing is sent when a plan is built. Each item says what it will send, as whom, why, and which documented control or finding it settles.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from sentinel.analyzers.har.models import TrafficKind
from sentinel.analyzers.posture.analyzer import first_party_hosts
from sentinel.core.config import Settings
from sentinel.domain.models import Audit
from sentinel.domain.validation import ANONYMOUS, ItemKind, PlanItem, PlannedRequest, ValidationPlan
from sentinel.validation.scope import OperationLog, ScopeGuard
from sentinel.validation.uiapi import DEFAULT_VERSION, LwrEndpoint, endpoint_from_capture


def build_plan(audit: Audit, artifacts, settings: Settings, identities: list[str] | None = None) -> ValidationPlan:
    """``identities`` are the labels of the sessions currently loaded in memory (USER_A, ...); each gets its own UI API enumeration."""
    plan = ValidationPlan(audit_id=audit.id)
    guard = ScopeGuard(audit.scope, OperationLog(audit.id), settings.allowed_domains)
    if not audit.scope.allowed_domains:
        plan.notes.append("The audit has no allowed domains: nothing can be planned. Add the site host to the audit scope.")
        return plan
    _transport_items(plan, audit, artifacts, guard)
    _uiapi_items(plan, audit, artifacts, guard, identities or [])
    return plan


def _transport_items(plan: ValidationPlan, audit: Audit, artifacts, guard: ScopeGuard) -> None:
    hosts: list[str] = sorted({h for cap in artifacts.hars for h in first_party_hosts(cap)})
    target = urlsplit(audit.inputs.target_url) if audit.inputs.target_url else None
    skipped = []
    for host in hosts:
        if not guard.is_host_allowed(host):
            skipped.append(host)
            continue
        same = target is not None and (target.hostname or "").lower() == host
        path = target.path if same and target.path else "/"
        port = f":{target.port}" if same and target.port else ""
        plan.items.append(
            PlanItem(
                title=f"HTTP to HTTPS redirect on {host}",
                hypothesis="Documented control XC-ENC-002: a plain-HTTP request to the site is redirected to HTTPS.",
                kind=ItemKind.READ,
                identity=ANONYMOUS,
                request=PlannedRequest(method="GET", url=f"http://{host}{port}{path}", plain_http=True),
                evaluator="http_redirects_to_https",
                check_ids=["XC-ENC-002"],
            )
        )
    if skipped:
        plan.notes.append(f"Hosts seen in the capture but outside the allowlist (not planned): {', '.join(skipped)}.")
    if not hosts:
        plan.notes.append("No first-party host found in the captured traffic, so no site-level probe could be planned.")


def _uiapi_items(plan: ValidationPlan, audit: Audit, artifacts, guard: ScopeGuard, identities: list[str]) -> None:
    entries = [e for cap in artifacts.hars for e in cap.entries]
    endpoint, version_seen = endpoint_from_capture(entries)
    if endpoint is None:
        if any(e.kind == TrafficKind.AURA for e in entries):
            plan.notes.append(
                "Aura site: UI API enumeration through Aura actions is not implemented (the Aura protocol is internal and undocumented). "
                "Observed Aura calls can be replayed per identity in a later step; the UI API controls stay pending."
            )
        else:
            plan.notes.append("No LWR runtime (/webruntime/) in the captured traffic: UI API enumeration was not planned.")
        return
    host = urlsplit(endpoint.base).hostname or ""
    if not guard.is_host_allowed(host):
        plan.notes.append(f"UI API enumeration not planned: host {host} is outside the allowlist.")
        return
    plan.notes.append(
        "UI API paths follow the LWR runtime prefix (/webruntime/api/services/data/<version>/ui-api, asGuest=true for guests). The resource names come from "
        "the User Interface API Developer Guide; the prefix and asGuest parameter are observed behaviour not documented by Salesforce: a 404 means the assumption does not hold on this site."
    )
    if not version_seen:
        plan.notes.append(f"No API version was visible in the capture: {DEFAULT_VERSION} was assumed.")
    exp = audit.inputs.expectations

    def params(persona: str) -> dict:
        e = exp.get(persona)
        return {
            "persona": persona, "endpoint": _ep(endpoint),
            "expected_readable": list(e.readable_objects) if e else None, "expected_createable": list(e.createable_objects) if e else None,
        }

    plan.items.append(
        PlanItem(
            title=f"UI API object directory as guest on {host}",
            hypothesis="Documented controls XC-DECL-001, XC-GUIDE-002, XC-SHARE-004: an unauthenticated guest reaches only the objects the site needs (read-only enumeration of object names).",
            kind=ItemKind.READ, identity=ANONYMOUS, request=PlannedRequest(method="GET", url=endpoint.directory_url("guest")),
            evaluator="uiapi_object_directory", params=params("guest"), check_ids=["XC-DECL-001", "XC-GUIDE-002", "XC-SHARE-004"],
        )
    )
    for label in identities:
        plan.items.append(
            PlanItem(
                title=f"UI API object directory as {label} on {host}",
                hypothesis="Documented control XC-DECL-001: an authenticated external user reaches only the objects its persona needs (read-only enumeration of object names).",
                kind=ItemKind.READ, identity=label, request=PlannedRequest(method="GET", url=endpoint.directory_url("authenticated")),
                evaluator="uiapi_object_directory", params=params("authenticated"), check_ids=["XC-DECL-001"],
            )
        )
    if not exp:
        plan.notes.append("No expected access was declared (audit expectations): object inventories will be informational, not pass/fail.")


def _ep(endpoint: LwrEndpoint) -> dict[str, str]:
    return endpoint.as_params()
