"""LWC server-response data exposure analysis (priority area).

Compares, per Apex call observed in a HAR:
  (1) what the server returned (every JSON path),
  (2) what the LWC source actually references (when source is available),
and judges *authorization* using the actor context (own accounts vs. foreign tenant data).

An extra field is NOT a vulnerability by itself. The decision matrix is documented in
``docs/lwc-response-analysis.md``.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from sentinel.analyzers.har.models import ApexCall, HarCapture, HarEntry
from sentinel.analyzers.jsonpaths import SObjectRecord, iter_leaves, iter_records, template_path
from sentinel.analyzers.lwc_source import LwcComponent
from sentinel.analyzers.sensitivity import (
    SensitivityClass,
    classify_name,
    classify_value,
    find_error_leaks,
    looks_like_sf_id,
    scan_json,
)
from sentinel.core.redaction import mask_value
from sentinel.domain import references as refs
from sentinel.domain.enums import (
    AgentId,
    AuditMode,
    Category,
    EvidenceKind,
    Likelihood,
    Severity,
    ValidationState,
)
from sentinel.domain.factory import FindingKind, new_finding
from sentinel.domain.models import ActorContext, EvidenceRef, Finding

AGENT = AgentId.LWC_RESPONSE

# Commercial fields that belong to the *seller's* internal books: a customer-facing user should not
# receive them regardless of which account the record belongs to.
_SELLER_INTERNAL = re.compile(r"(cost|margin|markup|commission|wholesale|supplier|bonus)", re.I)
_TENANT_KEYS = ("AccountId", "Account__c", "AccountId__c")


@dataclass
class ResponseField:
    name: str  # relative field name without array indices, e.g. "Account.Name"
    paths: list[str]  # concrete JSON paths (examples)
    sample: Any = None


@dataclass
class ResponseInventory:
    call: ApexCall
    entry: HarEntry
    capture_source: str
    fields: dict[str, ResponseField] = field(default_factory=dict)
    records: list[SObjectRecord] = field(default_factory=list)
    sobject_types: set[str] = field(default_factory=set)


def _rel_name(path: str, base: str) -> str:
    rel = path[len(base):] if path.startswith(base) else path
    rel = re.sub(r"\[\d+\]", "", rel).lstrip(".")
    return rel


def build_inventory(capture: HarCapture, entry: HarEntry, call: ApexCall) -> ResponseInventory:
    inv = ResponseInventory(call=call, entry=entry, capture_source=capture.source)
    if call.return_value is None:
        return inv
    for path, key, value in iter_leaves(call.return_value, call.return_path):
        name = _rel_name(path, call.return_path) or key
        if name.startswith("attributes.") or name == "attributes":
            continue
        rf = inv.fields.setdefault(name, ResponseField(name, [], value))
        if len(rf.paths) < 5:
            rf.paths.append(path)
    inv.records = list(iter_records(call.return_value, call.return_path))
    inv.sobject_types = {r.type for r in inv.records if r.type}
    return inv


def _evidence(inv: ResponseInventory, path: str | None, value: Any, desc: str) -> EvidenceRef:
    return EvidenceRef(
        kind=EvidenceKind.HTTP,
        description=desc,
        source=inv.capture_source,
        entry_index=inv.entry.index,
        request_summary=f"{inv.entry.summary} | Apex {inv.call.qualified_name}",
        response_status=inv.entry.status,
        json_path=path,
        excerpt=None if value is None else mask_value(value),
    )


def _norm_id(v: Any) -> str:
    return str(v)[:15] if isinstance(v, str) else ""


def record_tenant_ids(rec: SObjectRecord) -> list[str]:
    ids: list[str] = []
    if rec.type == "Account" and isinstance(rec.fields.get("Id"), str):
        ids.append(_norm_id(rec.fields["Id"]))
    for k in _TENANT_KEYS:
        if isinstance(rec.fields.get(k), str):
            ids.append(_norm_id(rec.fields[k]))
    acc = rec.fields.get("Account")
    if isinstance(acc, dict) and isinstance(acc.get("Id"), str):
        ids.append(_norm_id(acc["Id"]))
    return [i for i in ids if i]


def _seller_internal(name: str) -> bool:
    return bool(_SELLER_INTERNAL.search(name.split(".")[-1]))


class LwcResponseAnalyzer:
    def __init__(self, actor: ActorContext, components: list[LwcComponent]):
        self.actor = actor
        self.components = components
        self._own_accounts = {_norm_id(a) for a in actor.account_ids}
        self._markers = [m for m in actor.other_tenant_markers if m]

    # ------------------------------------------------------------------ public API

    def analyze_capture(self, capture: HarCapture) -> tuple[list[Finding], list[ResponseInventory]]:
        findings: list[Finding] = []
        inventories: list[ResponseInventory] = []
        seen_methods: set[tuple[str, str]] = set()
        for entry in capture.entries:
            findings.extend(self._credential_scan(capture, entry))
            for call in entry.apex_calls:
                if call.state == "ERROR" or (call.state is None and entry.status >= 400):
                    findings.extend(self._error_leak(capture, entry, call))
                    continue
                inv = build_inventory(capture, entry, call)
                inventories.append(inv)
                key = (call.qualified_name, ",".join(sorted(inv.fields)))
                if key in seen_methods:
                    continue  # identical shape already analysed (repeated call)
                seen_methods.add(key)
                findings.extend(self._analyze_inventory(inv))
        return findings, inventories

    # ------------------------------------------------------------------ detectors

    def _components_for(self, call: ApexCall) -> list[LwcComponent]:
        return [c for c in self.components if c.uses_method(call.classname, call.method)]

    def _credential_scan(self, capture: HarCapture, entry: HarEntry) -> list[Finding]:
        out: list[Finding] = []
        if entry.response_json is None or entry.kind.value in ("STATIC",):
            return out
        hits = [h for h in scan_json(entry.response_json) if h.sclass == SensitivityClass.CREDENTIAL]
        if not hits:
            return out
        ev = [
            EvidenceRef(
                kind=EvidenceKind.HTTP,
                description=f"{h.rule} at {h.path}",
                source=capture.source,
                entry_index=entry.index,
                request_summary=entry.summary,
                response_status=entry.status,
                json_path=h.path,
                excerpt=h.masked,
            )
            for h in hits[:6]
        ]
        by_value = any(h.basis == "value" for h in hits)
        asset = f"{entry.host}{entry.path}"
        out.append(
            new_finding(
                rule_id="LWC-RESP-001",
                title="Credential or token material returned in a server response",
                description=(
                    f"The response of {entry.summary} contains {len(hits)} value(s) that look like credentials/tokens "
                    f"(e.g. {hits[0].rule} at {hits[0].path}). Data returned to the browser is visible in DevTools/HAR "
                    "even if the component never renders it."
                ),
                category=Category.DATA_EXPOSURE,
                mode=AuditMode.BLACK_BOX,
                kind=FindingKind.VULNERABILITY,
                state=ValidationState.DETECTED,
                state_reason="Pattern detected in captured HTTP response; exposure to an unauthorised party not yet validated",
                asset=asset,
                method=entry.path,
                severity=Severity.CRITICAL if by_value else Severity.HIGH,
                impact="Leaked credentials/tokens can allow account takeover or unauthorised API access.",
                likelihood=Likelihood.HIGH if by_value else Likelihood.MEDIUM,
                recommendation="Never return secrets or tokens to the client. Remove the field from the server response and rotate any exposed secret.",
                remediation="Return only the properties the UI needs (DTO), keep secrets in Named/External Credentials or server-side only, and rotate exposed values.",
                evidence=ev,
                references=[refs.OWASP_API3_BOPLA, refs.SECURE_CODING_GUIDE],
                limitations=["Detected by name/value pattern; false positives are possible (e.g. non-secret fields named like secrets)."],
                produced_by=AGENT,
                tags=["data-exposure", "credentials"],
            )
        )
        return out

    def _error_leak(self, capture: HarCapture, entry: HarEntry, call: ApexCall) -> list[Finding]:
        blob = json.dumps(call.error, default=str) if call.error else entry.response_body[:4000]
        leaks = find_error_leaks(blob)
        if not leaks:
            return []
        ev = EvidenceRef(
            kind=EvidenceKind.HTTP,
            description="Error details returned to the client: " + "; ".join(d for d, _ in leaks),
            source=capture.source,
            entry_index=entry.index,
            request_summary=f"{entry.summary} | Apex {call.qualified_name}",
            response_status=entry.status,
            json_path=call.return_path.replace("returnValue", "error") if call.state == "ERROR" else "$",
            excerpt=leaks[0][1][:160],
        )
        return [
            new_finding(
                rule_id="LWC-RESP-005",
                title=f"Exception details leaked by {call.qualified_name}",
                description=(
                    f"The call to {call.qualified_name} failed and the response includes internal details: "
                    + ", ".join(d for d, _ in leaks)
                    + ". Error payloads are delivered to the browser and expose implementation details."
                ),
                category=Category.ERROR_HANDLING,
                mode=AuditMode.BLACK_BOX,
                kind=FindingKind.HARDENING,
                state=ValidationState.DETECTED,
                state_reason="Internal error details present in captured response",
                asset=call.classname,
                method=call.qualified_name,
                severity=Severity.LOW,
                impact="Reveals class names, line numbers, queries or schema that help an attacker tailor injection and authorization attacks.",
                recommendation="Return generic error messages to the client and log details server-side.",
                remediation="Catch exceptions and throw `AuraHandledException` with a sanitised message; never forward `getMessage()`, stack traces or SOQL text.",
                evidence=[ev],
                references=[refs.OWASP_ERROR_HANDLING, refs.OWASP_A05],
                produced_by=AGENT,
                tags=["error-handling"],
            )
        ]

    def _analyze_inventory(self, inv: ResponseInventory) -> list[Finding]:
        call = inv.call
        comps = self._components_for(call)
        have_source = bool(comps)
        out: list[Finding] = []

        # classify each response field
        sensitive: dict[str, tuple[SensitivityClass, str, Any]] = {}
        for name, rf in inv.fields.items():
            by_name = classify_name(name)
            by_value = classify_value(rf.sample)
            if by_value:
                sensitive[name] = (by_value[0], by_value[1], rf.sample)
            elif by_name and rf.sample not in (None, ""):
                sensitive[name] = (by_name[0], by_name[1], rf.sample)

        def used(name: str) -> bool | None:
            if not have_source:
                return None
            if any(c.uses_field(name) for c in comps):
                return True
            # dynamic access (record[field]) makes "unused" unprovable -> unknown
            return None if any(c.dynamic_access for c in comps) else False

        # ---- cross-tenant (foreign tenant) data -------------------------------------------------
        out.extend(self._cross_tenant(inv))

        # ---- sensitive fields not used by the UI ------------------------------------------------
        seller_internal: list[str] = []
        other_sensitive: list[str] = []
        unknown_usage: list[str] = []
        for name, (sclass, _rule, _v) in sensitive.items():
            if sclass == SensitivityClass.CREDENTIAL:
                continue  # handled by LWC-RESP-001
            u = used(name)
            if u is None:
                unknown_usage.append(name)
            elif u is False:
                if _seller_internal(name) or sclass == SensitivityClass.INTERNAL:
                    seller_internal.append(name)
                else:
                    other_sensitive.append(name)

        if seller_internal:
            out.append(self._unused_finding(inv, comps, seller_internal, sensitive, internal=True))
        if other_sensitive:
            out.append(self._unused_finding(inv, comps, other_sensitive, sensitive, internal=False))
        if unknown_usage:
            out.append(self._unknown_usage_finding(inv, unknown_usage, sensitive))

        # ---- generic over-fetching ---------------------------------------------------------------
        if have_source:
            unused_plain = [n for n in inv.fields if n not in sensitive and used(n) is False and not n.lower().endswith("id")]
            if len(unused_plain) >= 3:
                out.append(self._overfetch_finding(inv, comps, unused_plain))
        return out

    # ------------------------------------------------------------------ finding builders

    def _unused_finding(self, inv, comps, names, sensitive, *, internal: bool) -> Finding:
        call = inv.call
        classes = sorted({sensitive[n][0].value for n in names})
        sev = Severity.MEDIUM if internal and any(_seller_internal(n) for n in names) else Severity.LOW
        if not internal and any(sensitive[n][0] in (SensitivityClass.FINANCIAL, SensitivityClass.PII) for n in names):
            sev = Severity.MEDIUM
        ev = [
            _evidence(inv, inv.fields[n].paths[0], sensitive[n][2], f"Field '{n}' ({sensitive[n][1]}) present in response, not referenced by LWC")
            for n in names[:8]
        ]
        for c in comps[:2]:
            ev.append(
                EvidenceRef(
                    kind=EvidenceKind.CODE,
                    description=f"LWC '{c.name}' imports {call.qualified_name} but never references: {', '.join(names[:8])}",
                    source=c.js_path,
                    file=c.js_path,
                    line_start=next((s.line for s in c.call_sites if s.method == call.method), None),
                )
            )
        who = "seller-internal / system" if internal else "personal, financial or customer-specific"
        return new_finding(
            rule_id="LWC-RESP-002",
            title=f"{call.qualified_name} returns {who} fields the LWC does not use",
            description=(
                f"The response of {call.qualified_name} (HAR entry {inv.entry.index}) includes {len(names)} sensitive field(s) "
                f"({', '.join(names[:8])}) that the consuming LWC ({', '.join(c.name for c in comps)}) never references. "
                "They are not rendered, but they are delivered to the browser and readable in DevTools/HAR."
            ),
            category=Category.DATA_EXPOSURE,
            mode=AuditMode.BLACK_BOX,
            kind=FindingKind.VULNERABILITY,
            state=ValidationState.POTENTIAL,
            state_reason=(
                "Server returns data not required by the UI; whether the end user is entitled to this data "
                "(business authorization) must be confirmed"
            ),
            asset=call.classname,
            method=call.qualified_name,
            severity=sev,
            impact=(
                "Customers can read commercial margins/costs or internal metadata that were meant to stay hidden, "
                "enabling price negotiation leverage and reconnaissance."
                if internal
                else "Personal/financial/customer-specific data is exposed beyond what the UI needs (data minimisation breach)."
            ),
            likelihood=Likelihood.HIGH,
            recommendation="Return only the fields the component needs; apply Field-Level Security and strip unauthorised fields server-side.",
            remediation=(
                "Replace SELECT of whole records / returning sObjects by a DTO with only the displayed fields, query with "
                "`WITH USER_MODE` or wrap results in `Security.stripInaccessible(AccessType.READABLE, ...)`, and remove "
                "seller-internal fields from the customer-facing permission sets (FLS)."
            ),
            evidence=ev,
            references=[refs.OWASP_API3_BOPLA, refs.APEX_ENFORCE_SECURITY, refs.AURA_ENABLED],
            limitations=[
                "'Used by the component' is derived by name from the LWC source (static, heuristic); dynamic property access "
                "(record[field]) or child components may use fields we cannot see.",
                "Authorization of the user over these fields is not established here; confirm with the field owner or validate with two users.",
            ],
            produced_by=AGENT,
            tags=["lwc-response", "unused-fields", *classes],
            attributes={"fields": names, "classes": classes, "components": [c.name for c in comps]},
        )

    def _unknown_usage_finding(self, inv, names, sensitive) -> Finding:
        call = inv.call
        ev = [_evidence(inv, inv.fields[n].paths[0], sensitive[n][2], f"Field '{n}' ({sensitive[n][1]})") for n in names[:8]]
        return new_finding(
            rule_id="LWC-RESP-003",
            title=f"{call.qualified_name} returns sensitive-looking fields; usage by the UI unknown",
            description=(
                f"The response of {call.qualified_name} contains sensitive-looking fields ({', '.join(names[:8])}). "
                "Without the LWC source it is not possible to tell whether they are displayed or whether the user is entitled to them."
            ),
            category=Category.DATA_EXPOSURE,
            mode=AuditMode.BLACK_BOX,
            kind=FindingKind.INSUFFICIENT_INFO,
            state=ValidationState.VALIDATION_REQUIRED,
            state_reason="Need LWC source or UI observation + authorization context to decide",
            asset=call.classname,
            method=call.qualified_name,
            severity=Severity.LOW,
            impact="If these fields are not meant for this user they constitute excessive data exposure.",
            likelihood=Likelihood.UNKNOWN,
            recommendation="Provide the consuming LWC source (or compare with the rendered UI) and confirm the user's entitlement to each field.",
            remediation="If not required by the UI or the user's role, remove the fields from the Apex response.",
            evidence=ev,
            references=[refs.OWASP_API3_BOPLA],
            limitations=["No LWC source available for this Apex method: cannot compare returned vs used data."],
            produced_by=AGENT,
            tags=["lwc-response", "needs-source"],
            attributes={"fields": names},
        )

    def _overfetch_finding(self, inv, comps, names) -> Finding:
        call = inv.call
        return new_finding(
            rule_id="LWC-RESP-006",
            title=f"{call.qualified_name} returns {len(names)} fields the LWC never uses (over-fetching)",
            description=(
                f"{len(names)} non-sensitive fields returned by {call.qualified_name} are not referenced by "
                f"{', '.join(c.name for c in comps)}: {', '.join(names[:10])}."
            ),
            category=Category.DATA_EXPOSURE,
            mode=AuditMode.BLACK_BOX,
            kind=FindingKind.HARDENING,
            state=ValidationState.DETECTED,
            state_reason="Field-level diff between response and LWC source",
            asset=call.classname,
            method=call.qualified_name,
            severity=Severity.INFO,
            impact="Unneeded data increases exposure surface and payload size; future sensitive fields added to the object will leak automatically.",
            recommendation="Select/return only needed fields (DTO).",
            remediation="Introduce a DTO or an explicit SELECT list limited to what the component renders.",
            evidence=[_evidence(inv, inv.fields[n].paths[0], inv.fields[n].sample, f"Unused field '{n}'") for n in names[:6]],
            references=[refs.OWASP_API3_BOPLA],
            limitations=["Heuristic name-based comparison with LWC source."],
            produced_by=AGENT,
            tags=["lwc-response", "over-fetching"],
            attributes={"fields": names},
        )

    def _cross_tenant(self, inv: ResponseInventory) -> list[Finding]:
        call = inv.call
        foreign: list[tuple[SObjectRecord, list[str]]] = []
        if self._own_accounts:
            for rec in inv.records:
                tenants = record_tenant_ids(rec)
                if tenants and not (set(tenants) & self._own_accounts):
                    foreign.append((rec, tenants))
        marker_hits: list[tuple[str, str, Any]] = []
        if self._markers:
            low_markers = [m.lower() for m in self._markers]
            for path, key, value in iter_leaves(call.return_value, call.return_path):
                if isinstance(value, str):
                    lv = value.lower()
                    if any(m in lv for m in low_markers) or (looks_like_sf_id(value) and _norm_id(value) in {_norm_id(m) for m in self._markers}):
                        marker_hits.append((path, key, value))
        if not foreign and not marker_hits:
            return []
        ev: list[EvidenceRef] = []
        for rec, tenants in foreign[:5]:
            ev.append(_evidence(inv, rec.path, tenants[0], f"Record of type {rec.type} belongs to account {mask_value(tenants[0])}, not to the calling user's account(s)"))
        for path, key, value in marker_hits[:5]:
            ev.append(_evidence(inv, path, value, f"Known ACCOUNT_B marker found in response at '{key}'"))
        return [
            new_finding(
                rule_id="LWC-RESP-004",
                title=f"{call.qualified_name} returns data that belongs to another account/tenant",
                description=(
                    f"For actor {self.actor.label}, the response of {call.qualified_name} (HAR entry {inv.entry.index}) contains "
                    f"{len(foreign)} record(s) whose Account differs from the user's account(s) and {len(marker_hits)} known foreign-tenant marker(s)."
                ),
                category=Category.CROSS_TENANT,
                mode=AuditMode.BLACK_BOX,
                kind=FindingKind.VULNERABILITY,
                state=ValidationState.POTENTIAL,
                state_reason="Foreign-tenant identifiers observed in the user's own traffic; needs validation with two test users",
                asset=call.classname,
                method=call.qualified_name,
                severity=Severity.HIGH,
                impact="One customer may be able to read orders, prices or contacts of another customer (cross-tenant data leakage).",
                likelihood=Likelihood.HIGH,
                recommendation="Validate with USER_A/USER_B using synthetic data. Filter by the caller's account on the server.",
                remediation=(
                    "Derive the account from the authenticated user on the server (never from a client parameter), enforce "
                    "sharing (`with sharing`, OWD, sharing rules / Experience Cloud sharing sets) and query `WITH USER_MODE`."
                ),
                evidence=ev,
                references=[refs.OWASP_API1_BOLA, refs.OWASP_A01],
                limitations=[
                    "Based on the actor context supplied (account Ids / markers). If the supplied context is incomplete the result may be a false positive.",
                    "The HAR shows the data was delivered; it does not by itself prove the user is not entitled (e.g. shared accounts).",
                ],
                produced_by=AGENT,
                tags=["cross-tenant", "lwc-response"],
                attributes={"foreign_records": len(foreign), "marker_hits": len(marker_hits)},
            )
        ]

    # ------------------------------------------------------------------ queries used by agents/UI

    @staticmethod
    def summarize(inventories: list[ResponseInventory]) -> list[dict[str, Any]]:
        grouped: dict[str, list[ResponseInventory]] = defaultdict(list)
        for inv in inventories:
            grouped[inv.call.qualified_name].append(inv)
        out = []
        for name, invs in grouped.items():
            fields = sorted({f for i in invs for f in i.fields})
            out.append({"method": name, "calls": len(invs), "fields": fields, "sobjects": sorted({t for i in invs for t in i.sobject_types})})
        return out


__all__ = ["LwcResponseAnalyzer", "ResponseInventory", "build_inventory", "template_path", "record_tenant_ids"]
