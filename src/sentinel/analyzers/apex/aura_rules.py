"""Security rules for ``@AuraEnabled`` Apex methods (priority area).

Every rule produces a *potential* finding with concrete code evidence. ``with sharing`` is treated as one
signal among several, never as proof of safety: business authorization, CRUD/FLS and execution
context are assessed separately.
"""

from __future__ import annotations

import re

from sentinel.analyzers.apex.model import ApexClass, ApexMethod
from sentinel.analyzers.apex.security import (
    ApexIndex,
    MethodFacts,
    QueryFact,
    analyze_method,
    is_business_param,
    is_id_param,
)
from sentinel.analyzers.har.models import ApexCall
from sentinel.analyzers.sensitivity import SensitivityClass, classify_name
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
from sentinel.domain.models import EvidenceRef, Finding

AGENT = AgentId.AURA_ENABLED
_PRIMITIVES = {"void", "string", "integer", "long", "decimal", "double", "boolean", "id", "date", "datetime", "object"}
_TENANT_FIELDS = re.compile(r"^(accountid|account__c|contactid|ownerid|customer__c|dealer__c|parentid)$", re.I)


def _excerpt_lines(source: str, line: int, span: int = 1) -> str:
    lines = source.split("\n")
    lo, hi = max(0, line - 1), min(len(lines), line - 1 + span)
    return " ".join(x.strip() for x in lines[lo:hi])[:240]


def code_evidence(cls: ApexClass | None, method: ApexMethod, line: int, desc: str) -> EvidenceRef:
    src = cls.source if cls else ""
    return EvidenceRef(
        kind=EvidenceKind.CODE,
        description=desc,
        source=method.file,
        file=method.file,
        line_start=line,
        line_end=line,
        excerpt=_excerpt_lines(src, line) if src else None,
    )


def _downgrade(sev: Severity) -> Severity:
    order = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    return order[max(0, order.index(sev) - 1)]


class AuraEnabledAnalyzer:
    def __init__(self, index: ApexIndex, observed: dict[str, list[tuple[str, ApexCall]]] | None = None):
        self.index = index
        self.observed = observed or {}  # "Class.method" -> [(har source, call)]
        self.facts: dict[str, MethodFacts] = {}

    # ------------------------------------------------------------------ driver

    def analyze(self) -> list[Finding]:
        findings: list[Finding] = []
        sharing_reported: set[str] = set()
        for m in self.index.aura_methods():
            facts = analyze_method(m, self.index)
            self.facts[m.qualified_name] = facts
            cls = self.index.class_of(m)
            findings += self._bola(m, cls, facts)
            findings += self._soql_injection(m, cls, facts)
            findings += self._crud_fls(m, cls, facts)
            findings += self._business_params(m, cls, facts)
            findings += self._exposure(m, cls, facts)
            findings += self._error_detail(m, cls)
            if cls and cls.name not in sharing_reported:
                f = self._sharing(cls)
                if f:
                    sharing_reported.add(cls.name)
                    findings.append(f)
        return findings

    # ------------------------------------------------------------------ helpers

    def _observed_evidence(self, m: ApexMethod, param_names: list[str]) -> list[EvidenceRef]:
        ev = []
        for source, call in self.observed.get(m.qualified_name, [])[:3]:
            shown = {k: mask_value(v) for k, v in call.params.items() if k in param_names or not param_names}
            ev.append(
                EvidenceRef(
                    kind=EvidenceKind.HTTP,
                    description=f"Browser invoked {m.qualified_name} with client-supplied params {shown}",
                    source=source,
                    entry_index=call.entry_index,
                    request_summary=f"Apex {m.qualified_name}",
                    json_path="$.actions[*].params.params" if call.action_id else "$.params",
                )
            )
        return ev

    def _enforcement_text(self, cls: ApexClass | None, q: QueryFact | None = None) -> str:
        share = cls.sharing_label if cls else "unknown sharing"
        mode = "query uses WITH USER_MODE/SECURITY_ENFORCED" if q and q.query.user_mode else "no user-mode enforcement on the query"
        return f"{share}; {mode}"

    # ------------------------------------------------------------------ rules

    def _bola(self, m: ApexMethod, cls: ApexClass | None, facts: MethodFacts) -> list[Finding]:
        unguarded = bool(facts.ownership_guards) is False
        cand_queries = [q for q in facts.queries if q.tainted_binds and not q.user_scoped and not q.query.dynamic]
        # `insert` of new records is not an object-level authorization problem by itself (see limitations)
        cand_dml = [d for d in facts.dml if d.tainted_target and d.dml.kind in ("update", "delete", "upsert", "merge", "undelete")]
        if not (unguarded and (cand_queries or cand_dml)):
            return []
        id_params = [p.name for p in m.params if is_id_param(p.type, p.name)] or [p.name for p in m.params]

        selector_fields = sorted({f for q in cand_queries for f, _v in q.tainted_binds})
        object_level = any(f.lower() == "id" or f.lower().endswith("id") and not _TENANT_FIELDS.match(f) for f in selector_fields)
        tenant_selector = any(_TENANT_FIELDS.match(f) for f in selector_fields)
        writes = cand_dml
        # the sharing mode that matters is the one of the class that actually runs the query/DML
        origins = [self.index.class_of(x.origin) for x in (*cand_queries, *cand_dml)]
        origin_sharing = sorted({(o.sharing_label if o else "unknown") for o in origins})
        all_with = all(o is not None and o.sharing == "with" for o in origins)
        sharing = "with" if all_with else (cls.sharing if cls and cls.sharing != "with" else "mixed")
        enforced = all_with and bool(cand_queries) and all(q.query.user_mode for q in cand_queries) and not writes

        sev = Severity.HIGH
        if writes and not all_with:
            sev = Severity.CRITICAL
        if enforced:
            sev = _downgrade(sev)

        ev: list[EvidenceRef] = []
        for q in cand_queries[:3]:
            ev.append(code_evidence(self.index.class_of(q.origin), q.origin, q.query.line, f"SOQL filters on client-controlled value(s) {q.tainted_binds} with no ownership scoping ({self._enforcement_text(cls, q)})"))
        for d in writes[:3]:
            ev.append(code_evidence(self.index.class_of(d.origin), d.origin, d.dml.line, f"{d.dml.kind.upper()} on a record built from client-controlled parameter(s)"))
        ev.append(code_evidence(cls, m, m.line_start, f"@AuraEnabled entry point {m.qualified_name}({', '.join(f'{p.type} {p.name}' for p in m.params)})"))
        obs_ev = self._observed_evidence(m, id_params)
        ev.extend(obs_ev)

        title_kind = "tenant selector controlled by the client" if tenant_selector and not object_level else "client-controlled record Id"
        write_txt = " and modifies/deletes data" if writes else ""
        return [
            new_finding(
                rule_id="AURA-BOLA-001",
                title=f"{m.qualified_name}: {title_kind} without ownership check (possible IDOR/BOLA)",
                description=(
                    f"{m.qualified_name} receives {', '.join(id_params)} from the browser and uses it to "
                    f"{'query' if cand_queries else 'build'} records{write_txt} without tying the record to the calling user "
                    "(no WHERE bound to UserInfo/user's Account/Contact and no ownership guard in the method or its callees). "
                    f"Effective sharing of the code that runs the data access: {', '.join(origin_sharing)}. A user who changes the parameter in the request may reach "
                    "records of other users/accounts. A frontend filter is not a security boundary."
                ),
                category=Category.IDOR_BOLA,
                mode=AuditMode.WHITE_BOX,
                kind=FindingKind.VULNERABILITY,
                state=ValidationState.VALIDATION_REQUIRED if obs_ev else ValidationState.POTENTIAL,
                state_reason=(
                    "Static analysis: client-controlled identifier reaches SOQL/DML without ownership check"
                    + ("; a real invocation exists in the HAR so a controlled USER_A/USER_B test can be designed" if obs_ev else "")
                ),
                asset=m.class_name,
                method=m.qualified_name,
                severity=sev,
                impact=(
                    "Access (or modification) of orders/accounts/contacts belonging to other customers: confidentiality and integrity breach "
                    "across tenants of the B2B portal."
                ),
                likelihood=Likelihood.HIGH if not enforced else Likelihood.MEDIUM,
                recommendation=(
                    "Authorise every record access on the server: derive the account/contact from the authenticated user and "
                    "verify the requested record belongs to it."
                ),
                remediation=(
                    "Look up the caller's AccountId from User/Contact (UserInfo.getUserId()), add it to the WHERE clause "
                    "(`WHERE Id = :orderId AND AccountId = :callerAccountId`) or reject with an AuraHandledException; "
                    "use `with sharing` + `WITH USER_MODE` + sharing model that matches the portal; never trust accountId sent by the LWC."
                ),
                evidence=ev,
                references=[refs.OWASP_API1_BOLA, refs.OWASP_A01, refs.APEX_SHARING, refs.AURA_ENABLED],
                limitations=[
                    "Static, intra-project analysis (max 3 call levels). Ownership enforced through sharing rules, OWD or code not provided is not visible here.",
                    "Not confirmed: requires a controlled two-user test (Phase 3 validation engine) to prove cross-account access.",
                ]
                + (["Class uses 'with sharing' and USER_MODE: effective exposure depends on the org sharing model (needs metadata)."] if enforced else []),
                produced_by=AGENT,
                tags=["aura-enabled", "idor", "bola", *(["write"] if writes else ["read"])],
                attributes={
                    "params": id_params,
                    "selector_fields": selector_fields,
                    "sharing": sharing,
                    "origin_sharing": origin_sharing,
                    "has_write": bool(writes),
                    "observed_in_har": bool(obs_ev),
                },
            )
        ]

    def _soql_injection(self, m: ApexMethod, cls: ApexClass | None, facts: MethodFacts) -> list[Finding]:
        bad = [q for q in facts.queries if q.query.dynamic and q.dynamic_tainted and not q.dynamic_escaped]
        if not bad:
            return []
        ev = [code_evidence(self.index.class_of(q.origin), q.origin, q.query.line, f"Dynamic query concatenates client-controlled data: {q.query.text[:140]}") for q in bad[:3]]
        ev.extend(self._observed_evidence(m, []))
        return [
            new_finding(
                rule_id="APEX-SOQLI-001",
                title=f"{m.qualified_name}: dynamic SOQL built from client input (possible SOQL injection)",
                description=(
                    f"{m.qualified_name} passes a string that concatenates client-controlled value(s) to Database.query without "
                    "bind variables or String.escapeSingleQuotes. An attacker can alter the query logic to read additional records/fields."
                ),
                category=Category.INJECTION,
                mode=AuditMode.WHITE_BOX,
                kind=FindingKind.VULNERABILITY,
                state=ValidationState.POTENTIAL,
                state_reason="Tainted concatenation into Database.query detected statically",
                asset=m.class_name,
                method=m.qualified_name,
                severity=Severity.HIGH,
                impact="Data disclosure beyond the intended filter; possible bypass of record scoping logic.",
                likelihood=Likelihood.MEDIUM,
                recommendation="Use static SOQL with bind variables or Database.queryWithBinds.",
                remediation="Replace concatenation with `:bindVariable` or `Database.queryWithBinds(query, binds, AccessLevel.USER_MODE)`; if unavoidable use String.escapeSingleQuotes for string literals and an allow-list for identifiers.",
                evidence=ev,
                references=[refs.APEX_SOQL_INJECTION, refs.OWASP_A03],
                limitations=["Flow-insensitive taint tracking; sanitisation done in helper classes outside the analysed files may not be recognised."],
                produced_by=AGENT,
                tags=["aura-enabled", "soql-injection"],
            )
        ]

    def _crud_fls(self, m: ApexMethod, cls: ApexClass | None, facts: MethodFacts) -> list[Finding]:
        q_bad = [q for q in facts.queries if not q.crud_enforced]
        d_bad = [d for d in facts.dml if not d.crud_enforced]
        if not q_bad and not d_bad:
            return []
        ev = [code_evidence(self.index.class_of(q.origin), q.origin, q.query.line, f"SOQL without WITH USER_MODE / SECURITY_ENFORCED / stripInaccessible / isAccessible: {q.query.text[:120]}") for q in q_bad[:3]]
        ev += [code_evidence(self.index.class_of(d.origin), d.origin, d.dml.line, f"{d.dml.kind.upper()} without user-mode / CRUD check") for d in d_bad[:3]]
        return [
            new_finding(
                rule_id="AURA-CRUD-001",
                title=f"{m.qualified_name}: object/field permissions not enforced (CRUD/FLS)",
                description=(
                    f"{m.qualified_name} reaches {len(q_bad)} query(ies) and {len(d_bad)} DML operation(s) that run in system mode regarding "
                    f"CRUD/FLS ({cls.sharing_label if cls else '?'} only controls record sharing, not object/field permissions). "
                    "Fields the user is not allowed to read can be returned to the browser."
                ),
                category=Category.CRUD_FLS,
                mode=AuditMode.WHITE_BOX,
                kind=FindingKind.VULNERABILITY,
                state=ValidationState.POTENTIAL,
                state_reason="No user-mode / stripInaccessible / Schema describe check found on the call path",
                asset=m.class_name,
                method=m.qualified_name,
                severity=Severity.MEDIUM,
                impact="Users may read or write fields/objects that their profile and permission sets deny.",
                likelihood=Likelihood.MEDIUM,
                recommendation="Enforce CRUD/FLS on every query and DML reachable from @AuraEnabled methods.",
                remediation="Use `WITH USER_MODE` in SOQL, `AccessLevel.USER_MODE` / `as user` on DML, or `Security.stripInaccessible`.",
                evidence=ev,
                references=[refs.APEX_ENFORCE_SECURITY, refs.APEX_USER_MODE],
                limitations=["Checks done in classes that were not provided to the analyzer are not visible."],
                produced_by=AGENT,
                tags=["aura-enabled", "crud-fls"],
            )
        ]

    def _business_params(self, m: ApexMethod, cls: ApexClass | None, facts: MethodFacts) -> list[Finding]:
        if not facts.business_assignments or not facts.dml:
            return []
        unchecked = [b for b in facts.business_assignments if not any(w in facts.param_checks for w in re.findall(r"[A-Za-z_]\w*", b[1]))]
        if not unchecked:
            return []
        ev = [code_evidence(self.index.class_of(o), o, line, f"Client-supplied value assigned to {lhs} (= {rhs[:60]}) and persisted without server-side validation") for lhs, rhs, line, o in unchecked[:4]]
        ev += self._observed_evidence(m, [p.name for p in m.params if is_business_param(p.name)])
        fields = sorted({b[0] for b in unchecked})
        return [
            new_finding(
                rule_id="AURA-BIZ-001",
                title=f"{m.qualified_name}: business values taken from the client and persisted without validation",
                description=(
                    f"{m.qualified_name} writes client-supplied value(s) into {', '.join(fields)} and performs DML. No server-side "
                    "validation, recalculation from trusted data (price book, product, order rules) or limit check was found."
                ),
                category=Category.BUSINESS_LOGIC,
                mode=AuditMode.WHITE_BOX,
                kind=FindingKind.VULNERABILITY,
                state=ValidationState.POTENTIAL,
                state_reason="Client-controlled monetary/status/quantity value reaches DML unchecked",
                asset=m.class_name,
                method=m.qualified_name,
                severity=Severity.HIGH,
                impact="Price, discount, quantity or status tampering (e.g. ordering at an arbitrary price, bypassing approval).",
                likelihood=Likelihood.HIGH,
                recommendation="Recalculate prices/discounts/totals on the server from trusted data; validate quantity and status transitions.",
                remediation="Accept only product Ids and quantities; compute UnitPrice/Discount from PricebookEntry/pricing rules; enforce limits and allowed state transitions in Apex.",
                evidence=ev,
                references=[refs.OWASP_API6, refs.OWASP_A04],
                limitations=["Validation implemented in triggers, flows or validation rules is not visible to this analyzer."],
                produced_by=AGENT,
                tags=["aura-enabled", "business-logic", "parameter-tampering"],
                attributes={"fields": fields},
            )
        ]

    def _exposure(self, m: ApexMethod, cls: ApexClass | None, facts: MethodFacts) -> list[Finding]:
        rtype = re.sub(r"^(list|set)<(.+)>$", r"\2", m.return_type.strip(), flags=re.I)
        if rtype.lower() in _PRIMITIVES:
            return []
        names: list[str] = []
        ev: list[EvidenceRef] = []
        dto = cls.dto_fields.get(rtype) if cls else None
        if dto:
            for f in dto:
                if f.aura_enabled and classify_name(f.name):
                    names.append(f.name)
                    ev.append(code_evidence(cls, m, f.line, f"@AuraEnabled DTO property '{f.name}' ({classify_name(f.name)[1]}) is part of the response"))
        else:
            for q in facts.queries:
                if q.query.dynamic:
                    continue
                if q.query.uses_fields_all:
                    names.append("FIELDS(ALL)")
                    ev.append(code_evidence(self.index.class_of(q.origin), q.origin, q.query.line, "SELECT FIELDS(ALL/STANDARD) returns every field to the client"))
                for f in q.query.fields:
                    c = classify_name(f)
                    if c and c[0] != SensitivityClass.CREDENTIAL:
                        names.append(f)
                        ev.append(code_evidence(self.index.class_of(q.origin), q.origin, q.query.line, f"Field '{f}' ({c[1]}) is selected and returned as {m.return_type}"))
        if not names:
            return []
        seller = [n for n in names if re.search(r"(cost|margin|markup|commission|wholesale|supplier|bonus)", n, re.I)]
        return [
            new_finding(
                rule_id="AURA-EXPOSE-001",
                title=f"{m.qualified_name} returns sensitive-looking fields to the browser",
                description=(
                    f"{m.qualified_name} returns {m.return_type} including {', '.join(sorted(set(names))[:8])}. Everything in the serialized "
                    "response reaches DevTools/HAR whether or not the LWC renders it. Verify the caller is entitled to each field."
                ),
                category=Category.DATA_EXPOSURE,
                mode=AuditMode.WHITE_BOX,
                kind=FindingKind.VULNERABILITY,
                state=ValidationState.POTENTIAL,
                state_reason="Sensitive-named fields are part of the Apex response contract (static)",
                asset=m.class_name,
                method=m.qualified_name,
                severity=Severity.MEDIUM if seller else Severity.LOW,
                impact="Commercial or personal data disclosed to users who should not see it.",
                likelihood=Likelihood.MEDIUM,
                recommendation="Return a minimal DTO with only displayed fields; strip inaccessible fields.",
                remediation="Use a dedicated DTO, remove seller-internal fields, and apply `Security.stripInaccessible(AccessType.READABLE, records)`.",
                evidence=ev[:6],
                references=[refs.OWASP_API3_BOPLA, refs.APEX_ENFORCE_SECURITY],
                limitations=["Name-based sensitivity heuristic; correlate with LWC-RESP findings from the HAR for runtime confirmation."],
                produced_by=AGENT,
                tags=["aura-enabled", "data-exposure"],
                attributes={"fields": sorted(set(names))},
            )
        ]

    def _error_detail(self, m: ApexMethod, cls: ApexClass | None) -> list[Finding]:
        if not m.leaks_exception_detail:
            return []
        text, line = m.leaks_exception_detail[0]
        return [
            new_finding(
                rule_id="AURA-ERR-001",
                title=f"{m.qualified_name} forwards exception details to the client",
                description=f"The method throws AuraHandledException built from internal exception data ({text}).",
                category=Category.ERROR_HANDLING,
                mode=AuditMode.WHITE_BOX,
                kind=FindingKind.HARDENING,
                state=ValidationState.DETECTED,
                state_reason="AuraHandledException carries exception message/stack",
                asset=m.class_name,
                method=m.qualified_name,
                severity=Severity.LOW,
                impact="Internal details (queries, field/class names) can be learned by an attacker.",
                recommendation="Log server-side and return a generic message.",
                remediation="`throw new AuraHandledException('Unable to process the request');` after logging the original exception.",
                evidence=[code_evidence(cls, m, line, "Exception data forwarded to the browser")],
                references=[refs.OWASP_ERROR_HANDLING],
                produced_by=AGENT,
                tags=["aura-enabled", "error-handling"],
            )
        ]

    def _sharing(self, cls: ApexClass) -> Finding | None:
        aura = [m for m in cls.methods if m.aura_enabled]
        if not aura or cls.sharing in ("with", "inherited"):
            return None
        has_data_access = any(self.facts.get(m.qualified_name) and (self.facts[m.qualified_name].queries or self.facts[m.qualified_name].dml) for m in aura)
        declared = cls.sharing == "without"
        ev = [
            EvidenceRef(
                kind=EvidenceKind.CODE,
                description=f"Class declaration: {cls.sharing_label}; @AuraEnabled methods: {', '.join(m.name for m in aura)}",
                source=cls.file,
                file=cls.file,
                line_start=cls.line,
                line_end=cls.line,
                excerpt=_excerpt_lines(cls.source, cls.line),
            )
        ]
        return new_finding(
            rule_id="AURA-SHARING-001",
            title=f"{cls.name}: @AuraEnabled controller {'declared without sharing' if declared else 'does not declare a sharing mode'}",
            description=(
                f"{cls.name} exposes {len(aura)} @AuraEnabled method(s) and is '{cls.sharing_label}'. Record-level sharing rules of the "
                "calling user may not be enforced for the queries it runs, so users can read records they could not see otherwise."
            ),
            category=Category.SHARING,
            mode=AuditMode.WHITE_BOX,
            kind=FindingKind.INSECURE_CONFIG,
            state=ValidationState.DETECTED,
            state_reason="Sharing keyword absent or 'without sharing' on a client-reachable controller",
            asset=cls.name,
            method=None,
            severity=Severity.MEDIUM if has_data_access else Severity.LOW,
            impact="Weakens record-level isolation; combined with client-controlled Ids it enables cross-account access.",
            likelihood=Likelihood.MEDIUM,
            recommendation="Declare `with sharing` (or `inherited sharing` with a with-sharing entry point) on controllers exposed to Aura/LWC.",
            remediation="Change to `public with sharing class ...` and use `WITH USER_MODE`. Justify and isolate any `without sharing` helper explicitly.",
            evidence=ev,
            references=[refs.APEX_SHARING],
            limitations=["Whether this matters depends on org-wide defaults and sharing rules (white-box metadata in Phase 2)."],
            produced_by=AGENT,
            tags=["sharing"],
        )
