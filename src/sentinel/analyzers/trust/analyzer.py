"""Client-to-Server Trust Analyzer.

Finds restrictions that exist in LWC JavaScript but are missing in the Apex method that receives the
call. General rule: the frontend is never a security boundary.
"""

from __future__ import annotations

import re

from sentinel.analyzers.apex.aura_rules import code_evidence
from sentinel.analyzers.apex.model import ApexMethod
from sentinel.analyzers.apex.security import (
    ApexIndex,
    MethodFacts,
    analyze_method,
    is_id_param,
    words,
)
from sentinel.analyzers.lwc_source import ApexCallSite, ClientCheck, LwcComponent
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

AGENT = AgentId.TRUST
_QTY = re.compile(r"(quantity|qty|units)", re.I)
_MONEY = re.compile(r"(price|amount|total|discount|rate|fee|tax|cost|margin)", re.I)


def _js_evidence(comp: LwcComponent, line: int, desc: str, excerpt: str | None = None) -> EvidenceRef:
    return EvidenceRef(
        kind=EvidenceKind.CODE,
        description=desc,
        source=comp.js_path,
        file=comp.js_path,
        line_start=line,
        line_end=line,
        excerpt=(excerpt or "")[:240] or None,
    )


class ClientServerTrustAnalyzer:
    def __init__(self, index: ApexIndex, components: list[LwcComponent]):
        self.index = index
        self.components = components
        self._facts: dict[str, MethodFacts] = {}

    def _facts_for(self, m: ApexMethod) -> MethodFacts:
        if m.qualified_name not in self._facts:
            self._facts[m.qualified_name] = analyze_method(m, self.index)
        return self._facts[m.qualified_name]

    def analyze(self) -> list[Finding]:
        out: list[Finding] = []
        for comp in self.components:
            for site in comp.call_sites:
                m = self.index.find(site.classname, site.method)
                if m is None or not m.aura_enabled:
                    continue
                facts = self._facts_for(m)
                out += self._ownership(comp, site, m, facts)
                out += self._business(comp, site, m, facts)
                out += self._quantity(comp, site, m, facts)
                out += self._permission(comp, site, m, facts)
        return out

    # -------------------------------------------------------------------------------------------

    def _ownership(self, comp: LwcComponent, site: ApexCallSite, m: ApexMethod, facts: MethodFacts) -> list[Finding]:
        checks = [c for c in comp.checks if c.kind == "ownership"]
        if not checks or facts.ownership_guards:
            return []
        sent_ids = [p for p in site.args if any(pp.name == p and is_id_param(pp.type, pp.name) for pp in m.params)]
        risky = [q for q in facts.queries if q.tainted_binds and not q.user_scoped] + [d for d in facts.dml if d.tainted_target]
        if not sent_ids or not risky:
            return []
        first = risky[0]
        line = first.query.line if hasattr(first, "query") else first.dml.line  # type: ignore[union-attr]
        origin = first.origin
        ev = [_js_evidence(comp, c.line, f"Ownership/account restriction implemented only in JavaScript ({comp.name})", c.text) for c in checks[:2]]
        ev.append(_js_evidence(comp, site.line, f"LWC sends {', '.join(sent_ids)} to {m.qualified_name}", site.snippet))
        ev.append(code_evidence(self.index.class_of(origin), origin, line, "Apex uses the received identifier without verifying ownership"))
        return [
            new_finding(
                rule_id="TRUST-001",
                title=f"{comp.name} → {m.qualified_name}: ownership restriction exists only in the LWC",
                description=(
                    f"The component {comp.name} restricts access by account/owner in JavaScript (line {checks[0].line}), but {m.qualified_name} "
                    f"trusts the {', '.join(sent_ids)} value sent by the client and performs no equivalent check. Calling the Apex method directly "
                    "(or editing the request) bypasses the restriction."
                ),
                category=Category.CLIENT_SIDE_TRUST,
                mode=AuditMode.WHITE_BOX,
                kind=FindingKind.VULNERABILITY,
                state=ValidationState.POTENTIAL,
                state_reason="Guard found in LWC and absent in Apex for the same identifier",
                asset=comp.name,
                method=m.qualified_name,
                severity=Severity.HIGH,
                impact="Cross-account data access by anyone able to craft Aura/LWC requests; UI restrictions give a false sense of security.",
                likelihood=Likelihood.HIGH,
                recommendation="Move the authorization check into Apex; treat all request parameters as untrusted.",
                remediation="Resolve the caller's account on the server and filter/verify in the SOQL/DML; keep the JS check only for UX.",
                evidence=ev,
                references=[refs.OWASP_API1_BOLA, refs.OWASP_A01, refs.AURA_ENABLED],
                limitations=["JS guards are detected by pattern (lines comparing accountId/ownerId/userId); semantic equivalence with Apex logic is not proven."],
                produced_by=AGENT,
                tags=["client-trust", "ownership"],
                attributes={"component": comp.name, "params": sent_ids},
            )
        ]

    def _business(self, comp: LwcComponent, site: ApexCallSite, m: ApexMethod, facts: MethodFacts) -> list[Finding]:
        sent = [p for p in site.args if _MONEY.search(p) and not _QTY.search(p)]
        if not sent:
            return []
        in_apex = [p.name for p in m.params if p.name in sent]
        if not in_apex:
            return []
        used = bool(facts.business_assignments) or any(d.tainted_target for d in facts.dml)
        if not used or any(p in facts.param_checks for p in in_apex):
            return []
        calc = [c for c in comp.checks if c.kind in ("price_calc", "discount_calc")]
        sev = Severity.HIGH if calc else Severity.MEDIUM
        ev = [_js_evidence(comp, c.line, f"Value computed in the browser ({c.symbol})", c.text) for c in calc[:2]]
        ev.append(_js_evidence(comp, site.line, f"LWC sends {', '.join(in_apex)} to {m.qualified_name}", site.snippet))
        first = facts.business_assignments[0] if facts.business_assignments else None
        if first:
            ev.append(code_evidence(self.index.class_of(first[3]), first[3], first[2], f"Apex persists client value into {first[0]} without validation"))
        return [
            new_finding(
                rule_id="TRUST-002",
                title=f"{comp.name} → {m.qualified_name}: price/discount decided by the browser",
                description=(
                    f"{comp.name} {'computes' if calc else 'sends'} {', '.join(in_apex)} on the client and {m.qualified_name} stores it without "
                    "recomputing or validating it against trusted server data."
                ),
                category=Category.CLIENT_SIDE_TRUST,
                mode=AuditMode.WHITE_BOX,
                kind=FindingKind.VULNERABILITY,
                state=ValidationState.POTENTIAL,
                state_reason="Monetary value originates in JS and is persisted unvalidated by Apex",
                asset=comp.name,
                method=m.qualified_name,
                severity=sev,
                impact="Price/discount tampering: customers can buy at arbitrary prices or grant themselves discounts.",
                likelihood=Likelihood.HIGH,
                recommendation="Compute prices, discounts and totals on the server from the price book/contract data.",
                remediation="Remove price/discount parameters from the Apex signature; look up PricebookEntry and discount rules server-side.",
                evidence=ev,
                references=[refs.OWASP_API6, refs.OWASP_A04],
                produced_by=AGENT,
                tags=["client-trust", "pricing"],
                attributes={"component": comp.name, "params": in_apex},
            )
        ]

    def _quantity(self, comp: LwcComponent, site: ApexCallSite, m: ApexMethod, facts: MethodFacts) -> list[Finding]:
        checks = [c for c in comp.checks if c.kind == "quantity"]
        qty_params = [p.name for p in m.params if _QTY.search(p.name) and p.name in site.args]
        if not checks or not qty_params:
            return []
        if any(p in facts.param_checks for p in qty_params):
            return []
        return [
            new_finding(
                rule_id="TRUST-003",
                title=f"{comp.name} → {m.qualified_name}: quantity limit enforced only in the LWC",
                description=f"{comp.name} limits {', '.join(qty_params)} in JavaScript (line {checks[0].line}); {m.qualified_name} never checks it.",
                category=Category.CLIENT_SIDE_TRUST,
                mode=AuditMode.WHITE_BOX,
                kind=FindingKind.VULNERABILITY,
                state=ValidationState.POTENTIAL,
                state_reason="Quantity restriction present in JS, absent in Apex",
                asset=comp.name,
                method=m.qualified_name,
                severity=Severity.MEDIUM,
                impact="Order quantity limits (stock, contractual maximums, per-customer caps) can be bypassed.",
                likelihood=Likelihood.MEDIUM,
                recommendation="Validate quantity limits in Apex.",
                remediation="Enforce min/max and stock rules server-side before DML.",
                evidence=[
                    _js_evidence(comp, checks[0].line, "Quantity limit in JavaScript", checks[0].text),
                    _js_evidence(comp, site.line, "Call to Apex", site.snippet),
                    code_evidence(self.index.class_of(m), m, m.line_start, f"{m.qualified_name} has no check on {', '.join(qty_params)}"),
                ],
                references=[refs.OWASP_API6],
                produced_by=AGENT,
                tags=["client-trust", "quantity"],
            )
        ]

    def _permission(self, comp: LwcComponent, site: ApexCallSite, m: ApexMethod, facts: MethodFacts) -> list[Finding]:
        checks = [c for c in comp.checks if c.kind == "permission"]
        if not checks or not facts.dml:
            return []
        server_check = any(re.search(r"checkpermission|haspermission|permissionset", i.name + i.text, re.I) for i in m.invocations) or any(
            re.search(r"profile|permission|role", c, re.I) for c, _ in m.if_conditions
        )
        if server_check:
            return []
        return [
            new_finding(
                rule_id="TRUST-004",
                title=f"{comp.name} → {m.qualified_name}: role/permission assumed by the LWC, not verified in Apex",
                description=f"{comp.name} gates the action by a client-side permission check (line {checks[0].line}) but {m.qualified_name} performs DML without verifying the user's permission.",
                category=Category.CLIENT_SIDE_TRUST,
                mode=AuditMode.WHITE_BOX,
                kind=FindingKind.VULNERABILITY,
                state=ValidationState.POTENTIAL,
                state_reason="Permission gate only in JS",
                asset=comp.name,
                method=m.qualified_name,
                severity=Severity.HIGH,
                impact="Privilege escalation: a low-privileged user can invoke privileged operations directly.",
                likelihood=Likelihood.MEDIUM,
                recommendation="Check permissions in Apex (custom permission / FeatureManagement.checkPermission, or user-mode DML).",
                remediation="Use `FeatureManagement.checkPermission('...')` or perform DML `as user`; deny by default.",
                evidence=[
                    _js_evidence(comp, checks[0].line, "Permission check in JavaScript", checks[0].text),
                    code_evidence(self.index.class_of(m), m, m.line_start, f"{m.qualified_name} performs DML with no permission verification"),
                ],
                references=[refs.OWASP_A01],
                produced_by=AGENT,
                tags=["client-trust", "privilege-escalation"],
            )
        ]


_ = (ClientCheck, words)  # re-exported for typing in callers
