"""Standard tools exposed to the agents. They wrap the deterministic analyzers/parsers; they never judge.

Conventions
* Every tool that surfaces a concrete fact registers it in the evidence ledger and returns its ``evidence_id``.
* Credential-like values are never returned (only the fact that the field exists and its class).
* Other values are returned as seen (the model needs ids/amounts to judge authorization); the LLM gateway still
  masks PII/secrets according to the audit's data policy before anything leaves the machine.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from sentinel.analyzers.apex.aura_rules import code_evidence
from sentinel.analyzers.apex.security import ApexIndex, analyze_method
from sentinel.analyzers.har.models import HarCapture, HarEntry
from sentinel.analyzers.har.search import HarSearch
from sentinel.analyzers.lwc_response.analyzer import build_inventory, record_tenant_ids
from sentinel.analyzers.sensitivity import SensitivityClass, classify_name, classify_value
from sentinel.core.redaction import mask_value, redact_headers, redact_text
from sentinel.domain.enums import AgentId, EvidenceKind
from sentinel.domain.models import EvidenceRef
from sentinel.runtime.models import ValidationProposal
from sentinel.runtime.tools import Tool, ToolContext, ToolError, ToolRegistry
from sentinel.skills.registry import load_skills


# ----------------------------------------------------------------------------- helpers
def _show(name: str, value: Any, limit: int = 160) -> Any:
    cls = classify_name(name)
    if cls and cls[0] == SensitivityClass.CREDENTIAL:
        return "[credential value withheld]"
    vcls = classify_value(value)
    if vcls and vcls[0] == SensitivityClass.CREDENTIAL:
        return "[credential value withheld]"
    if isinstance(value, str) and len(value) > limit:
        return value[:limit] + "..."
    return value


def _object_types(value: Any, acc: set[str] | None = None, depth: int = 0) -> set[str]:
    acc = set() if acc is None else acc
    if depth > 6:
        return acc
    if isinstance(value, dict):
        attrs = value.get("attributes")
        if isinstance(attrs, dict) and isinstance(attrs.get("type"), str):
            acc.add(attrs["type"])
        for v in value.values():
            _object_types(v, acc, depth + 1)
    elif isinstance(value, list):
        for v in value[:50]:
            _object_types(v, acc, depth + 1)
    return acc


def find_component(components: list, name: str):
    """Match by folder name, ignoring case and c-/kebab-case: orderList == c-order-list == order-list."""
    norm = name.strip().lower().removeprefix("c-").replace("-", "")
    return next((c for c in components if c.name.lower().replace("-", "") == norm), None)


def _json_type(v: Any) -> str:
    return "null" if v is None else "boolean" if isinstance(v, bool) else "number" if isinstance(v, int | float) else "string" if isinstance(v, str) else type(v).__name__


def _capture(tc: ToolContext, har: str | None) -> HarCapture:
    hars = tc.ctx.artifacts.hars
    if not hars:
        raise ToolError("no HAR traffic is available in this audit")
    if har is None:
        return hars[0]
    for h in hars:
        if h.source == har:
            return h
    raise ToolError(f"unknown HAR '{har}'. Available: {[h.source for h in hars]}")


def _entry(cap: HarCapture, index: int) -> HarEntry:
    for e in cap.entries:
        if e.index == index:
            return e
    raise ToolError(f"entry {index} not found in {cap.source}")


def _http_evidence(cap: HarCapture, e: HarEntry, desc: str, path: str | None = None, value: Any = None) -> EvidenceRef:
    return EvidenceRef(
        kind=EvidenceKind.HTTP, description=desc, source=cap.source, entry_index=e.index, request_summary=e.summary,
        response_status=e.status, json_path=path, excerpt=None if value is None else mask_value(value),
    )


def _index(tc: ToolContext) -> ApexIndex:
    if not tc.ctx.artifacts.apex_classes:
        raise ToolError("no Apex source is available in this audit (black-box mode or none supplied)")
    return tc.ctx.artifacts.apex_index


def _method(tc: ToolContext, qualified: str):
    idx = _index(tc)
    if "." not in qualified:
        raise ToolError("use the form ClassName.methodName")
    cls, meth = qualified.split(".", 1)
    m = idx.find(cls, meth)
    if m is None:
        raise ToolError(f"method {qualified} not found in the supplied Apex source")
    return idx, m


# ----------------------------------------------------------------------------- audit context
class NoArgs(BaseModel):
    pass


def t_audit_context(_: NoArgs, tc: ToolContext) -> dict:
    a, art = tc.ctx.audit, tc.ctx.artifacts
    actor = a.inputs.actor
    return {
        "audit_mode": a.mode.value,
        "actor": {"label": actor.label, "account_ids": actor.account_ids, "account_names": actor.account_names,
                  "other_tenant_markers_that_must_never_be_visible": actor.other_tenant_markers},
        "artifacts": {
            "har_files": [{"source": h.source, "entries": len(h.entries), "apex_calls": len(h.apex_calls())} for h in art.hars],
            "apex_classes": len(art.apex_classes), "lwc_components": len(art.lwc_components),
            "site_map_pages": len(art.sitemap.pages) if art.sitemap else 0,
        },
        "notes": art.notes[:10],
        "reminder": "The actor above is the ONLY user whose data is entitled. Judge every datum against that user.",
    }


# ----------------------------------------------------------------------------- HAR tools
class ListApexCallsArgs(BaseModel):
    class_filter: str | None = Field(default=None, description="substring of Class.method to filter")
    limit: int = Field(default=60, ge=1, le=200)


def t_har_list_apex_calls(a: ListApexCallsArgs, tc: ToolContext) -> dict:
    rows: list[dict] = []
    for cap in tc.ctx.artifacts.hars:
        for e in cap.entries:
            for ci, c in enumerate(e.apex_calls):
                if a.class_filter and a.class_filter.lower() not in c.qualified_name.lower():
                    continue
                rows.append({
                    "har": cap.source, "entry_index": e.index, "call_index": ci, "apex": c.qualified_name, "state": c.state,
                    "http_status": e.status, "params": {k: _show(k, v) for k, v in c.params.items()},
                    "returned_sobject_types": sorted(_object_types(c.return_value)), "cacheable": c.cacheable,
                })
    return {"total": len(rows), "calls": rows[: a.limit]}


class InventoryArgs(BaseModel):
    entry_index: int
    call_index: int = 0
    har: str | None = None
    max_fields: int = Field(default=80, ge=1, le=200)


def t_har_response_inventory(a: InventoryArgs, tc: ToolContext) -> dict:
    cap = _capture(tc, a.har)
    e = _entry(cap, a.entry_index)
    if a.call_index >= len(e.apex_calls):
        raise ToolError(f"entry {a.entry_index} has {len(e.apex_calls)} Apex call(s)")
    call = e.apex_calls[a.call_index]
    inv = build_inventory(cap, e, call)
    fields = []
    for name, rf in list(inv.fields.items())[: a.max_fields]:
        sample = rf.sample
        by_name, by_value = classify_name(name), classify_value(sample)
        sens = by_name or by_value
        ev = tc.add_evidence(_http_evidence(cap, e, f"Field '{name}' returned by {call.qualified_name}", rf.paths[0] if rf.paths else None, sample))
        fields.append({
            "name": name, "json_type": _json_type(sample), "sample": _show(name, sample), "occurrences": len(rf.paths),
            "sensitivity_hint": {"class": sens[0].value, "rule": sens[1]} if sens else None, "evidence_id": ev,
        })
    records: dict[str, dict] = {}
    for r in inv.records:
        info = records.setdefault(r.type or "?", {"count": 0, "tenant_ids_seen": set(), "sample_ids": []})
        info["count"] += 1
        info["tenant_ids_seen"].update(record_tenant_ids(r))
        rid = r.fields.get("Id")
        if isinstance(rid, str) and len(info["sample_ids"]) < 5:
            info["sample_ids"].append(rid)
    for info in records.values():
        info["tenant_ids_seen"] = sorted(info["tenant_ids_seen"])
    return {
        "apex": call.qualified_name, "state": call.state, "http_status": e.status,
        "request_params": {k: _show(k, v) for k, v in call.params.items()},
        "total_fields": len(inv.fields), "fields": fields, "records_by_type": records,
        "note": "sensitivity_hint is a name/value heuristic, NOT a verdict: decide whether THIS user may see the datum.",
    }


class RequestArgs(BaseModel):
    entry_index: int
    har: str | None = None


_SECURITY_HEADERS = {"content-type", "cache-control", "x-frame-options", "content-security-policy", "strict-transport-security",
                     "x-content-type-options", "access-control-allow-origin", "access-control-allow-credentials", "referrer-policy"}


def t_har_get_request(a: RequestArgs, tc: ToolContext) -> dict:
    cap = _capture(tc, a.har)
    e = _entry(cap, a.entry_index)
    req_headers = redact_headers([{"name": k, "value": v} for k, v in e.request_headers.items()])
    resp_headers = {k: v for k, v in e.response_headers.items() if k.lower() in _SECURITY_HEADERS}
    ev = tc.add_evidence(_http_evidence(cap, e, f"HTTP exchange {e.summary}"))
    return {
        "method": e.method, "url": redact_text(e.url), "status": e.status, "traffic_kind": e.kind.value,
        "query_keys": sorted(e.query), "request_header_names": [h["name"] for h in req_headers],
        "response_headers_of_interest": resp_headers, "set_cookie_flags": [
            {"name": c.name, "secure": c.secure, "http_only": c.http_only, "same_site": c.same_site} for c in e.set_cookies],
        "apex_calls": [{"apex": c.qualified_name, "params": {k: _show(k, v) for k, v in c.params.items()}, "state": c.state} for c in e.apex_calls],
        "evidence_id": ev,
    }


class HarSearchArgs(BaseModel):
    kind: Literal["object", "field", "method", "record_id", "sensitive", "keyword", "type"]
    query: str | None = Field(default=None, description="object/field/method name, record Id, keyword or JSON type; not needed for 'sensitive'")
    har: str | None = None
    limit: int = Field(default=40, ge=1, le=100)


def t_har_search(a: HarSearchArgs, tc: ToolContext) -> dict:
    cap = _capture(tc, a.har)
    s = HarSearch(cap)
    if a.kind != "sensitive" and not a.query:
        raise ToolError("'query' is required for this kind of search")
    q = a.query or ""
    hits = {"object": s.by_object, "field": s.by_field, "method": s.by_method, "record_id": s.by_record_id,
            "keyword": s.keyword, "type": s.by_type}.get(a.kind, lambda _q: s.sensitive())(q)
    out = []
    for h in hits[: a.limit]:
        e = _entry(cap, h.entry_index)
        ev = tc.add_evidence(_http_evidence(cap, e, f"HAR search {a.kind}='{q}' ({h.where})", h.json_path, h.masked_value or h.match))
        out.append({"entry_index": h.entry_index, "where": h.where, "json_path": h.json_path, "match": h.match, "masked_value": h.masked_value, "evidence_id": ev})
    return {"total_hits": len(hits), "hits": out}


# ----------------------------------------------------------------------------- LWC tools
def t_lwc_list(_: NoArgs, tc: ToolContext) -> dict:
    comps = tc.ctx.artifacts.lwc_components
    if not comps:
        raise ToolError("no LWC source is available in this audit")
    return {"components": [
        {"name": c.name, "apex_imports": sorted(f"{k}.{m}" for k, m in c.apex_imports.values()), "call_sites": len(c.call_sites),
         "client_checks": sorted({x.kind for x in c.checks}), "dynamic_field_access": c.dynamic_access} for c in comps]}


class LwcArgs(BaseModel):
    name: str
    include_source: bool = True


def _js_ev(comp, line: int, desc: str, excerpt: str | None) -> EvidenceRef:
    return EvidenceRef(kind=EvidenceKind.CODE, description=desc, source=comp.js_path, file=comp.js_path, line_start=line, line_end=line, excerpt=(excerpt or "")[:240] or None)


def t_lwc_get(a: LwcArgs, tc: ToolContext) -> dict:
    comp = find_component(tc.ctx.artifacts.lwc_components, a.name)
    if comp is None:
        raise ToolError(f"LWC component '{a.name}' not found. Use lwc_list_components")
    sites = [{"apex": f"{s.classname}.{s.method}", "style": s.style, "line": s.line, "args": s.args,
              "evidence_id": tc.add_evidence(_js_ev(comp, s.line, f"{comp.name} calls {s.classname}.{s.method}", s.snippet))} for s in comp.call_sites]
    checks = [{"kind": c.kind, "line": c.line, "text": c.text[:200], "symbol": c.symbol,
               "evidence_id": tc.add_evidence(_js_ev(comp, c.line, f"{comp.name}: client-side {c.kind} check", c.text))} for c in comp.checks]
    out: dict[str, Any] = {
        "name": comp.name, "js_file": comp.js_path, "apex_call_sites": sites, "client_side_checks": checks,
        "dynamic_field_access": comp.dynamic_access, "referenced_names": sorted(comp.referenced_names)[:120],
    }
    if a.include_source:
        lines = comp.js_source.splitlines()
        out["js_source_numbered"] = [f"{i}: {ln}" for i, ln in enumerate(lines[:220], 1)]
        if len(lines) > 220:
            out["js_source_truncated_after_line"] = 220
    return out


class LwcFieldsArgs(BaseModel):
    component: str
    fields: list[str] = Field(min_length=1, max_length=60)


def t_lwc_fields_used(a: LwcFieldsArgs, tc: ToolContext) -> dict:
    comp = find_component(tc.ctx.artifacts.lwc_components, a.component)
    if comp is None:
        raise ToolError(f"LWC component '{a.component}' not found")
    res = {}
    for f in a.fields:
        used = comp.uses_field(f)
        res[f] = "referenced" if used else ("unknown (component accesses properties dynamically)" if comp.dynamic_access else "not referenced")
    return {"component": comp.name, "fields": res,
            "caveat": "Name-based analysis of the JS/HTML source. 'not referenced' does not prove the value is not rendered by a child component."}


# ----------------------------------------------------------------------------- Apex tools
def t_apex_list(_: NoArgs, tc: ToolContext) -> dict:
    idx = _index(tc)
    return {"aura_enabled_methods": [
        {"method": m.qualified_name, "params": [f"{p.type} {p.name}" for p in m.params], "returns": m.return_type, "cacheable": m.cacheable,
         "class_sharing": (idx.class_of(m).sharing_label if idx.class_of(m) else "?"), "location": f"{m.file}:{m.line_start}"}
        for m in idx.aura_methods()]}


class MethodArgs(BaseModel):
    method: str = Field(description="ClassName.methodName")


def t_apex_get_method(a: MethodArgs, tc: ToolContext) -> dict:
    idx, m = _method(tc, a.method)
    cls = idx.class_of(m)
    lines = (cls.source if cls else "").splitlines()[m.line_start - 1 : m.line_end]
    ev = tc.add_evidence(code_evidence(cls, m, m.line_start, f"Source of {m.qualified_name}"))
    return {
        "method": m.qualified_name, "file": m.file, "class_sharing": cls.sharing_label if cls else "?", "aura_enabled": m.aura_enabled,
        "cacheable": m.cacheable, "params": [f"{p.type} {p.name}" for p in m.params], "returns": m.return_type,
        "source_numbered": [f"{m.line_start + i}: {ln}" for i, ln in enumerate(lines[:150])],
        "truncated": len(lines) > 150, "evidence_id": ev,
    }


def t_apex_taint(a: MethodArgs, tc: ToolContext) -> dict:
    idx, m = _method(tc, a.method)
    facts = analyze_method(m, idx)

    def origin(o) -> tuple[str, str]:
        c = idx.class_of(o)
        return o.qualified_name, (c.sharing_label if c else "?")

    queries = []
    for q in facts.queries:
        oname, sharing = origin(q.origin)
        ev = tc.add_evidence(code_evidence(idx.class_of(q.origin), q.origin, q.query.line, f"SOQL on {q.query.sobject} in {oname}"))
        queries.append({
            "sobject": q.query.sobject, "line": q.query.line, "soql": q.query.text[:240], "executed_in": oname, "effective_sharing": sharing,
            "reached_via": list(q.via), "where_fields_bound_to_client_input": [list(t) for t in q.tainted_binds], "scoped_to_current_user": q.user_scoped,
            "crud_fls_enforced": q.crud_enforced, "dynamic_soql_with_client_input": q.dynamic_tainted, "dynamic_soql_escaped": q.dynamic_escaped, "evidence_id": ev})
    dml = []
    for d in facts.dml:
        oname, sharing = origin(d.origin)
        ev = tc.add_evidence(code_evidence(idx.class_of(d.origin), d.origin, d.dml.line, f"{d.dml.kind} {d.dml.target} in {oname}"))
        dml.append({"kind": d.dml.kind, "target": d.dml.target, "line": d.dml.line, "executed_in": oname, "effective_sharing": sharing,
                    "target_controlled_by_client": d.tainted_target, "crud_fls_enforced": d.crud_enforced, "evidence_id": ev})
    guards = [{"kind": g.kind, "line": g.line, "text": g.text[:200],
               "evidence_id": tc.add_evidence(code_evidence(idx.class_of(g.origin), g.origin, g.line, f"{g.kind} guard"))} for g in facts.ownership_guards]
    return {
        "method": m.qualified_name, "client_controlled_inputs": sorted(facts.tainted), "values_derived_from_current_user": sorted(facts.user_derived),
        "queries": queries, "dml": dml, "authorization_guards": guards, "parameter_checks": sorted(facts.param_checks),
        "business_value_assignments": [{"lhs": x[0], "rhs": x[1], "line": x[2], "in": x[3].qualified_name} for x in facts.business_assignments],
        "methods_followed": facts.visited,
        "caveat": "Heuristic taint analysis (up to 3 call levels). Facts, not a verdict: you decide whether the access is authorized.",
    }


# ----------------------------------------------------------------------------- site map
class ListPagesArgs(BaseModel):
    limit: int = Field(default=60, ge=1, le=200)


def _sitemap(tc: ToolContext):
    if tc.ctx.artifacts.sitemap is None:
        raise ToolError("no site map in this audit (run the explorer first)")
    return tc.ctx.artifacts.sitemap


def t_sitemap_pages(a: ListPagesArgs, tc: ToolContext) -> dict:
    sm = _sitemap(tc)
    return {"summary": sm.summary(), "pages": [
        {"url": p.url, "title": p.title, "components": p.components, "apex_methods": sorted({c.apex for c in p.api_calls if c.apex}),
         "actions": {k: sum(1 for x in p.actions if x.kind.value == k) for k in {x.kind.value for x in p.actions}}} for p in sm.pages[: a.limit]]}


class PageArgs(BaseModel):
    url: str


def t_sitemap_page(a: PageArgs, tc: ToolContext) -> dict:
    sm = _sitemap(tc)
    p = sm.page(a.url) or next((x for x in sm.pages if x.url.endswith(a.url) or x.pattern == a.url), None)
    if p is None:
        raise ToolError("page not found in the site map; use sitemap_list_pages")
    ev = tc.add_evidence(EvidenceRef(kind=EvidenceKind.METADATA, description=f"Site map entry for {p.url}", source="site_map", excerpt=f"{p.url} components={p.components}"[:240]))
    return {**p.model_dump(mode="json", exclude={"actions"}),
            "actions": [{"label": x.label, "kind": x.kind.value, "status": x.status.value, "apex": sorted({c.apex for c in x.api_calls if c.apex})} for x in p.actions],
            "evidence_id": ev}


def t_sitemap_apex(_: NoArgs, tc: ToolContext) -> dict:
    return {"apex_method_to_pages": _sitemap(tc).apex_methods()}


# ----------------------------------------------------------------------------- skills, memory, proposals
class SkillArgs(BaseModel):
    skill_id: str | None = Field(default=None, description="omit to list all skills")


def t_skill(a: SkillArgs, tc: ToolContext) -> dict:
    skills = {s.id: s for s in load_skills()}
    if a.skill_id is None:
        return {"skills": [{"id": s.id, "title": s.title, "status": s.status} for s in skills.values()]}
    s = skills.get(a.skill_id)
    if s is None:
        raise ToolError(f"unknown skill '{a.skill_id}'")
    return s.model_dump(mode="json")


class MemoryWriteArgs(BaseModel):
    text: str = Field(min_length=3, max_length=1500)
    tags: list[str] = Field(default_factory=list, max_length=8)
    evidence_ids: list[str] = Field(default_factory=list)


def t_memory_write(a: MemoryWriteArgs, tc: ToolContext) -> dict:
    _, missing = tc.evidence.resolve(a.evidence_ids)
    if missing:
        raise ToolError(f"unknown evidence ids: {missing}")
    n = tc.memory.write(tc.agent.value, a.text, a.tags, a.evidence_ids)
    return {"saved": n.id}


class MemorySearchArgs(BaseModel):
    query: str = Field(min_length=1)
    tag: str | None = None
    limit: int = Field(default=8, ge=1, le=20)


def t_memory_search(a: MemorySearchArgs, tc: ToolContext) -> dict:
    return {"notes": [{"id": n.id, "agent": n.agent, "text": n.text, "tags": n.tags, "evidence_ids": n.evidence_ids} for n in tc.memory.search(a.query, a.limit, a.tag)]}


class ProposeArgs(BaseModel):
    title: str
    hypothesis: str
    steps: list[str] = Field(min_length=1, max_length=12)
    risk: Literal["passive", "active"] = "passive"
    actors: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)


def t_propose_validation(a: ProposeArgs, tc: ToolContext) -> dict:
    _, missing = tc.evidence.resolve(a.evidence_ids)
    if missing:
        raise ToolError(f"unknown evidence ids: {missing}")
    p = ValidationProposal(agent=tc.agent.value, **a.model_dump())
    tc.proposals.append(p)
    return {"proposal_id": p.id, "status": "PROPOSED", "note": "NOT executed. A human must approve it and the validation engine runs it (Phase 3)."}


# ----------------------------------------------------------------------------- deterministic leads
class HeuristicArgs(BaseModel):
    source: Literal["reconnaissance", "lwc_response", "aura_enabled", "trust"] | None = Field(
        default=None, description="which rule engine to read; omit to read the one matching your own role")


_SOURCE_TO_AGENT = {
    "reconnaissance": AgentId.RECONNAISSANCE, "lwc_response": AgentId.LWC_RESPONSE,
    "aura_enabled": AgentId.AURA_ENABLED, "trust": AgentId.TRUST,
}


def _finding_card(f, tc: ToolContext, *, with_description: bool = True) -> dict:
    ev_ids = [tc.add_evidence(e) for e in f.evidence]
    card = {
        "rule_id": f.rule_id, "title": f.title, "severity": f.severity.value, "state": f.validation.state.value,
        "asset": f.affected_asset, "method": f.affected_method, "evidence_ids": ev_ids,
    }
    if with_description:
        card["description"] = f.description[:500]
    return card


def t_heuristic_candidates(a: HeuristicArgs, tc: ToolContext) -> dict:
    from sentinel.agents.baseline import baseline_result, has_baseline

    agent = _SOURCE_TO_AGENT[a.source] if a.source else tc.agent
    if not has_baseline(agent):
        raise ToolError(f"no deterministic rule engine exists for {agent.value}")
    res = baseline_result(tc.ctx, agent)
    return {
        "engine": f"deterministic rules for {agent.value}",
        "candidates": [_finding_card(f, tc) for f in res.findings[:60]],
        "total": len(res.findings),
        "notes": (res.run.notes if res.run else [])[:8],
        "caveat": "LEADS ONLY. Rules flag by pattern and know nothing about who is entitled to what. Verify each candidate against the "
                  "actor and the data; discard the ones that are authorized and look for issues the rules cannot see.",
    }


# ----------------------------------------------------------------------------- correlation tools
def _current_findings(tc: ToolContext) -> list:
    findings = tc.ctx.shared.get("findings")
    if findings is None:
        raise ToolError("no findings are available to correlate")
    return findings


class FindingsListArgs(BaseModel):
    limit: int = Field(default=100, ge=1, le=300)


def t_findings_list(a: FindingsListArgs, tc: ToolContext) -> dict:
    fs = _current_findings(tc)
    return {"total": len(fs), "findings": [
        {"id": f.id, "rule_id": f.rule_id, "title": f.title, "severity": f.severity.value, "state": f.validation.state.value,
         "method": f.affected_method, "asset": f.affected_asset, "category": getattr(f.category, "value", str(f.category)),
         "produced_by": f.produced_by.value, "evidence_count": len(f.evidence)} for f in fs[: a.limit]]}


class FindingGetArgs(BaseModel):
    finding_id: str


def t_finding_get(a: FindingGetArgs, tc: ToolContext) -> dict:
    f = next((x for x in _current_findings(tc) if x.id == a.finding_id), None)
    if f is None:
        raise ToolError(f"unknown finding id '{a.finding_id}'; use findings_list")
    card = _finding_card(f, tc)
    card.update({"id": f.id, "produced_by": f.produced_by.value, "business_impact": f.business_impact,
                 "attributes": {k: v for k, v in f.attributes.items() if isinstance(v, str | int | float | bool)}})
    return card


# ----------------------------------------------------------------------------- registry
def build_default_registry() -> ToolRegistry:
    r = ToolRegistry()
    d = lambda name, desc, model, fn: r.register(Tool(name, desc, model, fn))  # noqa: E731
    d("audit_get_context", "Who is the audited user (actor), which data they own, audit mode and which artifacts exist. Call this first.", NoArgs, t_audit_context)
    d("har_list_apex_calls", "List the Apex invocations observed in the HAR traffic (class.method, params, returned sObject types).", ListApexCallsArgs, t_har_list_apex_calls)
    d("har_get_response_inventory", "Field-by-field inventory of what one Apex call returned (names, types, samples, sensitivity hints, tenant ids seen), with evidence ids.", InventoryArgs, t_har_response_inventory)
    d("har_get_request", "Details of one HTTP exchange (method, URL, params, security headers, cookie flags, Apex calls).", RequestArgs, t_har_get_request)
    d("har_search", "Search the HAR by object, field, Apex method, record Id, keyword, JSON type or sensitive patterns.", HarSearchArgs, t_har_search)
    d("lwc_list_components", "List the LWC components in the source with their Apex imports and client-side checks.", NoArgs, t_lwc_list)
    d("lwc_get_component", "One LWC component: Apex call sites and arguments, client-side checks and (optionally) numbered source.", LwcArgs, t_lwc_get)
    d("lwc_fields_used", "Whether an LWC component references given response fields (name-based; may be 'unknown' with dynamic access).", LwcFieldsArgs, t_lwc_fields_used)
    d("apex_list_aura_methods", "List @AuraEnabled methods with parameters, return type, class sharing and location.", NoArgs, t_apex_list)
    d("apex_get_method", "Numbered source of one Apex method (ClassName.methodName).", MethodArgs, t_apex_get_method)
    d("apex_taint_facts", "Static facts for an @AuraEnabled method: client-controlled inputs, queries/DML with their effective sharing, CRUD/FLS enforcement and ownership guards.", MethodArgs, t_apex_taint)
    d("sitemap_list_pages", "Pages mapped by the autonomous explorer with components, Apex methods and action counts.", ListPagesArgs, t_sitemap_pages)
    d("sitemap_get_page", "Full details of one mapped page (forms, links, actions, server calls).", PageArgs, t_sitemap_page)
    d("sitemap_apex_methods", "Which pages invoke which Apex methods.", NoArgs, t_sitemap_apex)
    d("heuristic_candidates", "Findings flagged by the deterministic rule engine for your role. Treat them as unverified leads, never as conclusions.", HeuristicArgs, t_heuristic_candidates)
    d("findings_list", "Correlation only: every finding produced so far (ids, severity, state, method).", FindingsListArgs, t_findings_list)
    d("finding_get", "Correlation only: one finding in detail, with evidence ids you may cite.", FindingGetArgs, t_finding_get)
    d("skill_get", "Read a security skill (guidance, expected evidence, official references). Omit skill_id to list.", SkillArgs, t_skill)
    d("memory_write", "Save a note for yourself/other agents (hypotheses, decisions). Cite evidence ids if any.", MemoryWriteArgs, t_memory_write)
    d("memory_search", "Search notes saved by agents in this audit.", MemorySearchArgs, t_memory_search)
    d("propose_validation_plan", "Propose (never execute) a validation test for a hypothesis. A human must approve it.", ProposeArgs, t_propose_validation)
    return r

