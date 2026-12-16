"""Security facts for Apex methods: taint of client-controlled parameters, scoping, enforcement.

Taint model (intentionally simple and documented):
* every parameter of an ``@AuraEnabled`` method is client-controlled;
* a local variable is tainted if its initializer expression mentions a tainted name (query results are
  *not* tainted by their bind variables);
* a SOQL/DML is "user-scoped" if its WHERE binds - or an ``if`` guard - involve a value derived from
  ``UserInfo.*`` or from a query on ``User`` (the standard way to bind a request to the caller);
* calls to other analysed methods are followed up to ``MAX_DEPTH`` levels, mapping argument taint to
  callee parameters.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from sentinel.analyzers.apex.model import ApexClass, ApexMethod, DmlOp, SoqlQuery

MAX_DEPTH = 3

_ID_PARAM_NAME = re.compile(r"(^id$|Id$|Ids$|^ids$)")
_BUSINESS_PARAM = re.compile(
    r"(price|amount|total|subtotal|discount|quantity|qty|status|stage|rate|fee|tax|cost|margin|credit|points)", re.I
)
_WORDS = re.compile(r"[A-Za-z_]\w*")


def words(expr: str) -> set[str]:
    return set(_WORDS.findall(expr))


def is_id_param(type_: str, name: str) -> bool:
    return type_.lower() in {"id", "list<id>", "set<id>"} or bool(_ID_PARAM_NAME.search(name))


def is_business_param(name: str) -> bool:
    return bool(_BUSINESS_PARAM.search(name))


@dataclass
class QueryFact:
    query: SoqlQuery
    origin: ApexMethod
    via: tuple[str, ...]
    tainted_binds: list[tuple[str, str]]  # (where field, bound tainted var)
    user_scoped: bool
    crud_enforced: bool
    dynamic_tainted: bool = False
    dynamic_escaped: bool = False


@dataclass
class DmlFact:
    dml: DmlOp
    origin: ApexMethod
    via: tuple[str, ...]
    tainted_target: bool
    crud_enforced: bool


@dataclass
class GuardFact:
    text: str
    line: int
    origin: ApexMethod
    kind: str  # ownership | param_check


@dataclass
class MethodFacts:
    method: ApexMethod
    tainted: set[str] = field(default_factory=set)
    user_derived: set[str] = field(default_factory=set)
    queries: list[QueryFact] = field(default_factory=list)
    dml: list[DmlFact] = field(default_factory=list)
    ownership_guards: list[GuardFact] = field(default_factory=list)
    param_checks: set[str] = field(default_factory=set)
    business_assignments: list[tuple[str, str, int, ApexMethod]] = field(default_factory=list)
    visited: list[str] = field(default_factory=list)


class ApexIndex:
    def __init__(self, classes: list[ApexClass]):
        self.classes = {c.name: c for c in classes}
        self.methods: list[ApexMethod] = [m for c in classes for m in c.methods]

    def aura_methods(self) -> list[ApexMethod]:
        return [m for m in self.methods if m.aura_enabled]

    def find(self, classname: str, method: str) -> ApexMethod | None:
        for m in self.methods:
            if m.class_name.lower() == classname.lower() and m.name.lower() == method.lower():
                return m
        return None

    def resolve_call(self, caller: ApexMethod, name: str, nargs: int) -> ApexMethod | None:
        if "." not in name:
            cands = [m for m in self.methods if m.class_name == caller.class_name and m.name == name and len(m.params) == nargs]
        else:
            owner, _, meth = name.rpartition(".")
            owner = owner.split(".")[-1]
            cands = [m for m in self.methods if m.class_name.lower() == owner.lower() and m.name == meth and len(m.params) == nargs]
            if not cands and owner.lower() not in {"database", "system", "userinfo", "security", "schema", "string", "list", "set", "map"}:
                # instance call on a variable: accept a unique method-name match across analysed classes
                by_name = [m for m in self.methods if m.name == meth and len(m.params) == nargs]
                cands = by_name if len(by_name) == 1 else []
        return cands[0] if cands else None

    def class_of(self, method: ApexMethod) -> ApexClass | None:
        return self.classes.get(method.class_name)


def _base(lhs: str) -> str:
    m = _WORDS.match(lhs.strip())
    return m.group(0) if m else lhs


def analyze_method(
    method: ApexMethod,
    index: ApexIndex,
    tainted_params: set[str] | None = None,
    depth: int = 0,
    via: tuple[str, ...] = (),
    stack: tuple[str, ...] = (),
) -> MethodFacts:
    facts = MethodFacts(method=method)
    tainted = set(tainted_params if tainted_params is not None else (p.name for p in method.params))
    field_assign_keys = {(a.lhs, a.rhs, a.line) for a in method.field_assignments}

    # --- taint propagation (fixpoint)
    changed = True
    while changed:
        changed = False
        for a in method.assignments:
            if a.rhs_is_query or (a.lhs, a.rhs, a.line) in field_assign_keys:
                continue
            base = _base(a.lhs)
            if base not in tainted and words(a.rhs) & tainted:
                tainted.add(base)
                changed = True
    facts.tainted = tainted

    # --- user-derived values (UserInfo.* / User queries)
    user_derived: set[str] = set()
    changed = True
    while changed:
        changed = False
        for a in method.assignments:
            base = _base(a.lhs)
            if base in user_derived:
                continue
            rhs = a.rhs
            is_user = "UserInfo." in rhs or bool(re.search(r"\bFROM\s+User\b", rhs, re.I)) or bool(words(rhs) & user_derived)
            if is_user and (not (words(rhs) & tainted) or "UserInfo." in rhs or a.rhs_is_query):
                user_derived.add(base)
                changed = True
    facts.user_derived = user_derived

    # --- queries
    for q in method.queries:
        crud = q.user_mode or method.strip_inaccessible or bool(method.crud_checks)
        if q.dynamic:
            w = words(q.text)
            tainted_dyn = bool(w & tainted) and bool(re.search(r"\+", q.text) or (w & tainted))
            escaped = "escapeSingleQuotes" in q.text or "String.valueOf" in q.text or "Integer.valueOf" in q.text
            scoped = bool(w & user_derived) or "UserInfo." in q.text
            facts.queries.append(QueryFact(q, method, via, [], scoped, crud, tainted_dyn, escaped))
            continue
        tb = [(f, v) for f, binds in q.where_fields for v in binds if v in tainted]
        scoped = any(v in user_derived for _f, binds in q.where_fields for v in binds) or "UserInfo." in q.text
        facts.queries.append(QueryFact(q, method, via, tb, scoped, crud))

    # --- dml
    for d in method.dml:
        t = words(d.target) | words(d.text)
        facts.dml.append(DmlFact(d, method, via, bool(t & tainted), d.user_mode or method.strip_inaccessible or bool(method.crud_checks)))

    # --- guards
    for cond, line in method.if_conditions:
        w = words(cond)
        if w & user_derived or "UserInfo." in cond:
            facts.ownership_guards.append(GuardFact(" ".join(cond.split()), line, method, "ownership"))
        if w & tainted:
            facts.param_checks |= (w & tainted)

    # --- business-value assignments into records (price/discount/qty/status...)
    for a in method.field_assignments:
        w = words(a.rhs) & tainted
        if w and (any(is_business_param(x) for x in w) or is_business_param(a.lhs)):
            facts.business_assignments.append((a.lhs, a.rhs, a.line, method))

    # --- follow callees
    if depth < MAX_DEPTH:
        for inv in method.invocations:
            callee = index.resolve_call(method, inv.name, len(inv.args))
            if callee is None or callee.qualified_name in stack or callee is method:
                continue
            c_tainted = {p.name for p, arg in zip(callee.params, inv.args, strict=False) if words(arg) & tainted}
            sub = analyze_method(
                callee,
                index,
                c_tainted,
                depth + 1,
                (*via, callee.qualified_name),
                (*stack, method.qualified_name),
            )
            facts.visited.append(callee.qualified_name)
            facts.queries.extend(sub.queries)
            facts.dml.extend(sub.dml)
            facts.ownership_guards.extend(sub.ownership_guards)
            facts.business_assignments.extend(sub.business_assignments)
            facts.visited.extend(sub.visited)
            # callee validated one of its parameters -> mark the caller-side argument variables as checked
            for p, arg in zip(callee.params, inv.args, strict=False):
                if p.name in sub.param_checks:
                    facts.param_checks |= (words(arg) & tainted)
    return facts


def ownership_enforced(facts: MethodFacts) -> bool:
    """True if there is any evidence tying the client-controlled resource to the calling user."""
    if facts.ownership_guards:
        return True
    return any(q.user_scoped for q in facts.queries)
