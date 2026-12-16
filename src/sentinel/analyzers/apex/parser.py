"""Apex parser built on the tree-sitter ``apex`` grammar (shipped by ``tree-sitter-language-pack``).

Extracts, per class and method: sharing mode, @AuraEnabled metadata, parameters, SOQL (fields, WHERE
binds, WITH USER_MODE/SECURITY_ENFORCED), DML, invocations, assignments, ``if`` conditions and
security-relevant calls. The *interpretation* of those facts lives in ``security.py``.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from functools import lru_cache
from pathlib import Path

from tree_sitter import Node, Parser

from sentinel.analyzers.apex.model import (
    ApexClass,
    ApexMethod,
    Assignment,
    DmlOp,
    DtoField,
    Invocation,
    Param,
    SoqlQuery,
)

_PUNCT = {"(", ")", ",", ";", "{", "}"}
_DB_DML = {"insert", "update", "delete", "upsert", "undelete", "merge"}


@lru_cache(maxsize=1)
def _parser() -> Parser:
    import tree_sitter_language_pack as tslp

    return Parser(tslp.get_language("apex"))


def _walk(node: Node) -> Iterator[Node]:
    yield node
    for c in node.children:
        yield from _walk(c)


class _Src:
    def __init__(self, data: bytes):
        self.data = data

    def text(self, n: Node) -> str:
        return self.data[n.start_byte : n.end_byte].decode("utf-8", errors="replace")


def _count_errors(root: Node) -> int:
    return sum(1 for n in _walk(root) if n.type == "ERROR" or n.is_missing)


def parse_apex(source: str, file: str = "<memory>") -> list[ApexClass]:
    data = source.encode("utf-8")
    tree = _parser().parse(data)
    src = _Src(data)
    errors = _count_errors(tree.root_node)
    classes: list[ApexClass] = []
    for node in tree.root_node.children:
        if node.type == "class_declaration":
            classes.append(_parse_class(node, src, file, errors))
    return classes


def discover_apex_classes(paths: list[str]) -> list[ApexClass]:
    files: list[Path] = []
    for p in map(Path, paths):
        if p.is_file() and p.suffix.lower() in (".cls",):
            files.append(p)
        elif p.is_dir():
            files.extend(sorted(p.rglob("*.cls")))
    out: list[ApexClass] = []
    for f in files:
        try:
            out.extend(parse_apex(f.read_text(encoding="utf-8", errors="replace"), str(f)))
        except Exception as exc:  # parsing must never kill the audit
            out.append(ApexClass(name=f.stem, file=str(f), line=1, sharing=None, parse_errors=1, source=f"<<{exc}>>"))
    return out


# ---------------------------------------------------------------------------------------------


def _modifiers(node: Node, src: _Src) -> tuple[list[Node], list[str]]:
    mods_node = next((c for c in node.children if c.type == "modifiers"), None)
    annotations: list[Node] = []
    flags: list[str] = []
    if mods_node:
        for c in mods_node.children:
            if c.type == "annotation":
                annotations.append(c)
            elif c.type == "modifier":
                flags.append(src.text(c).lower())
    return annotations, flags


def _annotation_info(annotations: list[Node], src: _Src, name: str) -> tuple[bool, str]:
    for a in annotations:
        ident = next((c for c in a.children if c.type == "identifier"), None)
        if ident and src.text(ident).lower() == name.lower():
            return True, src.text(a)
    return False, ""


def _sharing(flags: list[str]) -> str | None:
    for f in flags:
        f = " ".join(f.replace("\n", " ").split())
        # order matters: "without sharing" also starts with "with"
        if f.startswith("without") and "sharing" in f:
            return "without"
        if f.startswith("inherited") and "sharing" in f:
            return "inherited"
        if f.startswith("with") and "sharing" in f:
            return "with"
    return None


def _parse_class(node: Node, src: _Src, file: str, errors: int, outer: ApexClass | None = None) -> ApexClass:
    _, flags = _modifiers(node, src)
    name_node = next((c for c in node.children if c.type == "identifier"), None)
    name = src.text(name_node) if name_node else "<anonymous>"
    cls = outer or ApexClass(
        name=name, file=file, line=node.start_point[0] + 1, sharing=_sharing(flags), source=src.data.decode("utf-8", errors="replace"), parse_errors=errors
    )
    body = next((c for c in node.children if c.type == "class_body"), None)
    if body is None:
        return cls
    dto: list[DtoField] = []
    for member in body.children:
        if member.type == "method_declaration":
            cls.methods.append(_parse_method(member, src, file, cls.name))
        elif member.type == "class_declaration":
            inner = _parse_class(member, src, file, errors, outer=ApexClass(name=_cname(member, src), file=file, line=0, sharing=None))
            for m in inner.methods:
                m.class_name = cls.name  # inner-class methods are analysed under the outer class
                cls.methods.append(m)
            cls.dto_fields.update(inner.dto_fields)
        elif member.type == "field_declaration":
            anns, _ = _modifiers(member, src)
            is_aura, _ = _annotation_info(anns, src, "AuraEnabled")
            ftype_node = next((c for c in member.children if c.type in ("type_identifier", "generic_type", "scoped_type_identifier", "array_type")), None)
            for vd in (c for c in member.children if c.type == "variable_declarator"):
                ident = next((c for c in vd.children if c.type == "identifier"), None)
                if ident:
                    dto.append(
                        DtoField(src.text(ident), src.text(ftype_node) if ftype_node else "?", member.start_point[0] + 1, is_aura)
                    )
    if dto:
        cls.dto_fields[name] = dto
    return cls


def _cname(node: Node, src: _Src) -> str:
    n = next((c for c in node.children if c.type == "identifier"), None)
    return src.text(n) if n else "<anonymous>"


def _parse_method(node: Node, src: _Src, file: str, class_name: str) -> ApexMethod:
    anns, flags = _modifiers(node, src)
    is_aura, ann_text = _annotation_info(anns, src, "AuraEnabled")
    cacheable = bool(re.search(r"cacheable\s*=\s*true", ann_text, re.I))
    ident = next((c for c in node.children if c.type == "identifier"), None)
    name = src.text(ident) if ident else "<unknown>"
    ret_node = next((c for c in node.children if c.type not in ("modifiers", "identifier", "formal_parameters", "block") and c is not ident), None)
    params: list[Param] = []
    fp = next((c for c in node.children if c.type == "formal_parameters"), None)
    if fp:
        for p in (c for c in fp.children if c.type == "formal_parameter"):
            t = next((c for c in p.children if c.type not in ("identifier", "modifiers")), None)
            n = next((c for c in reversed(p.children) if c.type == "identifier"), None)
            if n:
                params.append(Param(src.text(t) if t else "?", src.text(n)))
    block = next((c for c in node.children if c.type == "block"), None)
    m = ApexMethod(
        class_name=class_name,
        name=name,
        return_type=src.text(ret_node) if ret_node else "void",
        params=params,
        is_static="static" in flags,
        aura_enabled=is_aura,
        cacheable=cacheable,
        file=file,
        line_start=node.start_point[0] + 1,
        line_end=node.end_point[0] + 1,
        body=src.text(block) if block else "",
    )
    if block is not None:
        _collect_body(block, src, m)
    return m


def _args(arg_list: Node | None, src: _Src) -> list[str]:
    if arg_list is None:
        return []
    return [src.text(c) for c in arg_list.children if c.type not in _PUNCT]


def _invocation_name(node: Node, src: _Src) -> str:
    al = next((c for c in node.children if c.type == "argument_list"), None)
    end = al.start_byte if al else node.end_byte
    return src.data[node.start_byte : end].decode("utf-8", errors="replace").strip()


def _collect_body(block: Node, src: _Src, m: ApexMethod) -> None:
    for n in _walk(block):
        t = n.type
        line = n.start_point[0] + 1
        if t == "query_expression":
            q = _parse_query(n, src, line)
            m.queries.append(q)
        elif t == "dml_expression":
            dtype = next((c for c in n.children if c.type == "dml_type"), None)
            kind = src.text(dtype).lower() if dtype else "dml"
            target = src.text(n.children[-1]) if n.children else ""
            full = src.text(n)
            m.dml.append(DmlOp(kind.split()[0], target, line, bool(re.search(r"\bas\s+user\b", full, re.I)), full))
        elif t == "method_invocation":
            name = _invocation_name(n, src)
            al = next((c for c in n.children if c.type == "argument_list"), None)
            args = _args(al, src)
            full = src.text(n)
            m.invocations.append(Invocation(name, args, line, full))
            low = name.lower()
            if low in {"security.stripinaccessible"}:
                m.strip_inaccessible = True
            if re.search(r"\.(isaccessible|iscreateable|isupdateable|isdeletable|isupdatable)$", low):
                m.crud_checks.append(name)
            if low.startswith("database.") and low.split(".", 1)[1] in _DB_DML:
                m.dml.append(DmlOp(low.split(".", 1)[1], args[0] if args else "", line, "accesslevel.usermode" in full.lower().replace("_", ""), full))
            if low in {"database.query", "database.querywithbinds", "database.getquerylocator", "database.countquery"}:
                qtext = args[0] if args else ""
                flat = full.lower().replace("_", "")
                dyn_user_mode = "accesslevel.usermode" in flat or "securityenforced" in flat
                m.queries.append(
                    SoqlQuery(
                        text=qtext,
                        line=line,
                        sobject="<dynamic>",
                        fields=[],
                        where_fields=[],
                        all_binds=[],
                        user_mode=dyn_user_mode,
                        uses_fields_all=False,
                        dynamic=True,
                    )
                )
        elif t == "variable_declarator":
            idents = [c for c in n.children if c.type == "identifier"]
            ops = [c for c in n.children if c.type == "assignment_operator"]
            if idents and ops:
                rhs_node = n.children[n.children.index(ops[0]) + 1] if n.children.index(ops[0]) + 1 < len(n.children) else None
                if rhs_node is not None:
                    m.assignments.append(
                        Assignment(src.text(idents[0]), src.text(rhs_node), line, rhs_is_query=rhs_node.type == "query_expression")
                    )
        elif t == "assignment_expression":
            kids = [c for c in n.children if c.type != "assignment_operator"]
            if len(kids) >= 2:
                lhs, rhs = src.text(kids[0]), src.text(kids[-1])
                m.assignments.append(Assignment(lhs, rhs, line, rhs_is_query=kids[-1].type == "query_expression"))
                parent_is_ctor_arg = n.parent is not None and n.parent.type == "argument_list"
                if "." in lhs or parent_is_ctor_arg:
                    m.field_assignments.append(Assignment(lhs, rhs, line))
        elif t == "if_statement":
            cond = next((c for c in n.children if c.type == "parenthesized_expression"), None)
            if cond is not None:
                m.if_conditions.append((src.text(cond), line))
        elif t == "object_creation_expression":
            tid = next((c for c in n.children if c.type == "type_identifier"), None)
            if tid is not None and src.text(tid) == "AuraHandledException":
                full = src.text(n)
                if re.search(r"getMessage\(|getStackTraceString\(|getCause\(|getLineNumber\(", full):
                    m.leaks_exception_detail.append((" ".join(full.split())[:160], line))
        elif t == "return_statement":
            m.returns.append(src.text(n))


def _parse_query(node: Node, src: _Src, line: int) -> SoqlQuery:
    body = next((c for c in node.children if c.type == "soql_query_body"), node)
    text = " ".join(src.text(node).split())
    sobject = ""
    fields: list[str] = []
    where_fields: list[tuple[str, list[str]]] = []
    all_binds: list[str] = []
    user_mode = False
    for c in body.children:
        if c.type == "select_clause":
            fields = [src.text(f) for f in _walk(c) if f.type == "field_identifier"]
        elif c.type == "from_clause":
            si = next((x for x in _walk(c) if x.type == "storage_identifier"), None)
            sobject = src.text(si) if si else ""
        elif c.type == "where_clause":
            for cmp_ in (x for x in _walk(c) if x.type == "comparison_expression"):
                fid = next((x for x in cmp_.children if x.type == "field_identifier"), None)
                binds = [re.match(r"\w+", src.text(b).lstrip(":").strip()).group(0) for b in _walk(cmp_) if b.type == "bound_apex_expression" and re.match(r"\w+", src.text(b).lstrip(":").strip())]
                if fid is not None:
                    where_fields.append((src.text(fid), binds))
            all_binds = [re.match(r"\w+", src.text(b).lstrip(":").strip()).group(0) for b in _walk(c) if b.type == "bound_apex_expression" and re.match(r"\w+", src.text(b).lstrip(":").strip())]
        elif c.type == "with_clause":
            wt = src.text(c).upper()
            user_mode = "USER_MODE" in wt or "SECURITY_ENFORCED" in wt
    uses_all = bool(re.search(r"\bFIELDS\s*\(\s*(ALL|STANDARD)\s*\)", text, re.I))
    return SoqlQuery(
        text=text[:400],
        line=line,
        sobject=sobject,
        fields=fields,
        where_fields=where_fields,
        all_binds=all_binds,
        user_mode=user_mode,
        uses_fields_all=uses_all,
    )
