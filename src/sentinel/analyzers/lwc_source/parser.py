"""Lightweight static analysis of LWC source (JS + HTML).

Heuristic, line-oriented analysis - NOT a full JavaScript data-flow engine. Known limits are listed in
``docs/limitations.md``: dynamic property access (``record[field]``), data passed through child
components, and values built in helper modules are approximated conservatively (we prefer to
miss an "unused field" rather than report a used one as unused).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

_APEX_IMPORT = re.compile(r"""import\s+(\w+)\s+from\s+['"]@salesforce/apex/([\w.]+)['"]""")
_WIRE = re.compile(r"@wire\(\s*(\w+)\s*(?:,\s*(\{.*?\}|['\"][^'\"]*['\"]))?\s*\)", re.S)
_MEMBER = re.compile(r"\.\s*([A-Za-z_]\w*)")
_STRING_NAME = re.compile(r"""['"]([A-Za-z_][\w.]*)['"]""")
_DESTRUCT = re.compile(r"(?:const|let|var)\s*\{([^}]*)\}\s*=")
_DYNAMIC = re.compile(r"\w\s*\[\s*[A-Za-z_]\w*\s*\]")
_TEMPLATE_EXPR = re.compile(r"\{\s*([^{}]+?)\s*\}")
_IDENT_PATH = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*")


@dataclass
class ClientCheck:
    kind: str  # ownership | quantity | permission | price_calc | discount_calc
    line: int
    text: str
    symbol: str | None = None


@dataclass
class ApexCallSite:
    alias: str
    classname: str
    method: str
    style: str  # imperative | wire
    line: int
    args: dict[str, str]  # param name -> JS expression text
    snippet: str


@dataclass
class LwcComponent:
    name: str
    js_path: str
    html_path: str | None
    js_source: str
    html_source: str
    apex_imports: dict[str, tuple[str, str]] = field(default_factory=dict)  # alias -> (class, method)
    call_sites: list[ApexCallSite] = field(default_factory=list)
    referenced_names: set[str] = field(default_factory=set)
    dynamic_access: bool = False
    checks: list[ClientCheck] = field(default_factory=list)

    def uses_method(self, classname: str, method: str) -> bool:
        return any(c == classname and m == method for c, m in self.apex_imports.values())

    def uses_field(self, field_path: str) -> bool:
        """True if any segment of a (relationship) field path is referenced by the component."""
        segs = [s for s in re.split(r"[.\[\]]", field_path) if s]
        leaf = segs[-1].lower() if segs else ""
        names = {n.lower() for n in self.referenced_names}
        return leaf in names or field_path.lower() in names


def _strip_comments(src: str) -> str:
    def blank(m: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", m.group(0))

    src = re.sub(r"/\*.*?\*/", blank, src, flags=re.S)
    return re.sub(r"(?<![:'\"])//[^\n]*", blank, src)


def _line_of(src: str, pos: int) -> int:
    return src.count("\n", 0, pos) + 1


def _split_args(obj_text: str) -> dict[str, str]:
    """Parse a flat JS object literal ``{ a: x, b: this.y, c }`` into {name: expression}."""
    inner = obj_text.strip()
    if inner.startswith("{"):
        inner = inner[1:]
    if inner.endswith("}"):
        inner = inner[:-1]
    parts: list[str] = []
    depth, cur = 0, ""
    for ch in inner:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur)
    out: dict[str, str] = {}
    for p in parts:
        p = p.strip()
        if not p:
            continue
        if ":" in p:
            k, v = p.split(":", 1)
            out[k.strip().strip("'\"")] = v.strip()
        else:
            out[p] = p
    return out


def _balanced(src: str, start: int, open_ch: str = "{", close_ch: str = "}") -> str | None:
    if start >= len(src) or src[start] != open_ch:
        return None
    depth = 0
    for i in range(start, len(src)):
        if src[i] == open_ch:
            depth += 1
        elif src[i] == close_ch:
            depth -= 1
            if depth == 0:
                return src[start : i + 1]
    return None


def parse_lwc_component(name: str, js_path: str, js_source: str, html_path: str | None = None, html_source: str = "") -> LwcComponent:
    js = _strip_comments(js_source)
    comp = LwcComponent(name=name, js_path=js_path, html_path=html_path, js_source=js_source, html_source=html_source)

    for m in _APEX_IMPORT.finditer(js):
        alias, target = m.group(1), m.group(2)
        cls, _, meth = target.rpartition(".")
        comp.apex_imports[alias] = (cls.split(".")[-1], meth)

    lines = js.split("\n")

    # imperative calls: alias( {...} )
    for alias, (cls, meth) in comp.apex_imports.items():
        for m in re.finditer(rf"(?<![\w.@]){re.escape(alias)}\s*\(", js):
            # skip the @wire(alias, ...) form handled below
            before = js[max(0, m.start() - 6) : m.start()]
            if "@wire" in before:
                continue
            open_paren = m.end() - 1
            args_text = _balanced(js, open_paren, "(", ")") or ""
            inner = args_text[1:-1].strip()
            args = _split_args(inner) if inner.startswith("{") else {}
            comp.call_sites.append(
                ApexCallSite(alias, cls, meth, "imperative", _line_of(js, m.start()), args, " ".join(args_text.split())[:300])
            )

    for m in _WIRE.finditer(js):
        alias = m.group(1)
        if alias in comp.apex_imports:
            cls, meth = comp.apex_imports[alias]
            raw = m.group(2) or ""
            args = _split_args(raw) if raw.startswith("{") else {}
            comp.call_sites.append(
                ApexCallSite(alias, cls, meth, "wire", _line_of(js, m.start()), args, " ".join(m.group(0).split())[:300])
            )

    # referenced names
    for m in _MEMBER.finditer(js):
        comp.referenced_names.add(m.group(1))
    for m in _STRING_NAME.finditer(js):
        for seg in m.group(1).split("."):
            comp.referenced_names.add(seg)
    for m in _DESTRUCT.finditer(js):
        for part in m.group(1).split(","):
            token = part.split(":")[0].strip()
            if token:
                comp.referenced_names.add(token)
    comp.dynamic_access = bool(_DYNAMIC.search(js))
    for m in _TEMPLATE_EXPR.finditer(html_source):
        for ip in _IDENT_PATH.findall(m.group(1)):
            for seg in ip.split("."):
                comp.referenced_names.add(seg)
    for attr in re.findall(r"""(?:key-field|field-name|fieldName|name)\s*=\s*['"]([\w.]+)['"]""", html_source):
        comp.referenced_names.add(attr)

    # client-side checks (for the Client-to-Server Trust analyzer)
    for i, line in enumerate(lines, start=1):
        low = line.lower()
        if re.search(r"\bif\s*\(.*\b(accountid|ownerid|userid|contactid|currentaccount)\w*\b.*(===|!==|==|!=)", low) or re.search(
            r"\.filter\(.*(accountid|ownerid)\w*.*(===|==)", low
        ):
            comp.checks.append(ClientCheck("ownership", i, line.strip()))
        if re.search(r"\bif\s*\(.*\b(quantity|qty)\w*\b.*(>|<|>=|<=)", low):
            comp.checks.append(ClientCheck("quantity", i, line.strip(), "quantity"))
        if re.search(r"\b(isadmin|ismanager|canapprove|hasaccess|haspermission|userrole|isapprover)\w*", low) and "if" in low:
            comp.checks.append(ClientCheck("permission", i, line.strip()))
        m2 = re.search(r"\b(this\.)?(\w*(?:price|amount|total|subtotal)\w*)\s*=\s*[^=].*[*/+\-]", line, re.I)
        if m2 and "import" not in low and "'" not in line.split("=")[0]:
            comp.checks.append(ClientCheck("price_calc", i, line.strip(), m2.group(2)))
        m3 = re.search(r"\b(this\.)?(\w*discount\w*)\s*=\s*[^=]", line, re.I)
        if m3:
            comp.checks.append(ClientCheck("discount_calc", i, line.strip(), m3.group(2)))
    return comp


def discover_lwc_components(paths: list[str]) -> list[LwcComponent]:
    """Find LWC components under the given files/directories (``.js`` with optional sibling ``.html``)."""
    seen: set[Path] = set()
    comps: list[LwcComponent] = []
    files: list[Path] = []
    for p in map(Path, paths):
        if p.is_file() and p.suffix == ".js":
            files.append(p)
        elif p.is_dir():
            files.extend(sorted(p.rglob("*.js")))
    for js in files:
        if "__tests__" in js.parts or js.name.endswith((".test.js", ".spec.js")) or js in seen:
            continue
        seen.add(js)
        html = js.with_suffix(".html")
        try:
            js_src = js.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        html_src = html.read_text(encoding="utf-8", errors="replace") if html.exists() else ""
        comp = parse_lwc_component(js.stem, str(js), js_src, str(html) if html.exists() else None, html_src)
        if comp.apex_imports or html.exists():
            comps.append(comp)
    return comps
