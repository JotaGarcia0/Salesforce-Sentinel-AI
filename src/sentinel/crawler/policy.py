"""Deterministic crawl policy (no LLM): URL normalisation and the read-vs-write classification of UI actions.

The heuristics are deliberately conservative: anything not clearly read-only is WRITE/UNKNOWN and therefore
requires explicit human approval before it is ever clicked.
"""

from __future__ import annotations

import re
from urllib.parse import urldefrag, urlsplit, urlunsplit

from sentinel.domain.sitemap import ActionKind

_SKIP_SCHEMES = ("mailto:", "tel:", "javascript:", "data:", "blob:", "sms:")
_STATIC_EXT = re.compile(
    r"\.(js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|map|pdf|zip|xlsx?|docx?|csv|mp4|mp3)(\?|$)", re.I
)
_FORBIDDEN_URL = re.compile(r"(logout|signout|sign-out|log-out|secur/logout|deleteaccount|delete-account|unsubscribe)", re.I)

_FORBIDDEN_LABEL = re.compile(
    r"\b(log ?out|sign ?out|cerrar sesi[oó]n|desconectar|delete (my )?account|eliminar (mi )?cuenta|deactivate|desactivar)\b", re.I
)
_WRITE_LABEL = re.compile(
    r"\b(save|guardar|submit|enviar|send|delete|eliminar|borrar|remove|quitar|pay|pagar|buy|comprar|order|pedir|"
    r"checkout|confirm|confirmar|approve|aprobar|reject|rechazar|cancel order|cancelar pedido|create|crear|new|nuevo|"
    r"add to cart|a[nñ]adir al carrito|place|update|actualizar|edit|editar|apply|aplicar|upload|subir|register|"
    r"registrar|reset|restablecer|change password|invite|invitar|publish|publicar|post|reply|responder|follow|seguir|"
    r"like|me gusta|close case|cerrar caso|reopen|reabrir|activate|activar|download|descargar|export|exportar)\b",
    re.I,
)
_SAFE_LABEL = re.compile(
    r"^(filter|filtrar|search|buscar|next|siguiente|previous|anterior|prev|more|ver m[aá]s|show more|mostrar m[aá]s|"
    r"show less|ver menos|expand|expandir|collapse|contraer|details|detalles|view|ver|open|abrir|tab|pesta[nñ]a|"
    r"page \d+|\d+|sort|ordenar|refresh|actualizar vista|clear|limpiar|close|cerrar|back|volver|menu|men[uú]|"
    r"show|mostrar|hide|ocultar|apply filters?|aplicar filtros?)\b",
    re.I,
)
_SAFE_ROLES = {"tab", "tablist", "menuitem", "treeitem", "switch", "combobox", "link"}  # role=link: JS-routed navigation (no href)


def normalize_url(href: str, base: str) -> str | None:
    """Absolute, fragment-less URL, or None when it is not a navigable page URL."""
    from urllib.parse import urljoin

    href = (href or "").strip()
    if not href or href.lower().startswith(_SKIP_SCHEMES):
        return None
    absolute, _ = urldefrag(urljoin(base, href))
    parts = urlsplit(absolute)
    if parts.scheme not in ("http", "https"):
        return None
    return urlunsplit((parts.scheme, parts.netloc.lower(), parts.path or "/", parts.query, ""))


_ID_SHAPE = re.compile(r"^[0-9a-zA-Z]{3}[0-9a-zA-Z]{12}(?:[0-9a-zA-Z]{3})?$")


def looks_like_record_id(segment: str) -> bool:
    """Heuristic for Salesforce record Ids in URLs (15/18 chars, several digits). Checksum is NOT required:
    lab/synthetic Ids and truncated Ids must collapse too."""
    return bool(_ID_SHAPE.match(segment)) and sum(c.isdigit() for c in segment) >= 4 and (segment[0].isdigit() or segment[0] == "a")


def url_pattern(url: str) -> str:
    """Collapse record Ids so thousands of record pages count as one template (/order/{id})."""
    parts = urlsplit(url)
    segs = ["{id}" if looks_like_record_id(s) else s for s in parts.path.split("/")]
    query = "&".join(f"{k}=*" for k in sorted({p.split("=")[0] for p in parts.query.split("&") if p}))
    return f"{parts.netloc}{'/'.join(segs)}" + (f"?{query}" if query else "")


def skip_reason(url: str) -> str | None:
    if _STATIC_EXT.search(urlsplit(url).path + ("?" + urlsplit(url).query if urlsplit(url).query else "")):
        return "static or download resource"
    if _FORBIDDEN_URL.search(url):
        return "state-changing or session-ending URL (logout/delete/unsubscribe)"
    return None


_SAFE_EXCEPTION = re.compile(
    r"^(apply filters?|aplicar filtros?|update view|new search|nueva b[uú]squeda|view (all|details?)|ver (todo|detalles?)|"
    r"what['’]?s new|novedades|new arrivals|nuevos productos)$", re.I
)


def classify_action(label: str, tag: str, role: str | None = None, input_type: str | None = None, in_form: bool = False) -> tuple[ActionKind, str]:
    """Return (kind, reason). Order matters: forbidden > safe exception > write > safe > unknown."""
    text = (label or "").strip()
    if _FORBIDDEN_LABEL.search(text):
        return ActionKind.FORBIDDEN, "ends the session or destroys the account"
    if _SAFE_EXCEPTION.match(text):
        return ActionKind.SAFE, "read-only UI interaction"
    if _WRITE_LABEL.search(text):
        return ActionKind.WRITE, f"label '{text[:40]}' suggests a data-changing action"
    if _SAFE_LABEL.match(text) or (role or "") in _SAFE_ROLES:
        return ActionKind.SAFE, "read-only UI interaction"
    submits = input_type == "submit" or (tag == "button" and in_form and input_type in (None, "submit"))
    if submits:
        return ActionKind.WRITE, "submits a form"
    return ActionKind.UNKNOWN, "cannot determine whether it changes data"
