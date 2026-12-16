"""HAR (HTTP Archive) parser specialised for Salesforce traffic.

Recognised traffic shapes (observed patterns, not a formally documented public contract - see
docs/limitations.md):

* Aura:   ``/aura?...`` with ``message={"actions":[{"id","descriptor","params":{classname,method,params}}]}``
          and responses ``{"actions":[{"id","state","returnValue",...}]}``.
* LWR:    ``/webruntime/api/apex/execute`` with body ``{"namespace","classname","method","params",...}``
          and responses ``{"returnValue": ..., "cacheable": ...}``.
* REST:   ``/services/data/vNN.N/...`` and ``/services/apexrest/...``
"""

from __future__ import annotations

import base64
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from sentinel.analyzers.har.models import ApexCall, HarCapture, HarEntry, ParsedCookie, TrafficKind

_SF_HOST = re.compile(
    r"(\.force\.com|\.salesforce\.com|\.salesforce-sites\.com|\.my\.site\.com|\.lightning\.force\.com|\.sfdcstatic\.com|\.salesforce-scrt\.com)$",
    re.I,
)
_STATIC_EXT = re.compile(r"\.(js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map)(\?|$)", re.I)


def load_har(path: str | Path) -> HarCapture:
    p = Path(path)
    with p.open("r", encoding="utf-8-sig") as fh:
        data = json.load(fh)
    return parse_har(data, source=p.name)


def parse_har(data: dict[str, Any], source: str = "inline.har") -> HarCapture:
    warnings: list[str] = []
    entries_raw = (data.get("log") or {}).get("entries")
    if entries_raw is None:
        raise ValueError("Not a HAR file: missing log.entries")
    entries: list[HarEntry] = []
    for idx, raw in enumerate(entries_raw):
        try:
            entries.append(_parse_entry(idx, raw))
        except Exception as exc:  # keep going: one broken entry must not kill the analysis
            warnings.append(f"entry {idx}: could not be parsed ({type(exc).__name__}: {exc})")
    return HarCapture(source=source, entries=entries, warnings=warnings)


# --------------------------------------------------------------------------------------


def _headers(lst: list[dict[str, str]] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for h in lst or []:
        name = str(h.get("name", "")).lower()
        if name in out and name in ("set-cookie", "content-security-policy"):
            out[name] += "\n" + str(h.get("value", ""))
        else:
            out[name] = str(h.get("value", ""))
    return out


def _decode_body(content: dict[str, Any]) -> str:
    text = content.get("text") or ""
    if content.get("encoding") == "base64" and text:
        try:
            return base64.b64decode(text).decode("utf-8", errors="replace")
        except Exception:
            return ""
    return text


def _request_body(req: dict[str, Any]) -> str:
    post = req.get("postData") or {}
    if post.get("text"):
        return post["text"]
    params = post.get("params") or []
    return "&".join(f"{p.get('name')}={p.get('value', '')}" for p in params)


def parse_json_lenient(text: str) -> Any:
    """Parse JSON that may carry Aura/Salesforce prefixes (``while(1);``, ``/*ERROR*/``, whitespace)."""
    if not text:
        return None
    s = text.lstrip()
    for prefix in ("while(1);", "for(;;);", ")]}'"):
        if s.startswith(prefix):
            s = s[len(prefix):].lstrip()
    s = re.sub(r"^(/\*.*?\*/)+\s*", "", s, flags=re.S)
    if not s or s[0] not in "{[":
        return None
    try:
        obj, _ = json.JSONDecoder().raw_decode(s)
        return obj
    except ValueError:
        return None


def _classify(method: str, url: str, path: str, host: str, req_body: str, mime: str) -> TrafficKind:
    if re.search(r"/aura(\?|$)", path + ("?" if "?" in url else "")) or path.endswith("/aura"):
        return TrafficKind.AURA
    if "/webruntime/api/apex/execute" in path:
        return TrafficKind.LWR_APEX
    if "/services/apexrest/" in path:
        return TrafficKind.APEX_REST
    if re.search(r"/services/(data|async)/v\d+", path):
        return TrafficKind.REST
    if _STATIC_EXT.search(url):
        return TrafficKind.STATIC
    if _SF_HOST.search(host) or "/sfsites/" in path or "/s/sfsites" in path:
        return TrafficKind.SALESFORCE_OTHER
    return TrafficKind.OTHER


def _parse_cookie(line: str) -> ParsedCookie | None:
    parts = [p.strip() for p in line.split(";")]
    if not parts or "=" not in parts[0]:
        return None
    name = parts[0].split("=", 1)[0]
    attrs = {p.split("=", 1)[0].lower(): (p.split("=", 1)[1] if "=" in p else "") for p in parts[1:]}
    return ParsedCookie(
        name=name,
        secure="secure" in attrs,
        http_only="httponly" in attrs,
        same_site=attrs.get("samesite"),
        domain=attrs.get("domain"),
        path=attrs.get("path"),
    )


def _parse_entry(index: int, raw: dict[str, Any]) -> HarEntry:
    req = raw.get("request") or {}
    res = raw.get("response") or {}
    url = req.get("url", "")
    split = urlsplit(url)
    req_body = _request_body(req)
    content = res.get("content") or {}
    res_body = _decode_body(content)
    mime = (content.get("mimeType") or "").split(";")[0].strip().lower()
    req_headers = _headers(req.get("headers"))
    res_headers = _headers(res.get("headers"))
    method = (req.get("method") or "GET").upper()
    kind = _classify(method, url, split.path, split.hostname or "", req_body, mime)

    cookies: list[ParsedCookie] = []
    for line in (res_headers.get("set-cookie") or "").split("\n"):
        if line.strip():
            c = _parse_cookie(line)
            if c:
                cookies.append(c)

    entry = HarEntry(
        index=index,
        method=method,
        url=url,
        host=split.hostname or "",
        path=split.path,
        query=parse_qs(split.query),
        request_headers=req_headers,
        request_body=req_body,
        status=int(res.get("status") or 0),
        response_headers=res_headers,
        response_body=res_body,
        response_mime=mime,
        kind=kind,
        set_cookies=cookies,
    )
    if kind in (TrafficKind.AURA, TrafficKind.LWR_APEX, TrafficKind.REST, TrafficKind.APEX_REST) or "json" in mime:
        entry.response_json = parse_json_lenient(res_body)
    if kind == TrafficKind.AURA:
        entry.apex_calls = _aura_calls(entry)
    elif kind == TrafficKind.LWR_APEX:
        entry.apex_calls = _lwr_calls(entry)
    return entry


def _unwrap_apex_return(value: Any, base_path: str) -> tuple[Any, str]:
    """ApexActionController wraps results as {"returnValue": data, "cacheable": bool}."""
    if isinstance(value, dict) and "returnValue" in value and set(value) <= {"returnValue", "cacheable"}:
        return value["returnValue"], f"{base_path}.returnValue"
    return value, base_path


def _aura_message(entry: HarEntry) -> dict[str, Any] | None:
    msg: str | None = None
    if "message" in entry.query:
        msg = entry.query["message"][0]
    elif entry.request_body:
        form = parse_qs(entry.request_body, keep_blank_values=True)
        if "message" in form:
            msg = form["message"][0]
    if not msg:
        return None
    parsed = parse_json_lenient(msg)
    return parsed if isinstance(parsed, dict) else None


def _aura_calls(entry: HarEntry) -> list[ApexCall]:
    message = _aura_message(entry)
    if not message:
        return []
    resp_actions: dict[str, tuple[int, dict[str, Any]]] = {}
    if isinstance(entry.response_json, dict):
        for i, a in enumerate(entry.response_json.get("actions") or []):
            if isinstance(a, dict) and "id" in a:
                resp_actions[str(a["id"])] = (i, a)
    calls: list[ApexCall] = []
    for action in message.get("actions") or []:
        descriptor = str(action.get("descriptor", ""))
        params = action.get("params") or {}
        if "ApexAction" not in descriptor or not isinstance(params, dict) or "classname" not in params:
            continue
        action_id = str(action.get("id")) if action.get("id") is not None else None
        resp = resp_actions.get(action_id or "")
        rv, rpath, state, error = None, "$", None, None
        if resp:
            i, a = resp
            state = a.get("state")
            error = a.get("error") or None
            rv, rpath = _unwrap_apex_return(a.get("returnValue"), f"$.actions[{i}].returnValue")
        inner = params.get("params")
        calls.append(
            ApexCall(
                entry_index=entry.index,
                action_id=action_id,
                classname=str(params.get("classname")),
                method=str(params.get("method")),
                params=inner if isinstance(inner, dict) else {},
                cacheable=params.get("cacheable"),
                state=state,
                return_value=rv,
                return_path=rpath,
                error=error,
                namespace=params.get("namespace") or None,
            )
        )
    return calls


def _lwr_calls(entry: HarEntry) -> list[ApexCall]:
    body = parse_json_lenient(entry.request_body)
    if not isinstance(body, dict) or "classname" not in body:
        return []
    rv, rpath = None, "$"
    state = "SUCCESS" if 200 <= entry.status < 300 else "ERROR"
    error = None
    if isinstance(entry.response_json, dict) and "returnValue" in entry.response_json:
        rv, rpath = _unwrap_apex_return(entry.response_json, "$")
    elif state == "ERROR":
        error = entry.response_json or entry.response_body[:500]
    inner = body.get("params")
    return [
        ApexCall(
            entry_index=entry.index,
            action_id=None,
            classname=str(body.get("classname")),
            method=str(body.get("method")),
            params=inner if isinstance(inner, dict) else {},
            cacheable=body.get("cacheable"),
            state=state,
            return_value=rv,
            return_path=rpath,
            error=error,
            namespace=body.get("namespace") or None,
        )
    ]
