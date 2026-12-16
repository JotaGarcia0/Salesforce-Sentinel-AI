"""Remove credentials from a HAR *before it is stored*. Response bodies are kept (they are the subject
of the analysis) - use synthetic/lab data for anything you do not want persisted."""

from __future__ import annotations

import re
from typing import Any

from sentinel.core.redaction import SENSITIVE_HEADERS, redact_text

# any parameter whose NAME looks like a credential (token, secret, password, sid, csrf, api key), not only well-known ones
_FORM_SECRETS = re.compile(r"(?i)((?:[\w.\-]*(?:token|secret|passw(?:or)?d|csrf|apikey|api_key)[\w.\-]*|sid)=)[^&\s]*")


def sanitize_har(data: dict[str, Any]) -> dict[str, Any]:
    for entry in (data.get("log") or {}).get("entries", []):
        req, res = entry.get("request") or {}, entry.get("response") or {}
        for part in (req, res):
            for h in part.get("headers", []) or []:
                if str(h.get("name", "")).lower() in SENSITIVE_HEADERS:
                    h["value"] = "[REDACTED]"
            if "cookies" in part:
                part["cookies"] = [{**c, "value": "[REDACTED]"} for c in part["cookies"]]
        if "url" in req:
            req["url"] = redact_text(_FORM_SECRETS.sub(r"\1[REDACTED]", req["url"]))
        for q in req.get("queryString", []) or []:
            if re.search(r"(?i)token|sid|secret|password", str(q.get("name", ""))):
                q["value"] = "[REDACTED]"
        post = req.get("postData") or {}
        if post.get("text"):
            post["text"] = _FORM_SECRETS.sub(r"\1[REDACTED]", post["text"])
        for p in post.get("params", []) or []:
            if re.search(r"(?i)token|sid|secret|password", str(p.get("name", ""))):
                p["value"] = "[REDACTED]"
    return data
