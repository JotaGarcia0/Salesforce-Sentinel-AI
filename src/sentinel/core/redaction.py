"""Secret / PII redaction used for logs, stored HARs and evidence excerpts."""

from __future__ import annotations

import re

SENSITIVE_HEADERS = {
    "authorization",
    "cookie",
    "set-cookie",
    "proxy-authorization",
    "x-sfdc-request-id-token",
    "x-csrf-token",
    "x-api-key",
}

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1[REDACTED]"),
    (re.compile(r"\b00D[A-Za-z0-9]{12,15}![A-Za-z0-9._]{20,}"), "[REDACTED_SF_SESSION]"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), "[REDACTED_JWT]"),
    (re.compile(r"(?i)\b((?:[\w.\-]*(?:token|secret|passw(?:or)?d|apikey|api_key)[\w.\-]*|sid)=)[^&\s\"']+"), r"\1[REDACTED]"),
]

_EMAIL = re.compile(r"([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9])[A-Za-z0-9.-]*(\.[A-Za-z]{2,})")


def redact_text(text: str) -> str:
    """Remove tokens/secrets from free text (log lines, URLs, bodies)."""
    for pattern, repl in _PATTERNS:
        text = pattern.sub(repl, text)
    return text


def mask_value(value: object, keep: int = 2) -> str:
    """Mask a (possibly sensitive) value for use as evidence: keeps shape, hides content."""
    s = str(value)
    s = _EMAIL.sub(lambda m: f"{m.group(1)}***@{m.group(2)}***{m.group(3)}", s)
    if "@" in s and "***" in s:
        return s
    if len(s) <= keep * 2 + 2:
        return "*" * len(s)
    return s[:keep] + "*" * (len(s) - keep * 2) + s[-keep:]


def redact_headers(headers: list[dict[str, str]]) -> list[dict[str, str]]:
    out = []
    for h in headers:
        name = h.get("name", "")
        value = "[REDACTED]" if name.lower() in SENSITIVE_HEADERS else redact_text(h.get("value", ""))
        out.append({"name": name, "value": value})
    return out
