"""Data minimisation before anything leaves for the LLM provider.

Policies
* ``masked`` (default): secrets removed irreversibly; personal data (email, phone, IBAN, card, DNI/NIE and
  fields named like PII) replaced by reversible placeholders; Salesforce Ids, structure, field names and
  business values (prices, margins...) preserved so the model can reason about authorization.
* ``structure_only``: like masked for free text, but every scalar *value* in JSON is replaced by a stable
  pseudonym (same value -> same token) so relations/equality survive and content does not.
* ``full_lab``: only secrets are removed. Allowed solely for audits flagged as synthetic data.

Placeholders live in a local vault; model output is passed through ``restore`` before it is stored.
Secrets are never restorable.
"""

from __future__ import annotations

import re
from collections import Counter
from enum import StrEnum
from typing import Any

from sentinel.analyzers.sensitivity import (
    SensitivityClass,
    _dni_valid,
    _iban_valid,
    _luhn,
    classify_name,
    classify_value,
    looks_like_sf_id,
)

SECRET = "[REDACTED_SECRET]"


class DataPolicy(StrEnum):
    MASKED = "masked"
    STRUCTURE_ONLY = "structure_only"
    FULL_LAB = "full_lab"


def effective_policy(requested: str, data_is_synthetic: bool) -> DataPolicy:
    """``full_lab`` silently degrades to ``masked`` unless the audit is flagged as synthetic data."""
    try:
        policy = DataPolicy(requested)
    except ValueError:
        policy = DataPolicy.MASKED
    if policy == DataPolicy.FULL_LAB and not data_is_synthetic:
        return DataPolicy.MASKED
    return policy


_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.S)),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("sf_session", re.compile(r"\b00D[A-Za-z0-9]{12,15}![A-Za-z0-9._]{20,}")),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("bearer", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]{12,}=*")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{10,}")),
    ("generic_key", re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{10,}")),
    ("url_credentials", re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@")),
    (
        "kv_secret",
        re.compile(
            r"(?i)\b(access_token|refresh_token|id_token|client_secret|password|passwd|api[_-]?key|aura\.token|sid|authorization)\b(\s*[=:]\s*)(?!\[REDACTED)[^\s&\"',;}]{4,}"
        ),
    ),
]

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}\b")
_CARD = re.compile(r"(?<![\w-])(?:\d[ -]?){13,19}(?![\w-])")
_DNI = re.compile(r"\b(?:\d{8}|[XYZ]\d{7})[A-Z]\b")
_PHONE = re.compile(r"(?<![\w.])\+?\d[\d\s().-]{7,}\d(?![\w.])")


class Sanitizer:
    def __init__(self, policy: DataPolicy = DataPolicy.MASKED):
        self.policy = policy
        self.stats: Counter[str] = Counter()
        self._vault: dict[str, str] = {}  # placeholder -> original
        self._reverse: dict[tuple[str, str], str] = {}  # (kind, original) -> placeholder
        self._counters: Counter[str] = Counter()

    # ------------------------------------------------------------------ helpers

    def _placeholder(self, kind: str, original: str) -> str:
        key = (kind, original)
        if key in self._reverse:
            return self._reverse[key]
        self._counters[kind] += 1
        ph = f"<{kind}_{self._counters[kind]}>"
        self._reverse[key] = ph
        self._vault[ph] = original
        return ph

    def restore(self, text: str) -> str:
        """Put original (non-secret) values back into model output. Local use only."""
        if not self._vault or "<" not in text:
            return text
        return re.sub(r"<[A-Z_:a-z]+_\d+>", lambda m: self._vault.get(m.group(0), m.group(0)), text)

    def restore_json(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.restore(obj)
        if isinstance(obj, list):
            return [self.restore_json(x) for x in obj]
        if isinstance(obj, dict):
            return {k: self.restore_json(v) for k, v in obj.items()}
        return obj

    def drain_stats(self) -> dict[str, int]:
        out = dict(self.stats)
        self.stats.clear()
        return out

    # ------------------------------------------------------------------ text

    def text(self, s: str) -> str:
        if not s:
            return s
        for kind, pat in _SECRET_PATTERNS:
            if kind == "kv_secret":
                s, n = pat.subn(lambda m: f"{m.group(1)}{m.group(2)}{SECRET}", s)
            elif kind == "url_credentials":
                s, n = pat.subn(lambda m: f"{m.group(1)}{SECRET}@", s)
            else:
                s, n = pat.subn(SECRET, s)
            if n:
                self.stats[f"secret:{kind}"] += n
        if self.policy == DataPolicy.FULL_LAB:
            return s
        return self._mask_pii_text(s)

    def _mask_pii_text(self, s: str) -> str:
        def sub(kind: str, pat: re.Pattern[str], valid=None) -> None:
            nonlocal s

            def repl(m: re.Match[str]) -> str:
                raw = m.group(0)
                if valid is not None and not valid(raw):
                    return raw
                self.stats[f"pii:{kind}"] += 1
                return self._placeholder(kind.upper(), raw)

            s = pat.sub(repl, s)

        sub("email", _EMAIL)
        sub("iban", _IBAN, lambda r: _iban_valid(r))
        sub("card", _CARD, lambda r: (lambda d: 13 <= len(d) <= 19 and _luhn(d))(re.sub(r"\D", "", r)))
        sub("dni", _DNI, lambda r: _dni_valid(r))
        sub("phone", _PHONE, lambda r: 9 <= len(re.sub(r"\D", "", r)) <= 15 and looks_like_sf_id(r) is None)
        return s

    # ------------------------------------------------------------------ json

    def json(self, obj: Any, key: str | None = None) -> Any:
        if isinstance(obj, dict):
            return {k: self.json(v, k) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.json(v, key) for v in obj]
        if obj is None or isinstance(obj, bool):
            return obj
        return self._scalar(obj, key)

    def _scalar(self, value: Any, key: str | None) -> Any:
        if key and isinstance(value, str | int | float):
            named = classify_name(key)
            if named and named[0] == SensitivityClass.CREDENTIAL and value not in ("", 0):
                self.stats["secret:field_name"] += 1
                return SECRET
        if isinstance(value, str):
            by_value = classify_value(value)
            if by_value and by_value[0] == SensitivityClass.CREDENTIAL:
                self.stats["secret:value"] += 1
                return SECRET
            value = self.text(value)  # secret patterns inside free text (+ PII masking unless FULL_LAB)
            if value == SECRET or re.fullmatch(r"<[A-Za-z_:]+_\d+>", value):
                return value  # already a placeholder produced by text()
        if self.policy == DataPolicy.FULL_LAB:
            return value
        if self.policy == DataPolicy.STRUCTURE_ONLY:
            return self._pseudonym(value)
        # masked: PII by field name
        if key:
            named = classify_name(key)
            if named and named[0] in (SensitivityClass.PII, SensitivityClass.FINANCIAL) and value not in ("", 0):
                self.stats[f"pii:field:{named[0].value.lower()}"] += 1
                return self._placeholder("PII", str(value))
        return value

    def _pseudonym(self, value: Any) -> Any:
        if isinstance(value, str):
            sf = looks_like_sf_id(value)
            if sf:
                self.stats["structure:id"] += 1
                return self._placeholder(f"ID:{sf}", value)
            self.stats["structure:string"] += 1
            return self._placeholder("STR", value)
        if isinstance(value, int | float):
            self.stats["structure:number"] += 1
            return self._placeholder("NUM", str(value))
        return value
