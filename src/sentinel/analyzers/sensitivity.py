"""Detection of sensitive data in JSON structures, and Salesforce record Id utilities.

A hit means *"this looks sensitive"* - never *"this is a vulnerability"*. Whether the receiving user
is authorised to see the data is decided later (see ``analyzers.lwc_response``).
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from sentinel.analyzers.jsonpaths import iter_leaves
from sentinel.core.redaction import mask_value


class SensitivityClass(StrEnum):
    CREDENTIAL = "CREDENTIAL"
    PII = "PII"
    FINANCIAL = "FINANCIAL"
    COMMERCIAL = "COMMERCIAL"
    INTERNAL = "INTERNAL"


# ---------------------------------------------------------------------- field-name rules (lower-case, no __c)

_NAME_RULES: list[tuple[SensitivityClass, re.Pattern[str], str]] = [
    (
        SensitivityClass.CREDENTIAL,
        re.compile(r"(password|passwd|secret|apikey|api_key|accesstoken|access_token|refreshtoken|authtoken|sessionid|private_?key|clientsecret)"),
        "credential-like field name",
    ),
    (
        SensitivityClass.FINANCIAL,
        re.compile(r"(^|_)(iban|swift|bic|bankaccount|bank_account|cardnumber|card_number|creditcard|cvv|accountnumber)($|_)"),
        "financial identifier field name",
    ),
    (
        SensitivityClass.PII,
        re.compile(r"(^|_)(email|phone|mobile|birthdate|dob|ssn|nif|cif|dni|nie|passport|mailingstreet|mailingpostalcode|taxid|vatnumber|vat|salary)($|_)"),
        "personal data field name",
    ),
    (
        SensitivityClass.COMMERCIAL,
        re.compile(
            r"(cost|margin|markup|commission|rebate|wholesale|discount|creditlimit|credit_limit|specialprice|contractprice|netprice|supplier|bonus)"
        ),
        "commercial-terms field name",
    ),
    (
        SensitivityClass.INTERNAL,
        re.compile(
            r"^(ownerid|createdbyid|lastmodifiedbyid|isdeleted|systemmodstamp|lastvieweddate|lastreferenceddate|internal\w*|\w*internalnote\w*|\w*_internal)$"
        ),
        "internal Salesforce / system field",
    ),
]

# ---------------------------------------------------------------------- value rules

_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_JWT = re.compile(r"^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$")
_SF_SESSION = re.compile(r"\b00D[A-Za-z0-9]{12,15}![A-Za-z0-9._]{20,}")
_AWS_KEY = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_IBAN = re.compile(r"^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$")
_CARD = re.compile(r"^\d{13,19}$")
_DNI = re.compile(r"^(\d{8}|[XYZ]\d{7})[A-Z]$")


def _luhn(num: str) -> bool:
    total, alt = 0, False
    for ch in reversed(num):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _iban_valid(s: str) -> bool:
    s = s.replace(" ", "")
    if not _IBAN.match(s):
        return False
    rearranged = s[4:] + s[:4]
    digits = "".join(str(int(c, 36)) for c in rearranged)
    return int(digits) % 97 == 1


def _dni_valid(s: str) -> bool:
    letters = "TRWAGMYFPDXBNJZSQVHLCKE"
    n = s[:-1].replace("X", "0").replace("Y", "1").replace("Z", "2")
    return n.isdigit() and letters[int(n) % 23] == s[-1]


@dataclass(frozen=True)
class SensitiveHit:
    path: str
    key: str
    sclass: SensitivityClass
    rule: str
    basis: str  # "name" | "value"
    masked: str


def _clean_key(key: str) -> str:
    k = key.lower()
    k = re.sub(r"__[a-z]$", "", k)  # __c, __r
    return k


def classify_name(key: str) -> tuple[SensitivityClass, str] | None:
    """Classify a field/property *name* (e.g. ``Cost__c``) without looking at any value."""
    ck = _clean_key(key.split(".")[-1])
    for sclass, pattern, rule in _NAME_RULES:
        if pattern.search(ck):
            return sclass, rule
    return None


def classify_value(value: Any) -> tuple[SensitivityClass, str] | None:
    if not isinstance(value, str) or not value:
        return None
    v = value.strip()
    if _JWT.match(v):
        return SensitivityClass.CREDENTIAL, "JWT in value"
    if _SF_SESSION.search(v):
        return SensitivityClass.CREDENTIAL, "Salesforce session id in value"
    if _AWS_KEY.search(v):
        return SensitivityClass.CREDENTIAL, "AWS access key id in value"
    if _PRIVATE_KEY.search(v):
        return SensitivityClass.CREDENTIAL, "private key material in value"
    if _EMAIL.match(v):
        return SensitivityClass.PII, "email address in value"
    if _iban_valid(v):
        return SensitivityClass.FINANCIAL, "valid IBAN in value"
    if _CARD.match(v) and _luhn(v):
        return SensitivityClass.FINANCIAL, "payment card number (Luhn-valid) in value"
    if _DNI.match(v) and _dni_valid(v):
        return SensitivityClass.PII, "valid Spanish DNI/NIE in value"
    return None


def scan_json(obj: Any, root: str = "$") -> Iterator[SensitiveHit]:
    """Yield sensitive hits (by field name and/or by value) for every scalar leaf."""
    for path, key, value in iter_leaves(obj, root):
        if value is None or value == "" or isinstance(value, bool):
            continue
        ck = _clean_key(key)
        by_value = classify_value(value)
        if by_value:
            yield SensitiveHit(path, key, by_value[0], by_value[1], "value", mask_value(value))
            continue
        for sclass, pattern, rule in _NAME_RULES:
            if pattern.search(ck):
                # a boolean-ish / empty value on a sensitive-looking name is noise; require real content
                yield SensitiveHit(path, key, sclass, rule, "name", mask_value(value))
                break


# ---------------------------------------------------------------------- Salesforce record ids

KEY_PREFIXES: dict[str, str] = {
    "001": "Account",
    "003": "Contact",
    "005": "User",
    "006": "Opportunity",
    "00Q": "Lead",
    "00D": "Organization",
    "00e": "Profile",
    "012": "RecordType",
    "01s": "Pricebook2",
    "01t": "Product2",
    "01u": "PricebookEntry",
    "500": "Case",
    "801": "Order",
    "802": "OrderItem",
    "0Q0": "Quote",
    "800": "Contract",
    "0WO": "WebCart",
    "0a6": "CartItem",
    "0Zo": "WebStore",
}

_ID_RE = re.compile(r"^[A-Za-z0-9]{15}([A-Za-z0-9]{3})?$")
_CHECK = "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345"


def sf_id_checksum_valid(sf_id: str) -> bool:
    """Validate the 3-char case-insensitivity suffix of an 18-char Salesforce Id."""
    if len(sf_id) != 18:
        return True  # cannot verify 15-char ids
    base, suffix = sf_id[:15], sf_id[15:]
    expected = ""
    for chunk in (base[0:5], base[5:10], base[10:15]):
        bits = sum((1 << i) for i, ch in enumerate(chunk) if ch.isupper())
        expected += _CHECK[bits]
    return expected == suffix


def looks_like_sf_id(value: Any) -> str | None:
    """Return the sObject type name if ``value`` looks like a Salesforce Id with a known key prefix."""
    if not isinstance(value, str) or not _ID_RE.match(value):
        return None
    prefix = value[:3]
    if prefix not in KEY_PREFIXES:
        return None
    if not any(c.isdigit() for c in value[3:15]) and value.isalpha():
        return None
    if not sf_id_checksum_valid(value):
        return None
    return KEY_PREFIXES[prefix]


def find_sf_ids(obj: Any, root: str = "$") -> Iterator[tuple[str, str, str, str]]:
    """Yield (path, key, id, sobject_type) for every scalar that looks like a Salesforce Id."""
    for path, key, value in iter_leaves(obj, root):
        t = looks_like_sf_id(value)
        if t:
            yield path, key, str(value), t


# ---------------------------------------------------------------------- error / exception leakage

_ERROR_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bClass\.[A-Za-z0-9_.]+:\s*line\s*\d+,\s*column\s*\d+", re.I), "Apex stack frame (class/line/column)"),
    (re.compile(r"\bSystem\.[A-Za-z]+Exception\b"), "Apex system exception type"),
    (re.compile(r"\bSELECT\b.{1,300}?\bFROM\b\s+\w+", re.I | re.S), "SOQL statement text"),
    (re.compile(r"\b(INSERT|UPDATE|DELETE)_FAILED\b|\bFIELD_CUSTOM_VALIDATION_EXCEPTION\b|\bUNABLE_TO_LOCK_ROW\b"), "Salesforce DML error code"),
    (re.compile(r"\bat\s+[A-Za-z0-9_.$]+\([A-Za-z0-9_.]+:\d+\)"), "Java-style stack frame"),
    (re.compile(r"No such column '\w+' on entity '\w+'"), "object/field schema disclosure"),
]


def find_error_leaks(text: str) -> list[tuple[str, str]]:
    """Return [(description, matched excerpt)] for error/exception details present in ``text``."""
    hits = []
    for pattern, desc in _ERROR_PATTERNS:
        m = pattern.search(text)
        if m:
            hits.append((desc, m.group(0)[:160]))
    return hits
