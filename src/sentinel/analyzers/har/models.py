from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class TrafficKind(StrEnum):
    AURA = "AURA"
    LWR_APEX = "LWR_APEX"
    REST = "SALESFORCE_REST"
    APEX_REST = "APEX_REST"
    SALESFORCE_OTHER = "SALESFORCE_OTHER"
    STATIC = "STATIC"
    OTHER = "OTHER"


@dataclass
class ParsedCookie:
    name: str
    secure: bool
    http_only: bool
    same_site: str | None
    domain: str | None
    path: str | None


@dataclass
class ApexCall:
    """One Apex invocation observed in the traffic (Aura ApexAction or LWR apex/execute)."""

    entry_index: int
    action_id: str | None
    classname: str
    method: str
    params: dict[str, Any]
    cacheable: bool | None
    state: str | None  # SUCCESS / ERROR / INCOMPLETE ...
    return_value: Any
    return_path: str  # JSON path of the returned data inside the response body
    error: Any
    namespace: str | None = None

    @property
    def qualified_name(self) -> str:
        return f"{self.classname}.{self.method}"


@dataclass
class HarEntry:
    index: int
    method: str
    url: str
    host: str
    path: str
    query: dict[str, list[str]]
    request_headers: dict[str, str]
    request_body: str
    status: int
    response_headers: dict[str, str]
    response_body: str
    response_mime: str
    kind: TrafficKind
    set_cookies: list[ParsedCookie] = field(default_factory=list)
    response_json: Any = None
    apex_calls: list[ApexCall] = field(default_factory=list)

    @property
    def summary(self) -> str:
        return f"{self.method} {self.host}{self.path} -> {self.status}"


@dataclass
class HarCapture:
    source: str
    entries: list[HarEntry]
    warnings: list[str] = field(default_factory=list)

    def apex_calls(self) -> list[ApexCall]:
        return [c for e in self.entries for c in e.apex_calls]
