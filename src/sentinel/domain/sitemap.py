"""Site map produced by the autonomous explorer: pages, their components, actions and server calls."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, Field


class ActionKind(StrEnum):
    SAFE = "SAFE"  # read-only UI interaction (tab, filter, pagination, expand)
    WRITE = "WRITE"  # likely changes data (save, delete, submit, pay, send...)
    UNKNOWN = "UNKNOWN"  # cannot tell -> treated like WRITE (needs human approval)
    FORBIDDEN = "FORBIDDEN"  # never executed (logout, delete account...)


class ActionStatus(StrEnum):
    DISCOVERED = "DISCOVERED"  # seen, not executed (SAFE ones are executed automatically -> EXECUTED)
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXECUTED = "EXECUTED"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"


class FormInfo(BaseModel):
    action: str | None = None
    method: str = "GET"
    fields: list[str] = Field(default_factory=list, description="Field names/types only, never values")


class PageApiCall(BaseModel):
    """A server call observed while the page loaded / a safe action ran."""

    kind: str  # AURA | LWR_APEX | SALESFORCE_REST | APEX_REST | SALESFORCE_OTHER | OTHER
    method: str
    url_path: str
    status: int
    apex: str | None = None  # Class.method when it is an Apex invocation
    returned_objects: list[str] = Field(default_factory=list)
    trigger: str = "load"  # load | action:<id>


class ActionCandidate(BaseModel):
    id: str
    page_url: str
    label: str
    tag: str
    kind: ActionKind
    reason: str
    status: ActionStatus = ActionStatus.DISCOVERED
    approved_by: str | None = None
    result_note: str | None = None
    api_calls: list[PageApiCall] = Field(default_factory=list)


class PageNode(BaseModel):
    url: str
    pattern: str = Field(description="URL with record Ids collapsed to {id}")
    title: str | None = None
    depth: int = 0
    status: int | None = None
    discovered_from: str | None = None
    components: list[str] = Field(default_factory=list, description="Custom element tags seen (LWC/Aura/Experience)")
    links: list[str] = Field(default_factory=list)
    forms: list[FormInfo] = Field(default_factory=list)
    actions: list[ActionCandidate] = Field(default_factory=list)
    api_calls: list[PageApiCall] = Field(default_factory=list)
    error: str | None = None


class SkippedUrl(BaseModel):
    url: str
    reason: str
    found_on: str | None = None


class SiteMap(BaseModel):
    start_url: str
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None
    pages: list[PageNode] = Field(default_factory=list)
    skipped: list[SkippedUrl] = Field(default_factory=list)
    limits_hit: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)

    def page(self, url: str) -> PageNode | None:
        return next((p for p in self.pages if p.url == url), None)

    def all_actions(self) -> list[ActionCandidate]:
        return [a for p in self.pages for a in p.actions]

    def apex_methods(self) -> dict[str, list[str]]:
        """Apex method -> pages that invoke it."""
        out: dict[str, set[str]] = {}
        for p in self.pages:
            for c in [*p.api_calls, *(c for a in p.actions for c in a.api_calls)]:
                if c.apex:
                    out.setdefault(c.apex, set()).add(p.url)
        return {k: sorted(v) for k, v in sorted(out.items())}

    def summary(self) -> dict:
        actions = self.all_actions()
        return {
            "start_url": self.start_url,
            "pages": len(self.pages),
            "skipped_urls": len(self.skipped),
            "components": len({c for p in self.pages for c in p.components}),
            "apex_methods": len(self.apex_methods()),
            "actions": {k.value: sum(1 for a in actions if a.kind == k) for k in ActionKind},
            "actions_pending_approval": sum(1 for a in actions if a.status == ActionStatus.PENDING_APPROVAL),
            "limits_hit": self.limits_hit,
        }
