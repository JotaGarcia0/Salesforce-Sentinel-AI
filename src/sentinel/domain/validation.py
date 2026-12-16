"""Active validation (Phase 3): test plans, per-item human approval and results.

A plan is a list of *exact* requests. Nothing outside an approved item is ever sent, and an approval is bound to
the item's content hash: editing an item after approval invalidates it.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import Field, field_validator

from sentinel.core.redaction import SENSITIVE_HEADERS
from sentinel.domain.ids import new_id
from sentinel.domain.models import EvidenceRef, SentinelModel, utcnow
from sentinel.domain.posture import CheckObservation

ANONYMOUS = "ANONYMOUS"  # no session is attached to the request


class ItemKind(StrEnum):
    READ = "READ"  # GET/HEAD style, no state change
    WRITE = "WRITE"  # may change state: synthetic data only, separate explicit approval


class ItemStatus(StrEnum):
    PROPOSED = "PROPOSED"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXECUTED = "EXECUTED"
    BLOCKED = "BLOCKED"  # the scope guard or a safety rule stopped it, nothing was sent
    ERROR = "ERROR"  # sent, but the call failed (timeout, connection)


class Outcome(StrEnum):
    EXPECTED = "EXPECTED"  # the system behaved as the documented control says
    DEVIATION = "DEVIATION"  # the system deviates from the documented control
    INCONCLUSIVE = "INCONCLUSIVE"  # no decision possible from this response
    INFORMATIONAL = "INFORMATIONAL"  # inventory for a human to judge; no pass/fail is possible without declared expectations


class PlannedRequest(SentinelModel):
    method: str = "GET"
    url: str
    headers: dict[str, str] = Field(default_factory=dict, description="Non-secret headers only; session cookies are attached at run time")
    body: str | None = None
    plain_http: bool = Field(default=False, description="Deliberate http:// probe (redirect test). GET/HEAD only, never with a session")

    @field_validator("method")
    @classmethod
    def _upper(cls, v: str) -> str:
        return v.upper()

    @field_validator("headers")
    @classmethod
    def _no_secrets(cls, v: dict[str, str]) -> dict[str, str]:
        bad = [k for k in v if k.lower() in SENSITIVE_HEADERS]
        if bad:
            raise ValueError(f"credentials must not be part of a plan (found {bad}); sessions are attached at run time from memory")
        return v


class Approval(SentinelModel):
    by: str
    at: datetime = Field(default_factory=utcnow)
    note: str | None = None
    item_hash: str = Field(description="Content hash of the item at approval time")
    write_ack: bool = Field(default=False, description="Explicit acknowledgement that a WRITE item changes (synthetic) data")


class CheckVerdict(SentinelModel):
    outcome: Outcome
    summary: str


class ItemResult(SentinelModel):
    outcome: Outcome
    summary: str
    status_code: int | None = None
    elapsed_ms: int | None = None
    per_check: dict[str, CheckVerdict] = Field(default_factory=dict, description="Verdict per catalogue check when one request settles several")
    observed: dict[str, Any] = Field(default_factory=dict, description="Redacted facts read from the response")
    evidence: list[EvidenceRef] = Field(default_factory=list)
    executed_at: datetime = Field(default_factory=utcnow)


class PlanItem(SentinelModel):
    id: str = Field(default_factory=lambda: new_id("VI"))
    title: str
    hypothesis: str
    kind: ItemKind = ItemKind.READ
    identity: str = ANONYMOUS
    request: PlannedRequest
    evaluator: str = Field(description="Name of the deterministic evaluator that judges the response")
    params: dict[str, Any] = Field(default_factory=dict)
    check_ids: list[str] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list, description="Existing findings this test would settle")
    status: ItemStatus = ItemStatus.PROPOSED
    approval: Approval | None = None
    result: ItemResult | None = None
    block_reason: str | None = None

    @property
    def content_hash(self) -> str:
        raw = json.dumps(
            {
                "kind": self.kind.value, "identity": self.identity, "request": self.request.model_dump(mode="json"),
                "evaluator": self.evaluator, "params": self.params, "checks": sorted(self.check_ids), "findings": sorted(self.finding_ids),
            },
            sort_keys=True, default=str,
        )
        return hashlib.sha256(raw.encode()).hexdigest()[:24]

    @property
    def approval_valid(self) -> bool:
        return self.approval is not None and self.approval.item_hash == self.content_hash


class ValidationPlan(SentinelModel):
    id: str = Field(default_factory=lambda: new_id("VPL"))
    audit_id: str
    created_at: datetime = Field(default_factory=utcnow)
    items: list[PlanItem] = Field(default_factory=list)
    observations: list[CheckObservation] = Field(default_factory=list, description="Check observations produced by executed items")
    new_finding_ids: list[str] = Field(default_factory=list)
    parent_plan_id: str | None = None
    followup_plan_id: str | None = Field(default=None, description="Plan with the requests this run made necessary (needs its own approval)")
    followup_items: list[PlanItem] = Field(default_factory=list, description="Transient: moved into the follow-up plan by the service")
    last_run_by: str | None = None
    last_run_at: datetime | None = None
    notes: list[str] = Field(default_factory=list)

    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in ItemStatus}
        for i in self.items:
            out[i.status.value] += 1
        return out

    def item(self, item_id: str) -> PlanItem:
        for i in self.items:
            if i.id == item_id:
                return i
        raise KeyError(item_id)
