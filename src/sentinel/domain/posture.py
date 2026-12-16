"""Outcome of evaluating one catalogue check (``skills/*/skill.json``) against the captured traffic."""

from __future__ import annotations

from enum import StrEnum

from pydantic import Field

from sentinel.domain.models import SentinelModel


class CheckStatus(StrEnum):
    MET = "MET"  # the observation satisfies the documented control
    NOT_MET = "NOT_MET"  # the observation deviates from the documented control (see findings)
    INFO = "INFO"  # context / inventory, no pass-fail judgement possible
    NOT_OBSERVED = "NOT_OBSERVED"  # the capture does not contain what is needed to decide: NOT a pass
    NOT_APPLICABLE = "NOT_APPLICABLE"  # the check does not apply to this capture (e.g. guest-only check, authenticated capture)


class CheckObservation(SentinelModel):
    check_id: str
    status: CheckStatus
    summary: str
    inferred: bool = Field(default=False, description="True when the status is an inference, not a direct reading")
    entry_indexes: list[int] = Field(default_factory=list, description="HAR entry indexes that support the status")
    source: str | None = Field(default=None, description="HAR / capture the observation comes from")
    finding_rule_ids: list[str] = Field(default_factory=list, description="Rules that raised findings for this check")
    details: dict[str, object] = Field(default_factory=dict)
