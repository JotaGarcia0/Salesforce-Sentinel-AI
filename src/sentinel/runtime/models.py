"""Structured outputs exchanged between agents. The LLM can only produce these through a forced tool call."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, model_validator

from sentinel.domain.enums import Category, Likelihood, Severity
from sentinel.domain.ids import new_id

# NOTE: there is deliberately no CONFIRMED here. Only the exploit-validation engine or a human can confirm.
ProposedState = Literal["DETECTED", "POTENTIAL", "VALIDATION_REQUIRED"]
ProposedKind = Literal["vulnerability", "insecure_config", "hardening", "insufficient_info"]


class ProposedFinding(BaseModel):
    title: str = Field(min_length=5, max_length=200)
    description: str = Field(min_length=20, description="What is wrong and how it can be reached/abused. Facts only.")
    category: Category
    kind: ProposedKind = "vulnerability"
    state: ProposedState = "POTENTIAL"
    severity: Severity
    likelihood: Likelihood = Likelihood.UNKNOWN
    confidence: Literal["LOW", "MEDIUM", "HIGH"]
    affected_asset: str = Field(description="Page, LWC component, Apex class or endpoint")
    affected_method: str | None = Field(default=None, description="e.g. OrderController.getOrder")
    authorization_reasoning: str = Field(
        min_length=20,
        description="WHO is the user, WHAT are they entitled to see/do, and WHY the observed behaviour exceeds that "
        "(or why it is uncertain). Extra fields are not vulnerable by themselves.",
    )
    business_impact: str
    recommendation: str
    remediation: str = Field(description="Concrete fix, ideally with a code-level hint")
    evidence_ids: list[str] = Field(default_factory=list, description="Ids returned by tools. Never invent ids.")
    limitations: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _needs_evidence(self) -> ProposedFinding:
        if self.kind != "insufficient_info" and not self.evidence_ids:
            raise ValueError("every finding except kind=insufficient_info must cite at least one evidence id from a tool")
        return self


class NegativeJudgment(BaseModel):
    """Something inspected and judged NOT to be a vulnerability (so the choice is auditable)."""

    subject: str
    reasoning: str
    evidence_ids: list[str] = Field(default_factory=list)


class AgentReport(BaseModel):
    summary: str = Field(description="Short factual summary of what was analysed and concluded")
    findings: list[ProposedFinding] = Field(default_factory=list)
    judged_not_vulnerable: list[NegativeJudgment] = Field(default_factory=list)
    open_questions: list[str] = Field(
        default_factory=list, description="Things that could not be decided with the available evidence and what would resolve them"
    )


class ValidationProposal(BaseModel):
    """A test the agent would like to run. Never executed by the agent: a human must approve it (Phase 3)."""

    id: str = Field(default_factory=lambda: new_id("VP"))
    agent: str = ""
    title: str
    hypothesis: str
    steps: list[str] = Field(min_length=1)
    risk: Literal["passive", "active"] = "passive"
    actors: list[str] = Field(default_factory=list, description="e.g. USER_A, USER_B (synthetic)")
    evidence_ids: list[str] = Field(default_factory=list)
    status: Literal["PROPOSED"] = "PROPOSED"
    requires_human_approval: Literal[True] = True


class ChainProposal(BaseModel):
    title: str = Field(min_length=5)
    narrative: str = Field(min_length=20, description="Attack hypothesis built ONLY from the linked findings; say it is not confirmed")
    finding_ids: list[str] = Field(min_length=2)
    severity: Severity


class Escalation(BaseModel):
    finding_id: str
    reason: str = Field(min_length=10)


class PriorityNote(BaseModel):
    finding_id: str
    rationale: str = Field(min_length=10)


class SuspectedFalsePositive(BaseModel):
    finding_id: str
    reasoning: str = Field(min_length=20)
    evidence_ids: list[str] = Field(default_factory=list)


class CorrelationReport(BaseModel):
    """Output of the correlation agent. It can link and prioritise; it cannot confirm, dismiss or change severities."""

    summary: str
    chains: list[ChainProposal] = Field(default_factory=list)
    escalate_for_validation: list[Escalation] = Field(default_factory=list, description="POTENTIAL/DETECTED findings that deserve a controlled validation first")
    priority_notes: list[PriorityNote] = Field(default_factory=list)
    suspected_false_positives: list[SuspectedFalsePositive] = Field(default_factory=list, description="Annotation for the human reviewer; the state is NOT changed")
