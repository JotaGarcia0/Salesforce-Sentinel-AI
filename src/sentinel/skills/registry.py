"""Skill registry: every skill is a folder ``skills/<id>/skill.json`` - adding one never touches core code.

Phase 1 ships the skill *manifests* (scope, rules covered by the code, expected evidence, official
references). RAG over official documentation (with title, URL, retrieval date, version, fragments) is Phase 4.
"""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, Field


class SkillReference(BaseModel):
    title: str
    url: str


class Observability(StrEnum):
    """What a black-box auditor can do about a documented control."""

    PASSIVE = "passive"  # decidable from traffic/pages the tester already captured (no new requests)
    ACTIVE_READ = "active_read"  # needs new read-only requests: allowlist, rate limit, human approval
    ACTIVE_WRITE = "active_write"  # needs state-changing requests: explicit approval, synthetic data only
    NOT_OBSERVABLE = "not_observable"  # not decidable from outside (org setup / metadata / source)


class Confidence(StrEnum):
    DIRECT = "direct"  # the signal is stated by the documentation (header, cookie attribute, ...)
    INFERRED = "inferred"  # reasonable inference from observable behaviour; report it as such
    UNVERIFIED = "unverified"  # candidate technique that must be validated on a lab site before it is trusted


class PlannedPhase(StrEnum):
    PHASE_2 = "phase2"  # passive Experience Cloud posture
    PHASE_3 = "phase3"  # active validation / UI API enumeration (needs approval)
    FUTURE_WHITE_BOX = "future_white_box"  # requires org metadata or source (parked)


class Check(BaseModel):
    """One verifiable statement extracted from an official document (skill schema v2)."""

    id: str = Field(pattern=r"^XC-[A-Z]+-\d{3}$")
    title: str
    requirement: str = Field(description="What the documentation asks for, paraphrased (not copied).")
    section: str = Field(description="Section/page of the source document the statement comes from.")
    source_url: str
    observability: Observability
    confidence: Confidence = Confidence.DIRECT
    planned_phase: PlannedPhase
    applies_to: list[str] = Field(default_factory=list, description="aura | lwr | guest | authenticated | all")
    evidence_required: list[str] = Field(default_factory=list)
    verification: str = Field(description="How it is verified in black box, or why it cannot be.")
    rule_ids: list[str] = Field(default_factory=list, description="Rules that raise findings for this check (may be empty for observation-only checks).")
    implemented: bool = Field(default=False, description="True when the platform evaluates this check on the captured traffic.")


class Skill(BaseModel):
    id: str
    title: str
    description: str
    status: str = Field(default="seed", description="seed = manifest only; active = rules implemented in code; planned")
    covers_rules: list[str] = Field(default_factory=list)
    audit_guidance: list[str] = Field(default_factory=list)
    expected_evidence: list[str] = Field(default_factory=list)
    references: list[SkillReference] = Field(default_factory=list)
    schema_version: int = 1
    retrieved_on: str | None = Field(default=None, description="ISO date the source documents were read (schema v2).")
    checks: list[Check] = Field(default_factory=list)


def default_skills_dir() -> Path:
    # repo layout: <root>/skills ; override with SENTINEL_SKILLS_DIR
    import os

    env = os.environ.get("SENTINEL_SKILLS_DIR")
    if env:
        return Path(env)
    return Path(__file__).resolve().parents[3] / "skills"


def load_skills(directory: Path | None = None) -> list[Skill]:
    d = directory or default_skills_dir()
    skills: list[Skill] = []
    if not d.exists():
        return skills
    for f in sorted(d.glob("*/skill.json")):
        try:
            skills.append(Skill.model_validate_json(f.read_text(encoding="utf-8")))
        except ValueError:
            continue  # a malformed skill must not break the platform
    return skills
