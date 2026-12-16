"""The Experience Cloud check catalogue (skill schema v2) is consistent and honest."""

from __future__ import annotations

import pytest

from sentinel.runtime.prompts import render_skills
from sentinel.skills.registry import Check, Observability, PlannedPhase, Skill, load_skills

# Phase-3 controls the validation engine can run today (grows with each Phase 3 step)
PHASE_3_IMPLEMENTED = {"XC-ENC-002", "XC-DECL-001", "XC-DECL-002", "XC-GUIDE-002", "XC-GUIDE-003", "XC-SHARE-003", "XC-SHARE-004"}

CATALOGUE_SKILLS = ("salesforce_guest_user_security", "experience_cloud_csp_lws_locker", "experience_cloud_site_hardening")


@pytest.fixture(scope="module")
def skills() -> dict[str, Skill]:
    return {s.id: s for s in load_skills()}


@pytest.fixture(scope="module")
def checks(skills) -> list[Check]:
    return [c for sid in CATALOGUE_SKILLS for c in skills[sid].checks]


def test_catalogue_skills_are_schema_v2_and_dated(skills):
    for sid in CATALOGUE_SKILLS:
        s = skills[sid]
        assert s.schema_version == 2 and s.retrieved_on and s.checks, sid


def test_schema_v1_skills_still_load_without_checks(skills):
    v1 = [s for s in skills.values() if s.id not in CATALOGUE_SKILLS]
    assert len(v1) == 15 and all(s.schema_version == 1 and not s.checks for s in v1)


def test_check_ids_are_unique_across_skills(checks):
    ids = [c.id for c in checks]
    assert len(ids) == len(set(ids)) and len(ids) >= 50


def test_every_check_is_traceable_and_actionable(checks):
    for c in checks:
        assert c.source_url.startswith("https://"), c.id
        assert c.section and c.requirement and c.verification and c.evidence_required, c.id


def test_observability_is_consistent_with_planned_phase(checks):
    for c in checks:
        if c.observability is Observability.NOT_OBSERVABLE:
            assert c.planned_phase is PlannedPhase.FUTURE_WHITE_BOX, c.id
        elif c.observability is Observability.PASSIVE:
            assert c.planned_phase is PlannedPhase.PHASE_2, c.id
        else:
            assert c.planned_phase is PlannedPhase.PHASE_3, c.id


def test_every_documented_topic_has_checks(checks):
    areas = {c.id.split("-")[1] for c in checks}
    assert {"DECL", "MODEL", "GUIDE", "APEX", "FLOW", "SOQLI", "CSP", "LOCK", "CLICK", "AUTH", "ENC", "COOKIE", "SHARE"} <= areas


def test_things_a_client_cannot_see_are_never_claimed_as_verifiable(checks):
    by_id = {c.id: c for c in checks}
    # encryption at rest, org sharing configuration and Locker/LWS org setting are not visible from outside
    assert by_id["XC-ENC-003"].observability is Observability.NOT_OBSERVABLE
    assert by_id["XC-SHARE-001"].observability is Observability.NOT_OBSERVABLE
    assert by_id["XC-LOCK-002"].confidence.value == "unverified"


def test_prompt_lists_the_controls_so_the_agent_can_say_not_verified():
    text = render_skills(["experience_cloud_csp_lws_locker"])
    assert "XC-CSP-001" in text and "not verified" in text


def test_implemented_flag_matches_what_is_delivered(checks):
    for c in checks:
        expected = (c.observability is Observability.PASSIVE and c.planned_phase is PlannedPhase.PHASE_2) or c.id in PHASE_3_IMPLEMENTED
        assert c.implemented is expected, c.id


def test_every_rule_listed_in_the_catalogue_exists_in_the_code(checks):
    import re
    from pathlib import Path

    src = Path(__file__).resolve().parents[2] / "src" / "sentinel"
    code = "\n".join(p.read_text(encoding="utf-8") for p in src.rglob("*.py"))
    rule_ids = {r for c in checks for r in c.rule_ids}
    assert rule_ids
    missing = [r for r in rule_ids if not re.search(rf'"{re.escape(r)}"', code)]
    assert not missing, missing
