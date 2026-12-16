"""Coverage matrix: every catalogued control gets an honest status."""

from __future__ import annotations

from sentinel.coverage import CoverageGroup, CoverageStatus, build_coverage
from sentinel.domain.models import Finding
from sentinel.domain.posture import CheckObservation, CheckStatus
from sentinel.skills.registry import load_skills

PASSIVE = 28
ACTIVE = 16
NOT_OBSERVABLE = 11


def obs(check_id: str, status: CheckStatus, source: str = "a.har", **kw) -> CheckObservation:
    return CheckObservation(check_id=check_id, status=status, summary=f"{check_id} {status.value}", source=source, **kw)


def row(matrix, check_id):
    return next(r for r in matrix.rows if r.check_id == check_id)


def test_without_any_observation_the_matrix_still_lists_all_checks_and_never_claims_a_pass():
    m = build_coverage([], [])
    assert len(m.rows) == 55
    assert m.by_group == {"needs_data": PASSIVE, "pending_phase_3": ACTIVE, "not_verifiable_black_box": NOT_OBSERVABLE}
    assert {r.status for r in m.rows if r.group is CoverageGroup.NEEDS_DATA} == {CoverageStatus.NOT_EVALUATED}
    assert CoverageStatus.MET not in {r.status for r in m.rows}


def test_observations_move_passive_checks_to_verified_and_leave_the_rest_alone():
    m = build_coverage([obs("XC-CSP-001", CheckStatus.NOT_MET), obs("XC-CLICK-001", CheckStatus.MET)], [])
    assert row(m, "XC-CSP-001").status is CoverageStatus.NOT_MET and row(m, "XC-CSP-001").group is CoverageGroup.VERIFIED
    assert row(m, "XC-CLICK-001").status is CoverageStatus.MET
    assert m.by_group["verified"] == 2 and m.by_group["pending_phase_3"] == ACTIVE and m.by_group["not_verifiable_black_box"] == NOT_OBSERVABLE


def test_a_deviation_is_never_hidden_by_another_capture_that_passed():
    m = build_coverage([obs("XC-CSP-001", CheckStatus.MET, "a.har"), obs("XC-CSP-001", CheckStatus.NOT_MET, "b.har")], [])
    assert row(m, "XC-CSP-001").status is CoverageStatus.NOT_MET
    assert row(m, "XC-CSP-001").sources == ["a.har", "b.har"]
    m = build_coverage([obs("XC-CSP-001", CheckStatus.NOT_OBSERVED), obs("XC-CSP-001", CheckStatus.MET, "b.har")], [])
    assert row(m, "XC-CSP-001").status is CoverageStatus.MET


def test_observation_for_a_non_passive_check_cannot_upgrade_it():
    active = next(c for s in load_skills() for c in s.checks if c.observability.value == "active_read")
    hidden = next(c for s in load_skills() for c in s.checks if c.observability.value == "not_observable")
    m = build_coverage([obs(active.id, CheckStatus.MET), obs(hidden.id, CheckStatus.MET)], [])
    assert row(m, active.id).status is CoverageStatus.PENDING_PHASE_3
    assert row(m, hidden.id).status is CoverageStatus.NOT_VERIFIABLE_BLACK_BOX


def test_findings_are_linked_by_check_id_attribute():
    f = Finding.model_construct(id="F-1", rule_id="POSTURE-CSP-001", attributes={"check_ids": ["XC-CSP-001"]})
    m = build_coverage([obs("XC-CSP-001", CheckStatus.NOT_MET)], [f])
    assert row(m, "XC-CSP-001").finding_ids == ["F-1"]
    assert row(m, "XC-CLICK-001").finding_ids == []


def test_inferred_flag_follows_the_catalogue_confidence():
    m = build_coverage([obs("XC-LOCK-002", CheckStatus.INFO)], [])
    assert row(m, "XC-LOCK-002").inferred is True
    m = build_coverage([obs("XC-CSP-001", CheckStatus.MET)], [])
    assert row(m, "XC-CSP-001").inferred is False
