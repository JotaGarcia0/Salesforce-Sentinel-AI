"""The passive posture analyzer inside a full audit (no LLM)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sentinel.domain.enums import AgentId, AuditMode, RunStatus, ValidationState
from sentinel.domain.models import ActorContext, AuditInputs
from sentinel.services.audit_service import AuditService
from tests.unit.test_posture import weak_entries

FIX = Path(__file__).resolve().parents[2] / "fixtures"


def _har_file(tmp_path: Path) -> str:
    path = tmp_path / "weak.har"
    path.write_text(json.dumps({"log": {"entries": weak_entries()}}), encoding="utf-8")
    return str(path)

@pytest.fixture
def svc(settings):
    return AuditService(settings)


def test_posture_findings_and_observations_reach_the_report(svc, tmp_path):
    inputs = AuditInputs(har_files=[_har_file(tmp_path)], actor=ActorContext(identity="guest"))
    report = svc.run_new("posture", AuditMode.BLACK_BOX, inputs)
    run = next(r for r in report.agent_runs if r.agent == AgentId.POSTURE)
    assert run.status == RunStatus.COMPLETED and run.findings_count >= 5
    rules = {f.rule_id for f in report.findings}
    assert {"POSTURE-CSP-004", "POSTURE-CLICK-001", "POSTURE-TLS-001", "POSTURE-SCRIPT-001"} <= rules
    assert not any(f.validation.state == ValidationState.CONFIRMED for f in report.findings)
    data = next(d for d in report.insights if d["agent"] == AgentId.POSTURE.value)
    assert len(data["posture"]) >= 28 and data["facts"]
    # CSP/HSTS/framing moved out of the generic header rule: no duplicate findings for the same defect
    hdr = [f for f in report.findings if f.rule_id == "RECON-HDR-001"]
    assert all("Content-Security-Policy" not in f.description and "X-Frame-Options" not in f.description for f in hdr)


def test_lab_capture_still_runs_and_is_honest_about_what_it_cannot_see(svc):
    inputs = AuditInputs(har_files=[str(FIX / "har" / "lab_user_a.har")], actor=ActorContext(label="USER_A", identity="authenticated"))
    report = svc.run_new("lab", AuditMode.BLACK_BOX, inputs)
    run = next(r for r in report.agent_runs if r.agent == AgentId.POSTURE)
    assert run.status == RunStatus.COMPLETED
    data = next(d for d in report.insights if d["agent"] == AgentId.POSTURE.value)
    by_id = {o["check_id"]: o for o in data["posture"]}
    # the lab HAR has no login page and its document carries no CSP: checks that depend on them are NOT_OBSERVED, never a pass
    assert by_id["XC-AUTH-001"]["status"] == "NOT_OBSERVED"
    assert {by_id[c]["status"] for c in ("XC-CSP-003", "XC-CSP-004", "XC-CSP-005", "XC-CSP-006", "XC-CSP-007", "XC-LOCK-002")} == {"NOT_OBSERVED"}
    assert by_id["XC-CSP-001"]["status"] == "NOT_MET"  # a document without CSP is a deviation, a policy-level check is not a pass
    assert by_id["XC-GUIDE-001"]["status"] == "NOT_APPLICABLE"


def test_posture_agent_is_skipped_without_traffic(svc):
    report = svc.run_new("no-har", AuditMode.WHITE_BOX, AuditInputs(apex_paths=[str(FIX / "lab_org" / "classes")]))
    run = next(r for r in report.agent_runs if r.agent == AgentId.POSTURE)
    assert run.status == RunStatus.SKIPPED


def test_report_carries_the_coverage_matrix_and_the_pdf_shows_it(svc, tmp_path):
    pypdf = pytest.importorskip("pypdf")
    inputs = AuditInputs(har_files=[_har_file(tmp_path)], actor=ActorContext(identity="guest"))
    report = svc.run_new("coverage", AuditMode.BLACK_BOX, inputs)
    cov = report.coverage
    assert cov and len(cov["rows"]) == 55
    assert cov["by_group"]["pending_phase_3"] == 16 and cov["by_group"]["not_verifiable_black_box"] == 11
    assert cov["by_group"]["verified"] + cov["by_group"]["needs_data"] == 28
    assert cov["by_group"]["verified"] > 0
    pdf, _ = svc.export(report.audit.id, "pdf")
    text = " ".join(p.extract_text() for p in pypdf.PdfReader(__import__("io").BytesIO(pdf)).pages)
    assert "Control coverage" in text and "XC-CSP-001" in text


def test_audit_without_traffic_still_gets_a_matrix_with_nothing_evaluated(svc):
    report = svc.run_new("no-har", AuditMode.WHITE_BOX, AuditInputs(apex_paths=[str(FIX / "lab_org" / "classes")]))
    assert report.coverage["by_group"].get("verified", 0) == 0
    assert report.coverage["by_group"]["needs_data"] == 28
