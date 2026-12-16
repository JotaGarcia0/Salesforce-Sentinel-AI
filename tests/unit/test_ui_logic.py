from sentinel.ui import logic


def finding(i, sev="HIGH", state="POTENTIAL", agent="A1", tags=(), method="C.m", prio=0, bucket="B"):
    return {"id": i, "severity": sev, "validation": {"state": state}, "produced_by": agent, "tags": list(tags), "affected_method": method,
            "affected_asset": "asset", "title": f"title {i}", "rule_id": f"R-{i}", "description": f"desc {i}", "attributes": {"priority": prio}, "bucket": bucket}


FS = [finding("1", "LOW", prio=1), finding("2", "CRITICAL", tags=["ai-reasoned"]), finding("3", "HIGH", "VALIDATION_REQUIRED", "A2", prio=9), finding("4", "HIGH", prio=2)]


def test_counts_cover_every_bucket_even_when_empty():
    assert logic.severity_counts(FS) == {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 0, "LOW": 1, "INFO": 0}
    assert logic.state_counts(FS)["VALIDATION_REQUIRED"] == 1 and logic.state_counts(FS)["CONFIRMED"] == 0


def test_filters_combine_and_sort_by_severity_then_priority():
    assert [f["id"] for f in logic.filter_findings(FS)] == ["2", "3", "4", "1"]
    assert [f["id"] for f in logic.filter_findings(FS, source="AI")] == ["2"]
    assert [f["id"] for f in logic.filter_findings(FS, source="rules", severities=["HIGH"])] == ["3", "4"]
    assert [f["id"] for f in logic.filter_findings(FS, agents=["A2"], states=["VALIDATION_REQUIRED"])] == ["3"]
    assert [f["id"] for f in logic.filter_findings(FS, text="DESC 4")] == ["4"]


def test_only_a_human_target_states_exclude_confirmed():
    assert "CONFIRMED" not in logic.HUMAN_TARGET_STATES


def test_budget_progress_is_capped_and_handles_unlimited():
    assert logic.budget_progress({"total_tokens": 2_000_000, "total_usd": 1, "budget": {"max_total_tokens": 1_000_000, "max_usd": 4}}) == {"tokens": 1.0, "usd": 0.25}
    assert logic.budget_progress({"total_tokens": 5, "total_usd": 0, "budget": {"max_total_tokens": None, "max_usd": None}}) == {"tokens": None, "usd": None}


def test_agent_rows_tell_llm_from_rules_and_compute_duration():
    runs = [{"agent": "X", "status": "COMPLETED", "findings_count": 1, "tools_used": ["har", "LLM:m"], "notes": ["n"], "errors": [], "started_at": "2026-01-01T00:00:00", "ended_at": "2026-01-01T00:00:02.5"},
            {"agent": "Y", "status": "SKIPPED", "findings_count": 0, "tools_used": [], "notes": [], "errors": [], "started_at": "2026-01-01T00:00:00", "ended_at": None}]
    rows = logic.agent_rows({"agent_runs": runs})
    assert rows[0]["engine"] == "LLM" and rows[0]["seconds"] == 2.5 and rows[0]["tools"] == 1
    assert rows[1]["engine"] == "rules" and rows[1]["seconds"] is None


def test_proposals_and_ai_insights_are_collected_from_insights():
    report = {"insights": [{"agent": "A", "validation_proposals": [{"title": "t", "agent": "A"}]}, {"agent": "B", "ai_summary": "s"}, {"agent": "C", "response_summary": []}]}
    assert [p["title"] for p in logic.proposals(report)] == ["t"]
    assert [i["agent"] for i in logic.ai_insights(report)] == ["B"]


def test_sitemap_rows_count_actions_by_kind_and_apex_methods():
    call = {"apex": "C.m", "url_path": "/aura"}
    sm = {"pages": [{"url": "/a", "title": "A", "depth": 0, "status": 200, "components": ["x"], "api_calls": [call], "error": None,
                     "actions": [{"label": "ok", "kind": "SAFE", "status": "EXECUTED", "reason": "r", "api_calls": []}, {"label": "del", "kind": "WRITE", "status": "PENDING_APPROVAL", "reason": "r", "api_calls": []}]}], "skipped": []}
    row = logic.sitemap_page_rows(sm)[0]
    assert row["safe"] == 1 and row["write/unknown"] == 1 and row["apex_methods"] == "C.m"
    assert logic.sitemap_summary(sm)["pending"] == 1 and logic.sitemap_apex_rows(sm)[0]["pages"] == 1


def test_coverage_rows_filter_by_group_skill_and_text():
    cov = {"rows": [
        {"check_id": "XC-A-001", "title": "CSP set", "summary": "ok", "section": "s", "group": "verified", "skill_id": "k1", "status": "MET", "inferred": False, "finding_ids": [], "planned_phase": "phase2"},
        {"check_id": "XC-B-001", "title": "Apex", "summary": "needs active", "section": "s", "group": "pending_phase_3", "skill_id": "k2", "status": "PENDING_PHASE_3", "inferred": True, "finding_ids": ["F"], "planned_phase": "phase3"},
    ]}
    assert len(logic.coverage_rows(cov)) == 2
    assert [r["Check"] for r in logic.coverage_rows(cov, groups=["pending_phase_3"])] == ["XC-B-001"]
    assert [r["Check"] for r in logic.coverage_rows(cov, skills=["k1"])] == ["XC-A-001"]
    assert [r["Check"] for r in logic.coverage_rows(cov, text="ACTIVE")] == ["XC-B-001"]
    assert logic.coverage_rows(None) == []
