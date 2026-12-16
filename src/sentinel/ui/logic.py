"""Pure data shaping for the UI (no Streamlit): easy to unit-test. Inputs are the JSON dicts returned by the API."""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import Any

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
STATES = ["DETECTED", "POTENTIAL", "VALIDATION_REQUIRED", "CONFIRMED", "NOT_REPRODUCIBLE", "FALSE_POSITIVE", "ACCEPTED_RISK"]
HUMAN_TARGET_STATES = ["VALIDATION_REQUIRED", "POTENTIAL", "NOT_REPRODUCIBLE", "FALSE_POSITIVE", "ACCEPTED_RISK"]  # CONFIRMED is Phase 3
BUCKET_LABELS = {
    "A": "A - Confirmed vulnerabilities",
    "B": "B - Potential / validation required",
    "C": "C - Insecure configuration",
    "D": "D - Hardening",
    "E": "E - Insufficient information",
}
SEVERITY_ICON = {"CRITICAL": "🟥", "HIGH": "🟧", "MEDIUM": "🟨", "LOW": "🟦", "INFO": "⬜"}
SEVERITY_COLOR = {"CRITICAL": "#d7263d", "HIGH": "#f46036", "MEDIUM": "#f5b700", "LOW": "#2e86de", "INFO": "#8d99ae"}


def _sev_rank(s: str) -> int:
    return len(SEVERITIES) - SEVERITIES.index(s) if s in SEVERITIES else 0


def severity_counts(findings: list[dict]) -> dict[str, int]:
    c = Counter(f["severity"] for f in findings)
    return {s: c.get(s, 0) for s in SEVERITIES}


def state_counts(findings: list[dict]) -> dict[str, int]:
    c = Counter(f["validation"]["state"] for f in findings)
    return {s: c.get(s, 0) for s in STATES}


def is_ai(f: dict) -> bool:
    return "ai-reasoned" in f.get("tags", [])


def finding_rows(findings: list[dict]) -> list[dict[str, Any]]:
    return [
        {
            "id": f["id"], "severity": f["severity"], "state": f["validation"]["state"], "bucket": f["bucket"], "rule": f["rule_id"],
            "title": f["title"], "target": f.get("affected_method") or f["affected_asset"], "agent": f["produced_by"],
            "source": "AI" if is_ai(f) else "rules", "priority": f.get("attributes", {}).get("priority", 0),
        }
        for f in findings
    ]


def filter_findings(
    findings: list[dict], *, severities: list[str] | None = None, states: list[str] | None = None, agents: list[str] | None = None,
    source: str = "all", text: str = "",
) -> list[dict]:
    out = []
    needle = text.strip().lower()
    for f in findings:
        if severities and f["severity"] not in severities:
            continue
        if states and f["validation"]["state"] not in states:
            continue
        if agents and f["produced_by"] not in agents:
            continue
        if source == "AI" and not is_ai(f):
            continue
        if source == "rules" and is_ai(f):
            continue
        if needle and needle not in " ".join([f["title"], f["rule_id"], f.get("affected_method") or "", f["affected_asset"], f["description"]]).lower():
            continue
        out.append(f)
    return sorted(out, key=lambda f: (-_sev_rank(f["severity"]), -f.get("attributes", {}).get("priority", 0)))


def duration_s(run: dict) -> float | None:
    if not run.get("ended_at") or not run.get("started_at"):
        return None
    try:
        return round((datetime.fromisoformat(run["ended_at"]) - datetime.fromisoformat(run["started_at"])).total_seconds(), 2)
    except ValueError:
        return None


def uses_llm(run: dict) -> bool:
    return any(str(t).startswith("LLM:") for t in run.get("tools_used", []))


def agent_rows(report: dict) -> list[dict[str, Any]]:
    return [
        {"agent": r["agent"], "status": r["status"], "engine": "LLM" if uses_llm(r) else "rules", "findings": r["findings_count"],
         "tools": len([t for t in r.get("tools_used", []) if not str(t).startswith("LLM:")]), "seconds": duration_s(r),
         "notes": len(r.get("notes", [])), "errors": len(r.get("errors", []))}
        for r in report["agent_runs"]
    ]


def llm_agent_rows(usage: dict) -> list[dict[str, Any]]:
    rows = [
        {"agent": a, "calls": v["calls"], "tokens": v["tokens"], "cost_usd": v["cost_usd"], "errors": v["errors"], "why": ", ".join(v["purposes"])}
        for a, v in usage.get("by_agent", {}).items()
    ]
    return sorted(rows, key=lambda r: -r["tokens"])


def budget_progress(usage: dict) -> dict[str, float | None]:
    b = usage.get("budget", {})
    tok = usage.get("total_tokens", 0)
    usd = usage.get("total_usd", 0.0)
    return {
        "tokens": min(1.0, tok / b["max_total_tokens"]) if b.get("max_total_tokens") else None,
        "usd": min(1.0, usd / b["max_usd"]) if b.get("max_usd") else None,
    }


def call_rows(calls: list[dict]) -> list[dict[str, Any]]:
    return [
        {"at": c["at"], "agent": c["agent"], "purpose": c["purpose"], "model": c["model"], "status": c["status"],
         "in": c["input_tokens"], "out": c["output_tokens"], "cost_usd": c["cost_usd"], "ms": c["latency_ms"], "attempts": c["attempts"],
         "redactions": sum(c.get("redactions", {}).values()), "tools_requested": ", ".join(c.get("tools_requested", [])), "error": c.get("error")}
        for c in calls
    ]


def proposals(report: dict) -> list[dict[str, Any]]:
    out = []
    for ins in report.get("insights", []):
        for p in ins.get("validation_proposals", []):
            out.append({**p, "from_agent": p.get("agent") or ins.get("agent")})
    return out


def ai_insights(report: dict) -> list[dict[str, Any]]:
    """Per-agent AI side data: summary, judged-not-vulnerable, open questions, rule candidates the AI did not report."""
    return [i for i in report.get("insights", []) if any(k in i for k in ("ai_summary", "judged_not_vulnerable", "open_questions", "baseline_not_reported"))]


def sitemap_page_rows(sm: dict) -> list[dict[str, Any]]:
    rows = []
    for p in sm["pages"]:
        kinds = Counter(a["kind"] for a in p["actions"])
        apex = sorted({c["apex"] for c in [*p["api_calls"], *(c for a in p["actions"] for c in a["api_calls"])] if c.get("apex")})
        rows.append({"url": p["url"], "title": p.get("title"), "depth": p["depth"], "status": p.get("status"), "components": len(p["components"]),
                     "apex_methods": ", ".join(apex), "safe": kinds.get("SAFE", 0), "write/unknown": kinds.get("WRITE", 0) + kinds.get("UNKNOWN", 0),
                     "forbidden": kinds.get("FORBIDDEN", 0), "error": p.get("error")})
    return rows


def sitemap_action_rows(sm: dict) -> list[dict[str, Any]]:
    return [
        {"page": p["url"], "label": a["label"], "kind": a["kind"], "status": a["status"], "why": a["reason"], "approved_by": a.get("approved_by"),
         "server_calls": ", ".join(sorted({c["apex"] or c["url_path"] for c in a["api_calls"]}))}
        for p in sm["pages"] for a in p["actions"]
    ]


def sitemap_apex_rows(sm: dict) -> list[dict[str, Any]]:
    methods: dict[str, set[str]] = {}
    for p in sm["pages"]:
        for c in [*p["api_calls"], *(c for a in p["actions"] for c in a["api_calls"])]:
            if c.get("apex"):
                methods.setdefault(c["apex"], set()).add(p["url"])
    return [{"apex_method": m, "pages": len(u), "where": ", ".join(sorted(u))} for m, u in sorted(methods.items())]


def sitemap_summary(sm: dict) -> dict[str, Any]:
    actions = [a for p in sm["pages"] for a in p["actions"]]
    return {
        "pages": len(sm["pages"]), "skipped": len(sm.get("skipped", [])), "components": len({c for p in sm["pages"] for c in p["components"]}),
        "apex_methods": len(sitemap_apex_rows(sm)), "actions": len(actions), "pending": sum(1 for a in actions if a["status"] == "PENDING_APPROVAL"),
    }


# ----------------------------------------------------------------------------- coverage matrix
COVERAGE_GROUP_LABELS = {
    "verified": "Verified on this traffic",
    "needs_data": "Verifiable, but the capture lacked data",
    "pending_phase_3": "Pending Phase 3 (active tests, approval)",
    "not_verifiable_black_box": "Not verifiable in black box",
}
COVERAGE_STATUS_ICON = {
    "MET": "\u2705", "NOT_MET": "\u274c", "INFO": "\u2139\ufe0f", "NOT_APPLICABLE": "\u2796", "NOT_OBSERVED": "\u2754", "NOT_EVALUATED": "\u2754",
    "PENDING_PHASE_3": "\u23f3", "NOT_VERIFIABLE_BLACK_BOX": "\U0001f6ab",
}


def coverage_rows(coverage: dict, *, groups: list[str] | None = None, skills: list[str] | None = None, text: str = "") -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    needle = text.strip().lower()
    for r in (coverage or {}).get("rows", []):
        if groups and r["group"] not in groups:
            continue
        if skills and r["skill_id"] not in skills:
            continue
        if needle and needle not in " ".join([r["check_id"], r["title"], r["summary"], r["section"]]).lower():
            continue
        out.append({
            "Check": r["check_id"], "Status": f"{COVERAGE_STATUS_ICON.get(r['status'], '')} {r['status']}", "Control": r["title"],
            "Result / why": r["summary"], "Inferred": "yes" if r["inferred"] else "", "Findings": len(r["finding_ids"]),
            "Phase": r["planned_phase"], "Skill": r["skill_id"],
        })
    return out
