"""Compact, report-ready view of the validation plans of an audit (JSON report, PDF, UI).

Only facts that are safe to publish: what was asked, who approved it, what came back. Never cookies or headers.
"""

from __future__ import annotations

from typing import Any

from sentinel.domain.validation import ItemStatus, ValidationPlan


def validation_summary(plans: list[ValidationPlan]) -> dict[str, Any] | None:
    """``None`` when no plan exists (a passive audit has no validation section)."""
    if not plans:
        return None
    ordered = sorted(plans, key=lambda p: p.created_at)
    totals = {s.value: 0 for s in ItemStatus}
    out_plans: list[dict[str, Any]] = []
    for plan in ordered:
        items = []
        for item in plan.items:
            totals[item.status.value] += 1
            res = item.result
            items.append({
                "id": item.id, "title": item.title, "kind": item.kind.value, "identity": item.identity,
                "method": item.request.method, "url": item.request.url, "status": item.status.value,
                "checks": item.check_ids, "content_hash": item.content_hash,
                "approved_by": item.approval.by if item.approval else None,
                "approved_at": item.approval.at.isoformat() if item.approval else None,
                "write_ack": bool(item.approval and item.approval.write_ack),
                "outcome": res.outcome.value if res else None, "summary": res.summary if res else item.block_reason,
                "status_code": res.status_code if res else None,
            })
        out_plans.append({
            "id": plan.id, "created_at": plan.created_at.isoformat(), "parent_plan_id": plan.parent_plan_id,
            "followup_plan_id": plan.followup_plan_id, "last_run_by": plan.last_run_by,
            "last_run_at": plan.last_run_at.isoformat() if plan.last_run_at else None,
            "counts": plan.counts(), "notes": plan.notes, "new_finding_ids": plan.new_finding_ids, "items": items,
        })
    return {"plans": out_plans, "totals": totals}
