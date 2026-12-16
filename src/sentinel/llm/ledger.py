"""Per-audit usage ledger: who used the LLM, for what, how many tokens and how much it cost; budgets."""

from __future__ import annotations

import threading
from collections import defaultdict
from typing import Any

from pydantic import BaseModel

from sentinel.domain.models import LLMCallRecord
from sentinel.llm.errors import BudgetExceeded


class BudgetPolicy(BaseModel):
    max_total_tokens: int | None = 1_500_000
    max_usd: float | None = 10.0
    per_agent_tokens: dict[str, int] = {}


class UsageLedger:
    def __init__(self, audit_id: str | None, budget: BudgetPolicy | None = None):
        self.audit_id = audit_id
        self.budget = budget or BudgetPolicy()
        self._records: list[LLMCallRecord] = []
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ recording

    def record(self, rec: LLMCallRecord) -> None:
        rec.audit_id = self.audit_id
        with self._lock:
            self._records.append(rec)

    @property
    def records(self) -> list[LLMCallRecord]:
        with self._lock:
            return list(self._records)

    # ------------------------------------------------------------------ totals

    def _tokens(self, rec: LLMCallRecord) -> int:
        return rec.input_tokens + rec.output_tokens + rec.cache_read_tokens + rec.cache_write_tokens

    def total_tokens(self, agent: str | None = None) -> int:
        return sum(self._tokens(r) for r in self.records if agent is None or r.agent == agent)

    def total_usd(self) -> float:
        return sum(r.cost_usd or 0.0 for r in self.records)

    def unpriced_calls(self) -> int:
        return sum(1 for r in self.records if r.status == "ok" and r.cost_usd is None)

    # ------------------------------------------------------------------ budget

    def check(self, agent: str, estimated_input_tokens: int = 0) -> None:
        """Raise BudgetExceeded *before* a call if it would not fit (post-call overshoot of one call is possible)."""
        b = self.budget
        used = self.total_tokens()
        if b.max_total_tokens is not None and used + estimated_input_tokens > b.max_total_tokens:
            raise BudgetExceeded(f"audit token budget exhausted ({used}/{b.max_total_tokens})")
        if b.max_usd is not None and self.total_usd() >= b.max_usd:
            raise BudgetExceeded(f"audit cost budget exhausted (${self.total_usd():.2f}/${b.max_usd:.2f})")
        cap = b.per_agent_tokens.get(agent)
        if cap is not None and self.total_tokens(agent) + estimated_input_tokens > cap:
            raise BudgetExceeded(f"{agent} token budget exhausted ({self.total_tokens(agent)}/{cap})")

    def remaining_tokens(self) -> int | None:
        if self.budget.max_total_tokens is None:
            return None
        return max(0, self.budget.max_total_tokens - self.total_tokens())

    # ------------------------------------------------------------------ reporting

    def summary(self) -> dict[str, Any]:
        by_agent: dict[str, dict[str, Any]] = defaultdict(lambda: {"calls": 0, "tokens": 0, "cost_usd": 0.0, "purposes": set(), "errors": 0})
        for r in self.records:
            a = by_agent[r.agent]
            a["calls"] += 1
            a["tokens"] += self._tokens(r)
            a["cost_usd"] += r.cost_usd or 0.0
            a["purposes"].add(r.purpose)
            if r.status != "ok":
                a["errors"] += 1
        return {
            "calls": len(self.records),
            "total_tokens": self.total_tokens(),
            "total_usd": round(self.total_usd(), 6),
            "unpriced_calls": self.unpriced_calls(),
            "budget": self.budget.model_dump(),
            "by_agent": {k: {**v, "purposes": sorted(v["purposes"]), "cost_usd": round(v["cost_usd"], 6)} for k, v in by_agent.items()},
        }
