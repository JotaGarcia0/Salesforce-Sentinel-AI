"""Evidence ledger: the anti-hallucination backbone.

Only *tools* create evidence (from real HAR entries, source files, site map...). The LLM can only *cite* evidence
by id. A finding whose evidence ids do not resolve here is rejected, so the model cannot invent proof.
"""

from __future__ import annotations

import threading

from sentinel.domain.models import EvidenceRef


class EvidenceLedger:
    def __init__(self) -> None:
        self._items: dict[str, EvidenceRef] = {}
        self._by_digest: dict[str, str] = {}
        self._lock = threading.Lock()

    def add(self, ref: EvidenceRef) -> str:
        """Register evidence produced by a tool; identical evidence (same source/location) keeps one id."""
        key = f"{ref.digest}|{ref.excerpt}"
        with self._lock:
            existing = self._by_digest.get(key)
            if existing:
                return existing
            self._items[ref.id] = ref
            self._by_digest[key] = ref.id
            return ref.id

    def get(self, evidence_id: str) -> EvidenceRef | None:
        with self._lock:
            return self._items.get(evidence_id)

    def resolve(self, ids: list[str]) -> tuple[list[EvidenceRef], list[str]]:
        """(found, missing) preserving order and removing duplicates."""
        found: list[EvidenceRef] = []
        missing: list[str] = []
        seen: set[str] = set()
        for i in ids:
            if i in seen:
                continue
            seen.add(i)
            ref = self.get(i)
            (found if ref else missing).append(ref or i)  # type: ignore[arg-type]
        return found, missing

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)

    def all(self) -> list[EvidenceRef]:
        with self._lock:
            return list(self._items.values())
