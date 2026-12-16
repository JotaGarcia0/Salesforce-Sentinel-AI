"""Per-audit working memory shared by the agents (notes, hypotheses, context) - persisted as JSON."""

from __future__ import annotations

import json
import re
import threading
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, Field

from sentinel.domain.ids import new_id


class MemoryNote(BaseModel):
    id: str = Field(default_factory=lambda: new_id("MEM"))
    at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    agent: str
    text: str
    tags: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)


_WORD = re.compile(r"[A-Za-z0-9_.]{2,}")


class AuditMemory:
    MAX_NOTE_CHARS = 1500

    def __init__(self, path: Path | None = None):
        self.path = path
        self._notes: list[MemoryNote] = []
        self._lock = threading.Lock()
        if path and path.exists():
            try:
                self._notes = [MemoryNote.model_validate(n) for n in json.loads(path.read_text(encoding="utf-8"))]
            except (OSError, ValueError):
                self._notes = []

    def write(self, agent: str, text: str, tags: list[str] | None = None, evidence_ids: list[str] | None = None) -> MemoryNote:
        note = MemoryNote(agent=agent, text=text[: self.MAX_NOTE_CHARS], tags=sorted(set(tags or [])), evidence_ids=evidence_ids or [])
        with self._lock:
            self._notes.append(note)
            self._save()
        return note

    def search(self, query: str, limit: int = 10, tag: str | None = None) -> list[MemoryNote]:
        words = {w.lower() for w in _WORD.findall(query)}
        scored: list[tuple[int, MemoryNote]] = []
        with self._lock:
            notes = list(self._notes)
        for n in notes:
            if tag and tag not in n.tags:
                continue
            hay = {w.lower() for w in _WORD.findall(n.text)} | {t.lower() for t in n.tags}
            score = len(words & hay) if words else 1
            if score:
                scored.append((score, n))
        scored.sort(key=lambda t: (-t[0], t[1].at))
        return [n for _, n in scored[:limit]]

    def all(self) -> list[MemoryNote]:
        with self._lock:
            return list(self._notes)

    def _save(self) -> None:
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps([n.model_dump(mode="json") for n in self._notes], indent=1), encoding="utf-8")
