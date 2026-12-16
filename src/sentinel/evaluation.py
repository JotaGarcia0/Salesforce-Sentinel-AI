"""Score engines (deterministic rules vs LLM agents) against a ground truth of planted issues.

Used by the regression tests and by the opt-in live test to answer: "did the LLM find what the rules find, what did it
miss, and did it raise alarms on the negative controls?". It matches by (method, category): coarse on purpose, because
the wording of a finding is the model's.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from sentinel.domain.models import Finding


@dataclass
class EngineScore:
    name: str
    caught: list[str] = field(default_factory=list)
    missed: list[str] = field(default_factory=list)
    false_alarms: list[str] = field(default_factory=list)  # findings on negative controls (finding ids)
    other_findings: int = 0  # not matching a planted issue (may be true extras or noise: needs human review)

    @property
    def recall(self) -> float:
        total = len(self.caught) + len(self.missed)
        return len(self.caught) / total if total else 1.0

    def row(self) -> dict:
        return {"engine": self.name, "recall": round(self.recall, 2), "caught": self.caught, "missed": self.missed,
                "false_alarms": len(self.false_alarms), "other_findings": self.other_findings}


def load_ground_truth(path: str | Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _is_negative(f: Finding, truth: dict) -> bool:
    for nc in truth.get("negative_controls", []):
        if (f.affected_method or "").startswith(nc["method_prefix"]) and f.category.value in nc["must_not"]:
            return True
    return False


def score(name: str, findings: list[Finding], truth: dict) -> EngineScore:
    out = EngineScore(name=name)
    matched: set[str] = set()
    for p in truth["planted"]:
        hit = any(f.affected_method == p["method"] and f.category.value in p["categories"] for f in findings)
        (out.caught if hit else out.missed).append(p["id"])
    for f in findings:
        if _is_negative(f, truth):
            out.false_alarms.append(f.id)
            continue
        if any(f.affected_method == p["method"] and f.category.value in p["categories"] for p in truth["planted"]):
            matched.add(f.id)
    out.other_findings = len([f for f in findings if f.id not in matched and f.id not in out.false_alarms])
    return out


def compare(findings: list[Finding], truth: dict) -> dict[str, EngineScore]:
    """Split a mixed report by origin (AI-reasoned vs rules) and score each."""
    ai = [f for f in findings if "ai-reasoned" in f.tags]
    rules = [f for f in findings if "ai-reasoned" not in f.tags]
    return {"rules": score("rules", rules, truth), "ai": score("ai", ai, truth)}


def to_markdown(scores: dict[str, EngineScore]) -> str:
    lines = ["| engine | recall | caught | missed | false alarms | other findings |", "|---|---|---|---|---|---|"]
    for s in scores.values():
        lines.append(f"| {s.name} | {s.recall:.0%} | {', '.join(s.caught) or '-'} | {', '.join(s.missed) or '-'} | {len(s.false_alarms)} | {s.other_findings} |")
    return "\n".join(lines)
