"""Agent contract and shared execution context."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from sentinel.analyzers.apex import discover_apex_classes
from sentinel.analyzers.apex.model import ApexClass
from sentinel.analyzers.apex.security import ApexIndex
from sentinel.analyzers.har import HarCapture, load_har
from sentinel.analyzers.lwc_source import LwcComponent, discover_lwc_components
from sentinel.core.config import Settings
from sentinel.domain.enums import AgentId, AuditMode, RunStatus
from sentinel.domain.models import AgentRun, AgentTask, Audit, Finding
from sentinel.domain.sitemap import SiteMap
from sentinel.llm.gateway import LLMGateway
from sentinel.runtime.evidence import EvidenceLedger
from sentinel.runtime.memory import AuditMemory
from sentinel.validation.scope import OperationLog


@dataclass
class Artifacts:
    """Everything the audit was given, parsed once and shared read-only by the agents."""

    hars: list[HarCapture] = field(default_factory=list)
    apex_classes: list[ApexClass] = field(default_factory=list)
    lwc_components: list[LwcComponent] = field(default_factory=list)
    metadata_paths: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    sitemap: SiteMap | None = None

    @property
    def apex_index(self) -> ApexIndex:
        return ApexIndex(self.apex_classes)

    @classmethod
    def load(cls, audit: Audit) -> Artifacts:
        inp = audit.inputs
        art = cls()
        for h in inp.har_files:
            try:
                cap = load_har(h)
                art.hars.append(cap)
                art.notes += [f"{cap.source}: {w}" for w in cap.warnings]
            except (OSError, ValueError) as exc:
                art.notes.append(f"HAR '{Path(h).name}' could not be loaded: {exc}")
        if inp.sitemap_file:
            try:
                art.sitemap = SiteMap.model_validate_json(Path(inp.sitemap_file).read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                art.notes.append(f"Site map could not be loaded: {exc}")
        # LWC JavaScript is delivered to every browser, so black-box auditors legitimately have it.
        art.lwc_components = discover_lwc_components(inp.lwc_paths) if inp.lwc_paths else []
        if audit.mode == AuditMode.BLACK_BOX:
            if inp.apex_paths or inp.metadata_paths:
                art.notes.append(
                    "BLACK_BOX audit: Apex source and metadata were supplied but are ignored (an external attacker does not have them). "
                    "Use WHITE_BOX or COMBINED to analyse them."
                )
        else:
            art.apex_classes = discover_apex_classes(inp.apex_paths) if inp.apex_paths else []
            art.metadata_paths = list(inp.metadata_paths)
            bad = [c for c in art.apex_classes if c.parse_errors]
            for c in bad:
                art.notes.append(f"{c.file}: {c.parse_errors} syntax node(s) not understood by the Apex parser - analysis may be incomplete")
        return art


@dataclass
class AgentContext:
    audit: Audit
    artifacts: Artifacts
    settings: Settings
    oplog: OperationLog
    gateway: LLMGateway | None = None
    evidence: EvidenceLedger = field(default_factory=EvidenceLedger)  # shared by all agents of the audit
    memory: AuditMemory = field(default_factory=AuditMemory)
    shared: dict[str, Any] = field(default_factory=dict)  # cross-agent scratch (e.g. current findings for correlation)
    baseline: dict[str, Any] = field(default_factory=dict)  # lazily computed deterministic-rule results per agent
    baseline_lock: Any = field(default_factory=threading.Lock)
    http_transport: Any = None  # test hook (httpx transport)


@dataclass
class AgentResult:
    findings: list[Finding] = field(default_factory=list)
    run: AgentRun | None = None
    data: dict[str, Any] = field(default_factory=dict)


class Agent(Protocol):
    id: AgentId

    def applicable(self, ctx: AgentContext) -> tuple[bool, str]: ...

    def run(self, ctx: AgentContext) -> AgentResult: ...


def start_run(agent: AgentId) -> AgentRun:
    return AgentRun(agent=agent, status=RunStatus.RUNNING)


def finish_run(run: AgentRun, findings: list[Finding], status: RunStatus = RunStatus.COMPLETED) -> AgentRun:
    run.status = status
    run.findings_count = len(findings)
    run.ended_at = datetime.now(UTC)
    return run


def skipped(agent: AgentId, reason: str) -> AgentResult:
    run = AgentRun(agent=agent, status=RunStatus.SKIPPED, notes=[reason])
    run.ended_at = datetime.now(UTC)
    run.tasks.append(AgentTask(name="applicability check", status=RunStatus.SKIPPED, detail=reason))
    return AgentResult(run=run)
