"""Ports (interfaces) the core depends on. Adapters implement them; agents never import a concrete tool."""

from __future__ import annotations

from typing import Protocol

from sentinel.domain.models import Report


class ReportWriterPort(Protocol):
    def write(self, report: Report, path: str) -> str: ...
