from __future__ import annotations

from pathlib import Path

from sentinel.domain.models import Report


class JsonReportWriter:
    def write(self, report: Report, path: str) -> str:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        return str(p)

    @staticmethod
    def dumps(report: Report) -> str:
        return report.model_dump_json(indent=2)
