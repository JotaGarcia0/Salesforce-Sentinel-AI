"""User-editable, NON-secret settings persisted to ``data/runtime_settings.json``.

Secrets (API keys, tokens) are never written here: they come from environment variables only.
"""

from __future__ import annotations

import json

from pydantic import BaseModel, Field

from sentinel.core.config import Settings


class RuntimeSettings(BaseModel):
    allowed_domains: list[str] = Field(default_factory=list)
    allowed_org_ids: list[str] = Field(default_factory=list)
    max_requests_per_audit: int = 50
    request_timeout_seconds: float = 10.0
    max_requests_per_second: float = 2.0
    llm_provider: str = "none"
    llm_model: str = "claude-sonnet-4-5"


def load_runtime_settings(settings: Settings) -> RuntimeSettings:
    path = settings.data_dir / "runtime_settings.json"
    base = RuntimeSettings(
        allowed_domains=list(settings.allowed_domains),
        max_requests_per_audit=settings.max_requests_per_audit,
        request_timeout_seconds=settings.request_timeout_seconds,
        max_requests_per_second=settings.max_requests_per_second,
        llm_provider=settings.llm_provider,
        llm_model=settings.llm_model,
    )
    if path.exists():
        try:
            return base.model_copy(update=json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            return base
    return base


def save_runtime_settings(settings: Settings, rs: RuntimeSettings) -> None:
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    (settings.data_dir / "runtime_settings.json").write_text(rs.model_dump_json(indent=2), encoding="utf-8")
