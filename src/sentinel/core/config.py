"""Application settings, loaded from environment variables (prefix ``SENTINEL_``) or ``.env``.

Per-agent overrides (model, enabled, temperature, steps, token budget) are read by
``sentinel.llm.agent_config`` from ``SENTINEL_AGENT_<NAME>_<FIELD>`` variables or an agents JSON file.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_", env_file=".env", extra="ignore")

    data_dir: Path = Field(default=Path("data"), description="Where audits, artifacts and the DB live")
    database_url: str | None = Field(
        default=None, description="SQLAlchemy URL. Defaults to sqlite in data_dir (PostgreSQL ready)."
    )
    log_level: str = "INFO"
    api_url: str = "http://127.0.0.1:8000"

    # ------------------------------------------------------------------ LLM (AI-native core)
    llm_provider: str = Field(default="anthropic", description="anthropic | none  (none = deterministic-only mode)")
    llm_model: str = Field(default="claude-sonnet-4-5", description="Default model id. NOT verified by the project: set the id you have access to.")
    anthropic_api_key: SecretStr | None = None
    llm_temperature: float = 0.0
    llm_max_tokens_per_call: int = 4096
    llm_timeout_seconds: float = 120.0
    llm_max_retries: int = 4
    llm_retry_base_seconds: float = 2.0
    llm_retry_max_seconds: float = 60.0
    llm_circuit_failures: int = 5
    llm_circuit_cooldown_seconds: float = 60.0
    llm_data_policy: str = Field(default="masked", description="masked | structure_only | full_lab (full_lab only for synthetic-data audits)")
    llm_prices_json: str | None = Field(
        default=None,
        description='JSON {"model-prefix": {"input_per_mtok": 3.0, "output_per_mtok": 15.0}}. Overrides the built-in table.',
    )
    agents_file: Path | None = Field(default=None, description="Optional JSON with per-agent overrides")

    # Budgets per audit (defaults chosen by the product owner: medium)
    budget_max_tokens: int = 1_500_000
    budget_max_usd: float = 10.0
    agent_max_steps: int = 12

    # ------------------------------------------------------------------ execution limits (guarded HTTP client)
    max_requests_per_audit: int = 50
    request_timeout_seconds: float = 10.0
    max_requests_per_second: float = 2.0

    # Global default allowlist (an audit scope can only narrow it, never widen it)
    allowed_domains: list[str] = Field(default_factory=list)

    @property
    def effective_database_url(self) -> str:
        if self.database_url:
            return self.database_url
        self.data_dir.mkdir(parents=True, exist_ok=True)
        return f"sqlite:///{(self.data_dir / 'sentinel.db').as_posix()}"

    @property
    def llm_configured(self) -> bool:
        return self.llm_provider == "anthropic" and self.anthropic_api_key is not None


@lru_cache
def get_settings() -> Settings:
    return Settings()
