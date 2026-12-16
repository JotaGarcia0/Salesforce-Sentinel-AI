from __future__ import annotations

from sentinel.core.config import Settings
from sentinel.domain.models import Audit
from sentinel.llm.gateway import LLMGateway
from sentinel.llm.ledger import BudgetPolicy, UsageLedger
from sentinel.llm.pricing import PriceTable
from sentinel.llm.providers import LLMProvider
from sentinel.llm.sanitizer import Sanitizer, effective_policy


def build_provider(settings: Settings) -> LLMProvider | None:
    """The configured provider, or None => deterministic-only mode (no LLM calls at all)."""
    if settings.llm_provider == "anthropic" and settings.anthropic_api_key is not None:
        from sentinel.llm.providers.anthropic_provider import AnthropicProvider

        return AnthropicProvider(settings.anthropic_api_key.get_secret_value(), timeout=settings.llm_timeout_seconds)
    return None


def build_gateway(settings: Settings, audit: Audit, provider: LLMProvider | None = None, **kwargs) -> LLMGateway:
    """One gateway (sanitizer vault + usage ledger + circuit breaker) per audit."""
    provider = provider if provider is not None else build_provider(settings)
    ledger = UsageLedger(audit.id, BudgetPolicy(max_total_tokens=settings.budget_max_tokens, max_usd=settings.budget_max_usd))
    sanitizer = Sanitizer(effective_policy(settings.llm_data_policy, audit.data_is_synthetic))
    return LLMGateway(
        provider, settings, ledger, sanitizer,
        audit_llm_enabled=audit.llm_enabled, prices=PriceTable(settings.llm_prices_json), **kwargs,
    )
