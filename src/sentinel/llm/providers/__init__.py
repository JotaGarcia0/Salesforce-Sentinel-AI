from __future__ import annotations

from typing import Protocol

from sentinel.llm.types import LLMRequest, LLMResponse


class LLMProvider(Protocol):
    """Low-level provider: one request, one response. Retries, budgets, sanitising live in the gateway."""

    name: str

    def complete(self, request: LLMRequest) -> LLMResponse: ...
