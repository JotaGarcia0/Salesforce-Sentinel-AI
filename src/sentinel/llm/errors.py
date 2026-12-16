from __future__ import annotations


class LLMError(RuntimeError):
    """Base class for LLM layer failures."""


class LLMDisabled(LLMError):
    """LLM use is switched off (globally, for the audit, or for the agent)."""


class BudgetExceeded(LLMError):
    """Token or cost budget of the audit/agent is exhausted."""


class LLMUnavailable(LLMError):
    """Provider unreachable / circuit breaker open / retries exhausted."""


class LLMRateLimited(LLMError):
    def __init__(self, message: str, retry_after: float | None = None):
        super().__init__(message)
        self.retry_after = retry_after


class LLMTransientError(LLMError):
    """5xx / timeouts / connection errors - safe to retry."""


class LLMBadRequest(LLMError):
    """4xx other than 429 - retrying will not help."""


class StructuredOutputError(LLMError):
    """The model did not return output that validates against the requested schema."""
