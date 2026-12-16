"""Anthropic Messages API provider (official ``anthropic`` SDK, tool use native).

The SDK client is injectable so conversion and error mapping are unit-tested without network access.
Tests never hit the real API; use the opt-in live smoke test (tests/live) with a real key.
"""

from __future__ import annotations

from typing import Any

from sentinel.llm.errors import LLMBadRequest, LLMRateLimited, LLMTransientError
from sentinel.llm.types import (
    Block,
    LLMRequest,
    LLMResponse,
    Message,
    TextBlock,
    ToolResultBlock,
    ToolUseBlock,
    Usage,
)


def message_to_api(m: Message) -> dict[str, Any]:
    blocks: list[dict[str, Any]] = []
    for b in m.content:
        if isinstance(b, TextBlock):
            blocks.append({"type": "text", "text": b.text})
        elif isinstance(b, ToolUseBlock):
            blocks.append({"type": "tool_use", "id": b.id, "name": b.name, "input": b.input})
        elif isinstance(b, ToolResultBlock):
            blocks.append({"type": "tool_result", "tool_use_id": b.tool_use_id, "content": b.content, "is_error": b.is_error})
    return {"role": m.role, "content": blocks}


def request_to_api(req: LLMRequest) -> dict[str, Any]:
    kwargs: dict[str, Any] = {
        "model": req.model,
        "max_tokens": req.max_tokens,
        "temperature": req.temperature,
        "system": req.system,
        "messages": [message_to_api(m) for m in req.messages],
    }
    if req.tools:
        kwargs["tools"] = [{"name": t.name, "description": t.description, "input_schema": t.input_schema} for t in req.tools]
        tc = req.tool_choice
        if tc.mode == "any":
            kwargs["tool_choice"] = {"type": "any"}
        elif tc.mode == "tool" and tc.name:
            kwargs["tool_choice"] = {"type": "tool", "name": tc.name}
        else:
            kwargs["tool_choice"] = {"type": "auto"}
    return kwargs


def response_from_api(resp: Any) -> LLMResponse:
    content: list[Block] = []
    for b in getattr(resp, "content", []) or []:
        t = getattr(b, "type", "")
        if t == "text":
            content.append(TextBlock(text=b.text))
        elif t == "tool_use":
            content.append(ToolUseBlock(id=b.id, name=b.name, input=dict(b.input or {})))
    u = getattr(resp, "usage", None)
    usage = Usage(
        input_tokens=getattr(u, "input_tokens", 0) or 0,
        output_tokens=getattr(u, "output_tokens", 0) or 0,
        cache_read_tokens=getattr(u, "cache_read_input_tokens", 0) or 0,
        cache_write_tokens=getattr(u, "cache_creation_input_tokens", 0) or 0,
    )
    return LLMResponse(content=content, stop_reason=getattr(resp, "stop_reason", None), usage=usage, model=getattr(resp, "model", "") or "")


class AnthropicProvider:
    name = "anthropic"

    def __init__(self, api_key: str | None = None, timeout: float = 120.0, client: Any = None):
        if client is None:
            import anthropic

            client = anthropic.Anthropic(api_key=api_key, timeout=timeout, max_retries=0)  # retries are handled by the gateway
        self._client = client
        self._anthropic = None
        try:
            import anthropic as _a

            self._anthropic = _a
        except ImportError:  # pragma: no cover
            pass

    def complete(self, request: LLMRequest) -> LLMResponse:
        try:
            resp = self._client.messages.create(**request_to_api(request))
        except Exception as exc:  # map SDK errors to our taxonomy
            raise self._map_error(exc) from exc
        return response_from_api(resp)

    def _map_error(self, exc: Exception) -> Exception:
        a = self._anthropic
        if a is not None:
            if isinstance(exc, a.RateLimitError):
                retry_after = None
                headers = getattr(getattr(exc, "response", None), "headers", None)
                if headers is not None:
                    try:
                        retry_after = float(headers.get("retry-after"))
                    except (TypeError, ValueError):
                        retry_after = None
                return LLMRateLimited(str(exc), retry_after)
            if isinstance(exc, a.APITimeoutError | a.APIConnectionError):
                return LLMTransientError(f"{type(exc).__name__}: {exc}")
            if isinstance(exc, a.APIStatusError):
                status = getattr(exc, "status_code", 0)
                if status >= 500 or status == 529:
                    return LLMTransientError(f"HTTP {status}: {exc}")
                return LLMBadRequest(f"HTTP {status}: {exc}")
        return LLMTransientError(f"{type(exc).__name__}: {exc}")
