"""Scripted provider for deterministic tests. Records every request it receives (post-sanitisation)."""

from __future__ import annotations

import threading
from collections.abc import Callable

from sentinel.llm.types import LLMRequest, LLMResponse, TextBlock, ToolUseBlock, Usage

Step = LLMResponse | Exception | Callable[[LLMRequest], LLMResponse | Exception]


def text_response(text: str, input_tokens: int = 100, output_tokens: int = 50) -> LLMResponse:
    return LLMResponse(content=[TextBlock(text=text)], stop_reason="end_turn", usage=Usage(input_tokens=input_tokens, output_tokens=output_tokens), model="fake-model")


def tool_response(name: str, args: dict, call_id: str = "toolu_1", input_tokens: int = 100, output_tokens: int = 50) -> LLMResponse:
    return LLMResponse(content=[ToolUseBlock(id=call_id, name=name, input=args)], stop_reason="tool_use", usage=Usage(input_tokens=input_tokens, output_tokens=output_tokens), model="fake-model")


class FakeProvider:
    name = "fake"

    def __init__(self, script: list[Step] | None = None):
        self.script = list(script or [])
        self.requests: list[LLMRequest] = []

    def complete(self, request: LLMRequest) -> LLMResponse:
        self.requests.append(request)
        if not self.script:
            raise AssertionError("FakeProvider script exhausted")
        step = self.script.pop(0)
        if callable(step):
            step = step(request)
        if isinstance(step, Exception):
            raise step
        return step


class RoutedFakeProvider:
    """Thread-safe scripted provider for multi-agent runs: agents execute in parallel, so one global script would be
    consumed in a nondeterministic order. Each route is selected by a substring of the system prompt (the agent's role)."""

    name = "fake-routed"

    def __init__(self, routes: dict[str, list[Step]]):
        self.routes = {k: list(v) for k, v in routes.items()}
        self.requests: list[LLMRequest] = []
        self._lock = threading.Lock()

    def complete(self, request: LLMRequest) -> LLMResponse:
        with self._lock:
            self.requests.append(request)
            key = next((k for k in self.routes if k in request.system), None)
            if key is None:
                raise AssertionError(f"no route for system prompt starting {request.system[:80]!r}")
            if not self.routes[key]:
                raise AssertionError(f"route {key!r} script exhausted")
            step = self.routes[key].pop(0)
        if callable(step):
            step = step(request)
        if isinstance(step, Exception):
            raise step
        return step

    def requests_for(self, key: str) -> list[LLMRequest]:
        return [r for r in self.requests if key in r.system]
