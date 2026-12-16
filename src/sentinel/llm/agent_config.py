"""Per-agent LLM configuration: enable/disable an agent or change its model without touching code.

Precedence (highest first):  env ``SENTINEL_AGENT_<NAME>_<FIELD>``  >  agents JSON file  >  global defaults.
``<NAME>`` is the AgentId member name, e.g. ``LWC_RESPONSE``, ``AURA_ENABLED``, ``RISK_CORRELATION``.
Fields: ENABLED, MODEL, TEMPERATURE, MAX_STEPS, BUDGET_TOKENS, MAX_TOKENS_PER_CALL, SKILLS (comma separated skill ids).

agents.json example:  {"LWC_RESPONSE": {"model": "claude-opus-x", "max_steps": 20}, "RECONNAISSANCE": {"enabled": false}}
"""

from __future__ import annotations

import json
import os
from typing import Any

from pydantic import BaseModel

from sentinel.core.config import Settings
from sentinel.domain.enums import AgentId


class AgentLLMConfig(BaseModel):
    agent: str
    enabled: bool = True
    model: str
    temperature: float = 0.0
    max_steps: int = 12
    max_tokens_per_call: int = 4096
    budget_tokens: int | None = None
    skills: list[str] | None = None  # None = the agent's default skills


def _truthy(v: str) -> bool:
    return v.strip().lower() in {"1", "true", "yes", "on"}


def _file_overrides(settings: Settings) -> dict[str, dict[str, Any]]:
    path = settings.agents_file
    if path and path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}
    return {}


def resolve_agent_config(agent: AgentId, settings: Settings, env: dict[str, str] | None = None) -> AgentLLMConfig:
    env = os.environ if env is None else env
    name = agent.name
    cfg: dict[str, Any] = {
        "agent": agent.value,
        "enabled": True,
        "model": settings.llm_model,
        "temperature": settings.llm_temperature,
        "max_steps": settings.agent_max_steps,
        "max_tokens_per_call": settings.llm_max_tokens_per_call,
        "budget_tokens": None,
        "skills": None,
    }
    cfg.update({k.lower(): v for k, v in _file_overrides(settings).get(name, {}).items() if k.lower() in cfg})
    prefix = f"SENTINEL_AGENT_{name}_"
    conv = {"ENABLED": _truthy, "MODEL": str, "TEMPERATURE": float, "MAX_STEPS": int, "BUDGET_TOKENS": int, "MAX_TOKENS_PER_CALL": int}
    for field, fn in conv.items():
        if prefix + field in env:
            cfg[field.lower()] = fn(env[prefix + field])
    if prefix + "SKILLS" in env:
        cfg["skills"] = [x.strip() for x in env[prefix + "SKILLS"].split(",") if x.strip()]
    return AgentLLMConfig.model_validate(cfg)
