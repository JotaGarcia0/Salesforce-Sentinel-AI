"""Deterministic (rule-engine) results as a shared, lazily computed baseline.

The rule agents are used in three ways: as the offline/fallback mode, as the regression baseline, and as *leads*
the LLM agents may inspect through the ``heuristic_candidates`` tool. Each rule agent runs at most once per audit.
"""

from __future__ import annotations

from sentinel.agents.aura_enabled import AuraEnabledAgent
from sentinel.agents.base import Agent, AgentContext, AgentResult
from sentinel.agents.lwc_response import LwcResponseAgent
from sentinel.agents.recon import ReconAgent
from sentinel.agents.trust import TrustAgent
from sentinel.domain.enums import AgentId

_RULE_AGENTS: dict[AgentId, type] = {
    AgentId.RECONNAISSANCE: ReconAgent,
    AgentId.LWC_RESPONSE: LwcResponseAgent,
    AgentId.AURA_ENABLED: AuraEnabledAgent,
    AgentId.TRUST: TrustAgent,
}


def rule_agent(agent: AgentId) -> Agent:
    try:
        return _RULE_AGENTS[agent]()
    except KeyError:
        raise KeyError(f"no deterministic baseline for {agent.value}") from None


def has_baseline(agent: AgentId) -> bool:
    return agent in _RULE_AGENTS


def baseline_result(ctx: AgentContext, agent: AgentId) -> AgentResult:
    """Run the rule agent once per audit and cache its result (thread-safe: agents run in parallel)."""
    with ctx.baseline_lock:
        cached = ctx.baseline.get(agent.value)
        if cached is None:
            cached = rule_agent(agent).run(ctx)
            ctx.baseline[agent.value] = cached
        return cached
