"""Which implementation of each agent runs in an audit."""

from __future__ import annotations

from dataclasses import dataclass

from sentinel.agents.ai_correlation import AiCorrelationAgent
from sentinel.agents.base import Agent, AgentContext
from sentinel.agents.baseline import rule_agent
from sentinel.agents.correlation import CorrelationAgent
from sentinel.agents.llm_agent import llm_agent_for
from sentinel.domain.enums import AgentId


@dataclass
class AgentSet:
    recon: Agent
    lwc: Agent
    aura: Agent
    trust: Agent
    correlation: AiCorrelationAgent | CorrelationAgent


def build_agents(ctx: AgentContext) -> AgentSet:
    """LLM-reasoning agents when the audit has an LLM gateway (each one still falls back to rules on its own);
    plain deterministic agents otherwise."""
    if ctx.gateway is None:
        return AgentSet(
            recon=rule_agent(AgentId.RECONNAISSANCE), lwc=rule_agent(AgentId.LWC_RESPONSE),
            aura=rule_agent(AgentId.AURA_ENABLED), trust=rule_agent(AgentId.TRUST), correlation=CorrelationAgent(),
        )
    return AgentSet(
        recon=llm_agent_for(AgentId.RECONNAISSANCE), lwc=llm_agent_for(AgentId.LWC_RESPONSE),
        aura=llm_agent_for(AgentId.AURA_ENABLED), trust=llm_agent_for(AgentId.TRUST), correlation=AiCorrelationAgent(),
    )
