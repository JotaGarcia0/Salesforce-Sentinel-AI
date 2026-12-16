# Architecture

## Principles

- **LLM-first for reasoning, deterministic for everything else.** Claude judges authorization and relevance; parsing HAR, Apex taint
  facts, redaction, scope checks and state transitions are plain code. The LLM is never used for something a function can do.
- **Anti-hallucination by construction.** Only tools create evidence. The model cites evidence ids; an id the ledger does not know is
  rejected (two correction rounds, then the finding is dropped and noted).
- **The AI cannot confirm.** The report schema offered to the model has no `CONFIRMED`; bucket A (confirmed) is unreachable without a
  transition by the validation engine or a human with evidence (`ValidationRecord` enforces it).
- **Passive by default.** Active operations need an allowlist, an explicit scope flag and a named human approver (`ScopeGuard`).

## Agents

| Id | Agent | Engine | Notes |
|---|---|---|---|
| 00 | Orchestrator | LangGraph, deterministic planner | + optional LLM executive summary (restates data only) |
| 01 | Recon | LLM over rules | passive; the rule agent may do one guarded GET when active testing is approved |
| 02 | LWC Response | LLM over rules | **priority**: server response vs the user's entitlement |
| 03 | Aura Enabled | LLM over rules | client-controlled inputs reaching queries/DML, sharing, CRUD/FLS |
| - | Client-Server Trust | LLM over rules | business values trusted from the browser |
| 08 | Risk Correlation | rules, then LLM | chains, validation priorities, suspected false positives; cannot create/confirm/dismiss |
| 04-07, 09 | Configuration, API, Business logic, Apex code, Exploit validation | not implemented | Phases 2-3 |

Workflow: `plan -> [recon | lwc_response | aura_enabled] (parallel) -> trust -> correlate -> finalize`. Every node always runs and records
`SKIPPED` with a reason when not applicable.

## The agent loop (`runtime/`)

`AgentRuntime` is a LangGraph graph: `reason -> act -> reason ... -> submit_report`.

- Tools come from `runtime/toolset.py` (HAR, LWC, Apex, site map, skills, memory, `heuristic_candidates`, correlation tools). Each agent has
  a tool allowlist (`agents/ai_specs.py`).
- Tool results are wrapped in an *untrusted data* envelope; injection-like text is flagged; outputs are size-capped; duplicate calls are cached;
  old tool results are compacted; the final step forces `submit_report`.
- `submit_report` is validated against a Pydantic schema; evidence ids are checked against the ledger. A per-agent *checker* verifies what the
  report refers to (evidence ids for findings; finding ids for correlation).
- Working memory per audit (`memory_write/search`) is shared by the agents and persisted.
- `heuristic_candidates` hands the rule engine's output to the model as **leads**. The rule engine always runs once per audit as a regression
  baseline, and the run notes list the candidates the model did not report.

## LLM gateway (`llm/`)

Every call passes: enabled checks (per audit and per agent) -> circuit breaker -> **sanitiser** (secrets removed irreversibly, PII replaced by
reversible placeholders, Salesforce Ids and structure kept, per the data policy) -> size cap -> budget pre-check -> retries with backoff and
`retry-after` -> placeholder restoration -> usage ledger (agent, purpose, model, tokens, cost, latency, redaction counts; never prompt text).

## Validation states

```
DETECTED / POTENTIAL / VALIDATION_REQUIRED   <- analyzers, LLM agents, correlation (POTENTIAL -> VALIDATION_REQUIRED)
CONFIRMED                                    <- validation engine (Phase 3) or human, with evidence
NOT_REPRODUCIBLE / FALSE_POSITIVE            <- validation engine or human (FALSE_POSITIVE needs evidence)
ACCEPTED_RISK                                <- human
```

Report buckets: A confirmed · B potential · C insecure configuration · D hardening · E insufficient information.

## Autonomous explorer (`crawler/`)

Playwright browser; the human logs in manually in a headed window (no HAR is recorded during login; session state stays in memory). Each page is
visited in a fresh context with its own HAR; entries are mapped to pages and actions. A browser-level route filter aborts out-of-scope hosts and
state-changing methods (except Aura/LWR read-style POSTs). UI actions are classified `SAFE` (clicked), `WRITE`/`UNKNOWN` (per-action human
approval, only if write actions are enabled), `FORBIDDEN` (never). Record Ids in URLs collapse to `{id}` with a per-pattern visit limit.

## Storage and API

SQLite (PostgreSQL-ready through SQLAlchemy). FastAPI on `127.0.0.1` (no auth layer in this version). The UI only talks to the API.
