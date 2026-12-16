# Salesforce Sentinel AI

Autonomous multi-agent security auditor for **Salesforce Experience Cloud, LWC, Aura, Apex, B2B Commerce, Flows and integrations**.
Claude is the reasoning engine; Python provides the deterministic infrastructure (parsers, static analysis, guardrails, evidence).

> **Lab data only.** Use synthetic accounts/records (`USER_A`/`ACCOUNT_A` vs `USER_B`/`ACCOUNT_B`). Nothing in this project is a
> penetration-testing licence: only audit systems you are authorised to test.

## What makes it different

The priority is the class of bug that scanners miss:

1. **Sensitive data returned to the LWC even if the UI does not render it.** The server response is compared with what the user is
   *entitled* to, not with what the page shows. An extra field is **not** reported by itself: the agent has to argue why this user
   should not receive it (see [docs/lwc-response-analysis.md](docs/lwc-response-analysis.md)).
2. **Authorization flaws in `@AuraEnabled` methods exploitable by editing the request** (record Ids, account Ids, prices, status...).

Findings are **never auto-confirmed**. States: `DETECTED`, `POTENTIAL`, `VALIDATION_REQUIRED`, `CONFIRMED`, `NOT_REPRODUCIBLE`,
`FALSE_POSITIVE`, `ACCEPTED_RISK`. The AI can only produce the first three; `CONFIRMED` needs the validation engine (Phase 3) or a human with evidence.

## Status

| Phase | Scope | State |
|---|---|---|
| 0 | Architecture, domain model, skills seed | done |
| 1 | MVP: HAR + Apex + LWC analysis, LLM reasoning agents, autonomous site explorer, API, Streamlit UI, JSON/PDF reports | **done** (see [limitations](docs/limitations.md)) |
| 2 | Passive black-box Experience Cloud posture: check catalogue (schema v2, 55 documented controls), CSP / clickjack / transport / cookies / scripts / login analysis, plus a control coverage matrix (report, PDF, UI) | **done** (verified on a real Experience Cloud site: pending) |
| 3 | Active validation (human-approved, allowlisted, rate-limited, synthetic users) + UI API permission enumeration for guest / portal users | **in progress**: 3a done (plans, per-item approval, guarded engine, `sentinel validate`); 3b done (read-only UI API enumeration per identity, LWR only, follow-up plan); 3d done (Validation page: approvals, UI-driven human login, validation record in JSON/PDF report); 3c pending (differential USER_A vs USER_B) |
| 4 | RAG over official sources, verified references, advanced correlation | pending |
| Future | White box through the `sf` CLI (read-only), metadata, Code Analyzer, Flows | parked |

The LLM layer has **only been exercised with a scripted fake provider and a local synthetic site**. The first run against the real
Anthropic API is yours: use the opt-in live test below.

## Quick start

Requirements: Python 3.12.

```powershell
python -m venv .venv; .venv\Scripts\Activate.ps1
pip install -e ".[dev,llm,crawler]"          # or: uv pip install -e ".[dev,llm,crawler]"
python -m playwright install chromium         # only for the autonomous explorer
copy .env.example .env                         # then edit; secrets only via environment
```

**CLI (passive audit of local artifacts):**

```powershell
sentinel audit --har fixtures/har/lab_user_a.har --apex fixtures/lab_org/classes --lwc fixtures/lab_org/lwc `
  --account-id 001LAB000000A01YBE --foreign-marker 001LAB000000B01YBE --out out
```

**UI:** start the API, then the UI (two terminals):

```powershell
sentinel-api                                              # http://127.0.0.1:8000 (docs at /docs)
streamlit run src/sentinel/ui/app.py                      # http://localhost:8501
```

**Autonomous HAR + site map** (a visible browser opens so *you* log in; credentials never touch the tool):

```powershell
sentinel crawl --start-url https://<site>/s/ --approved-by "<your name>" --allow-domain <host> --login --show-browser
```

**Guest exploration from the UI:** add the host in *Settings > Allowed domains*, then in *New Audit* use identity `guest`, fill the Target URL and tick *Explore the target site automatically as a guest* (or use the *Autonomous explorer (guest)* tab of an existing audit). No login, no write actions; authenticated exploration stays in the CLI.

Write/unknown UI actions are only offered for per-action approval (`--allow-write-actions`); forbidden ones (logout, delete account...) are never clicked.

**Docker:** `docker compose up --build` publishes the API on `127.0.0.1:8000` and the UI on `127.0.0.1:8501` (not tested in CI; the explorer is not in the image).

## Enabling the AI

Without `SENTINEL_ANTHROPIC_API_KEY` every agent runs its deterministic rules and **no data leaves the machine**. With a key, an audit
only uses the LLM if it is created with consent (`llm_enabled`: checkbox in *New Audit*, `--llm` in the CLI).

| Setting | Default | Meaning |
|---|---|---|
| `SENTINEL_LLM_MODEL` | `claude-sonnet-4-5` | **Not verified**: set a model id you have access to |
| `SENTINEL_LLM_DATA_POLICY` | `masked` | `masked`: secrets removed, PII masked, Salesforce Ids kept · `structure_only` · `full_lab` (only for audits flagged synthetic) |
| `SENTINEL_BUDGET_MAX_TOKENS` / `_USD` | 1.5M / 10 | Per audit; the audit stops calling the LLM at the limit |
| `SENTINEL_AGENT_<NAME>_ENABLED\|MODEL\|MAX_STEPS\|SKILLS` | - | Per-agent override (`NAME` = `LWC_RESPONSE`, `AURA_ENABLED`, `RECONNAISSANCE`, `TRUST`, `RISK_CORRELATION`) |
| `SENTINEL_LLM_PRICES_JSON` | unset | Price table; costs are estimates and "unpriced" calls are counted separately |

If the LLM is unavailable (no key, no consent, agent disabled, budget exhausted, provider error), the affected agent **falls back to the rule engine** and says so in its run notes.

## Architecture in one picture

```
 HAR / Apex / LWC / site map ──► deterministic tools (parsers, taint facts, sensitivity) ──► evidence ledger (EV-ids)
                                                │                                                │
                                                ▼                                                ▼
 plan ─► [Recon | LWC Response | Aura Enabled] ─► Trust ─► Correlation ─► report (JSON/PDF/UI)
              each = Claude ReAct loop over tools; findings must cite ledger evidence; rules = fallback + regression baseline
```

Details: [docs/architecture.md](docs/architecture.md).

## Tests

```powershell
python -m pytest -q                                   # ~165 tests, no network, no API key (browser tests skip without Chromium)
python -m ruff check src tests
$env:SENTINEL_LIVE_LLM_TESTS="1"; python -m pytest tests/live -m live_llm -s    # OPT-IN, real API, capped at ~$1.5
```

The suite covers the rule engine against a planted-issue ground truth (`fixtures/lab_org/expected.json`, including a *secure* negative-control controller),
the LLM agents with a scripted provider (evidence rejection, fallbacks, budgets, prompt-injection handling), the explorer against a local lab site and the UI end to end.

## Layout

```
src/sentinel/
  domain/        models, enums, validation state machine, site map
  analyzers/     HAR, Apex (tree-sitter), LWC, sensitivity, LWC-response, recon        (deterministic)
  runtime/       evidence ledger, tools, ReAct agent loop, memory                        (agent infrastructure)
  llm/           gateway (sanitise · budget · retry · circuit breaker · ledger), providers
  agents/        01 recon · 02 LWC response · 03 aura · trust · 08 correlation (+ rule fallbacks)
  orchestration/ LangGraph workflow     crawler/  autonomous explorer     validation/  scope guard, rate limit, op log
  api/ ui/ services/ storage/ adapters/ skills/(registry)        skills/  seed manifests        fixtures/  synthetic lab
```
