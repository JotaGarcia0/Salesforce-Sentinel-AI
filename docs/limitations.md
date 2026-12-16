# Known limitations

Read this before trusting a report. The tool reports **hypotheses with evidence**, not proven vulnerabilities.

## Not yet validated against reality
- The Anthropic adapter, the model id (`claude-sonnet-4-5`) and the default prices have **never been run against the live API/price list**.
  Use `tests/live` once with your own key and model id, and set `SENTINEL_LLM_PRICES_JSON`.
- The autonomous explorer's authenticated flow (manual login, MFA, real Aura/LWR sites) has only been tested against a local synthetic site.
- Docker files have not been built in CI.

## Analysis
- **Aura/LWR request and response formats** are *observed patterns*, not a formally documented contract; unusual payloads may be missed.
- **Apex analysis** is tree-sitter based with a heuristic taint model up to 3 call levels; reflection, dynamic dispatch and framework magic are not followed.
- **"Used by the LWC"** is derived by field name from the LWC source; dynamic access (`record[field]`) and child components yield "unknown", never "unused".
- The evidence ledger verifies that cited evidence **exists**, not that the conclusion follows from it. Human review remains necessary.
- Prompt-injection detection in tool output is pattern-based; the real defence is that the model has no tool that can act on the target.
- LLM-first means rule candidates the model discards do not appear as findings; they are listed in the agent notes (`baseline_not_reported`).
- Metadata (profiles, permission sets, sharing rules, OWD, flows) is stored but **not analysed** until the future white-box phase.

## Experience Cloud posture (passive checks)
- The catalogue (`skills/*` with `schema_version: 2`) paraphrases the official documentation read on 2026-12-14; some Help pages were read through
  search extracts, not in full. Re-read the sources when reviewing it.
- CSP level (Strict / Relaxed / legacy) is **inferred from the served header**; the Builder setting is not visible. Locker/LWS state is **not observable**:
  Strict CSP is taken as "isolation on" only because the documentation says the setting is exposed under Relaxed CSP. No runtime technique has been
  validated against a real site (`XC-LOCK-002` is `unverified`).
- Salesforce serves `frame-ancestors` only when it recognises browser support, so a capture from an unusual client may show no clickjack header.
- Findings depend on what the HAR contains: without response bodies the script inventory and login-page checks are `NOT_OBSERVED`; a missing item is
  never reported as a pass.
- The documented platform cookie list is a partial excerpt; "not in the list" does not mean custom. Cookie *values* are never stored.
- Guest-only checks run only when the capture is declared as guest (`actor.identity`).
- Third-party script inventory comes from the captured HTML and script requests; scripts injected later by JavaScript without a request in the HAR are missed.
- The coverage matrix lists all 55 controls: 28 passive (evaluated or `NOT_EVALUATED`/`NOT_OBSERVED` when the capture lacks data), 16 `PENDING_PHASE_3` and 11 `NOT_VERIFIABLE_BLACK_BOX`. `MET` only means the captured pages/headers satisfy the control, not that the whole site does.

## Active validation (Phase 3: 3a, 3b, 3d done; 3c pending)
- 3a: plans, per-item approval bound to a content hash, guarded execution, engine-confirmed findings and coverage (`XC-ENC-002`, one anonymous plain-HTTP GET per allowlisted host).
- 3b: read-only UI API enumeration (`XC-DECL-001/002`, `XC-GUIDE-002/003`, `XC-SHARE-003/004`): the object directory per identity, then, in a **separate follow-up
  plan that needs its own approval**, the object-info batches that expose create/update/delete flags. The other 8 active controls stay `PENDING_PHASE_3`
  (`XC-SHARE-002`, `XC-MODEL-002`, `XC-FLOW-001`, `XC-APEX-003` -> 3c; the 4 write checks are scheduled after that).
- Only **LWR** sites are enumerated. Aura sites are not (the Aura protocol is not guessed) and the plan says so.
- The `/webruntime/api/services/data/<version>/ui-api` prefix and the `asGuest` parameter are behaviour observed by third parties, **not documented by Salesforce**.
  A 404 means the assumption does not hold on that site: the control is reported `NOT_OBSERVED`, never `MET`. The API version is the one seen in the capture, else an assumed `v60.0`.
- The result is **object-level reach, not record-level reach**: "the guest can read Lead" does not mean any Lead record is visible. Record access needs 3c (USER_A vs USER_B).
- Without declared expectations (`--expect-read`, `--expect-create`, `PUT /audits/{id}/expectations`) the engine can only inventory: sensitive-by-default objects become
  `VALIDATION_REQUIRED` for a human, never a pass/fail. With them, deviations are `CONFIRMED` and matching results are `MET`.
- A control covered by several batches is `MET` only when every batch ran and passed. A partial run is `NOT_OBSERVED`.
- Authenticated identities are inventoried only (`INFO`): their permission flags are not judged against a guest-style rule.
- `XC-SHARE-004` only checks the object directory of the guest; field-level and record-level sharing are not verified.
- 3d: the **Validation** page in the UI lists the plans, approves/rejects each request (bound to its content hash), runs the approved ones and shows the follow-up plan.
  The report JSON/PDF carry a validation record (plans, who approved what, outcomes; never cookies or headers). It is recomputed on export, so later approvals appear.
- Sessions (USER_A / USER_B / guest) are captured by a human login in a visible browser and kept **in memory only**. From the UI ("Start login" / "I have logged in")
  the browser opens **on the machine that runs the API**: it works when API and browser share a desktop (local use) and **not in Docker or on a headless server**.
  Only cookies of allowlisted hosts are kept. Sessions are lost when the API restarts, and CLI and API do not share them.
- The allowlist used for crawl, validation and login is the one edited in Settings (default: `SENTINEL_ALLOWED_DOMAINS`). A per-audit scope can only narrow it.
- A re-run of the audit analysis rebuilds the report but **carries over** the findings confirmed by the validation engine and the operation log of that audit.
- `CONFIRMED` means the approved request reproduced the documented deviation; it is not a severity statement and covers only what that request exercised.
## Explorer
- The explorer can be started from the UI (New Audit: option at creation, or the "Autonomous explorer (guest)" tab) / `POST /audits/{id}/crawl`, but only **anonymously**:
  the audit must have identity `guest`, no login, no write actions, one run per audit at a time, headless. The host must be in the global allowlist edited in
  Settings (the environment allowlist is not used by this endpoint). The request blocks until the exploration ends (up to the limit you set). Authenticated
  exploration stays in the CLI (`sentinel crawl --login`) because it needs a visible browser for the human login.
- Follows anchors and clickable controls only (no blind form filling); closed shadow roots are invisible; confirm dialogs are dismissed.
- An Aura POST fired during page load cannot be proven read-only: it is only logged.

## Skills and references
- Skills are curated seed manifests. Their reference URLs/titles (including "OWASP Top 10 2025" / "ASVS 5.0" naming) are **not verified**; official-source
  ingestion (RAG) is Phase 4. The three Experience Cloud skills already use schema v2 (checks with ids, observability and `evidence_required`).

## Product
- No authentication layer: API and UI are meant for localhost (both bind to `127.0.0.1`).
- Validation proposals written by agents are displayed but cannot be executed or approved in-product until Phase 3c.
- Costs are estimates; budgets can be overshot by at most one call because they are checked before, not after, each call.
- HAR response bodies are kept (they are the subject of analysis): use synthetic data. Credentials/cookies/tokens are redacted on upload.
