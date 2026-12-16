# LWC response analysis (priority capability)

**Question:** is the server returning data to the browser that this user is not entitled to - *whether or not the LWC renders it*?

An extra field is **not** a finding by itself. The comparison is between **what the server returned** and **what the user may see**;
what the component displays only helps to describe impact.

## Inputs
- HAR with the user's traffic (Aura `ApexAction` and LWR `/webruntime/api/apex/execute` calls are decoded to `Class.method`, params, return value).
- Actor context: who the user is, their account Ids, and **foreign-tenant markers** (synthetic ACCOUNT_B ids/names/emails that must never appear).
- LWC source (optional): used to tell "rendered" from "returned but unused".

## Deterministic facts (tools)
`har_get_response_inventory` lists every returned field with type, sample (masked), sensitivity class (credential, PII, financial, commercial,
internal), tenant ids seen and sObject types. `lwc_fields_used` says whether a field name is referenced by the component (or *unknown*).

## Decision matrix

| Observation | Meaning | Typical outcome |
|---|---|---|
| Records/markers of another account in the response | Cross-tenant data in this user's traffic | `LWC-RESP-004` / AI finding, HIGH, **POTENTIAL** (validate with two users) |
| Seller-internal fields (cost, margin, commission, internal notes) returned, not rendered | The customer receives data meant to stay hidden | `LWC-RESP-002`, MEDIUM, POTENTIAL |
| Personal/financial fields returned beyond the UI's need | Data-minimisation problem; is the user entitled? | LOW/MEDIUM, POTENTIAL |
| Sensitive-looking fields and **no LWC source** | Cannot decide | `LWC-RESP-003`, VALIDATION_REQUIRED, insufficient info |
| Credentials/tokens in a response | Secret material delivered to the browser | `LWC-RESP-001` |
| Stack traces / internal errors | Information disclosure | `LWC-RESP-005` |
| Non-sensitive unused fields | Over-fetching | `LWC-RESP-006`, INFO, hardening |
| The user's **own** data, even if unused | Entitled | not a finding (AI records it in `judged_not_vulnerable`) |

## What the AI agent adds
The rules above know nothing about *who is entitled to what*. The LWC Response agent receives the same inventory and judges each
field/record against the actor (`authorization_reasoning` is mandatory in every finding), cites evidence ids from the tools, lists what it
reviewed and found fine, and raises open questions when an artifact is missing. The rule engine remains the regression baseline: on the lab
fixtures it must catch every planted issue and raise no alarm on the secure negative control (`tests/integration/test_evaluation.py`).

## Validating a finding
Never from the AI. Use two synthetic users: replay the request as USER_B with USER_A's identifiers (or compare responses), record the result as
evidence and move the state through the API/UI (`CONFIRMED` automation arrives in Phase 3).
