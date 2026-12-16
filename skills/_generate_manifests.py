"""One-off helper that (re)creates the schema-v1 skill.json manifests. Edit the manifests directly afterwards.

The Experience Cloud skills (schema v2, with checks) are produced by ``_generate_xc_checks.py``; the guest-user skill
that used to be listed here now lives there.
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).parent

R = {
    "apex_sharing": ("Apex Developer Guide - sharing keywords", "https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_classes_keywords_sharing.htm"),
    "apex_enforce": ("Apex Developer Guide - Enforcing Object and Field Permissions", "https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_classes_perms_enforcing.htm"),
    "apex_usermode": ("Apex Developer Guide - Enforce User Mode for Database Operations", "https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_classes_enforce_usermode.htm"),
    "secure_coding": ("Salesforce Secure Coding Guide", "https://developer.salesforce.com/docs/atlas.en-us.secure_coding_guide.meta/secure_coding_guide/"),
    "lwc_apex": ("LWC Developer Guide - Call Apex Methods", "https://developer.salesforce.com/docs/platform/lwc/guide/apex.html"),
    "owasp_a01": ("OWASP Top 10 2021 - A01 Broken Access Control", "https://owasp.org/Top10/A01_2021-Broken_Access_Control/"),
    "owasp_api1": ("OWASP API Security 2023 - API1 BOLA", "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"),
    "owasp_api3": ("OWASP API Security 2023 - API3 BOPLA", "https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/"),
    "owasp_api6": ("OWASP API Security 2023 - API6 Sensitive Business Flows", "https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/"),
    "owasp_top10": ("OWASP Top 10 2021", "https://owasp.org/Top10/"),
    "owasp_api_top10": ("OWASP API Security Top 10 2023", "https://owasp.org/API-Security/editions/2023/en/0x11-t10/"),
}


def ref(*keys: str) -> list[dict]:
    return [{"title": R[k][0], "url": R[k][1]} for k in keys]


SKILLS = [
    ("salesforce_experience_cloud_security", "Experience Cloud security", "Exposure of Experience Cloud sites: guest access, sharing sets, Aura/LWR traffic, site security settings.", "seed", ["RECON-HDR-001", "RECON-COOKIE-001", "RECON-CORS-001"], ["Identify Aura vs LWR sites from traffic", "Check security headers/cookies on site documents", "Guest-user and sharing-set review requires org metadata (Phase 2)"], ["HAR entries", "response headers"], ["owasp_top10", "secure_coding"]),
    ("salesforce_b2b_commerce_security", "B2B Commerce security", "Cart/order/catalog/price-book authorization and price integrity in B2B storefronts.", "seed", ["AURA-BIZ-001", "TRUST-002", "TRUST-003", "LWC-RESP-004"], ["Prices, discounts and quantities must be computed/validated server-side", "A buyer must never read another account's orders or negotiated prices"], ["Apex code lines", "HAR responses with foreign account data"], ["owasp_api6", "owasp_api1"]),
    ("salesforce_lwc_security", "LWC security", "What the LWC receives vs uses vs shows; client-side checks that are not boundaries.", "active", ["LWC-RESP-001", "LWC-RESP-002", "LWC-RESP-003", "LWC-RESP-004", "LWC-RESP-005", "LWC-RESP-006", "TRUST-001", "TRUST-002", "TRUST-003", "TRUST-004"], ["Compare JSON returned by Apex with the fields referenced in JS/HTML", "Judge authorization before calling data exposure a vulnerability", "Frontend is never a security boundary"], ["HAR entry + JSON path", "LWC source line"], ["lwc_apex", "owasp_api3"]),
    ("salesforce_aura_enabled_security", "@AuraEnabled security", "Authorization, CRUD/FLS, sharing and context of methods reachable from the browser.", "active", ["AURA-BOLA-001", "AURA-CRUD-001", "AURA-EXPOSE-001", "AURA-SHARING-001", "AURA-ERR-001", "AURA-BB-001"], ["Client-controlled Ids must be tied to the caller (account/contact) on the server", "'with sharing' alone is not authorization; check CRUD/FLS and execution context"], ["Apex file/line", "observed request parameters"], ["lwc_apex", "apex_sharing", "apex_enforce", "owasp_api1"]),
    ("salesforce_apex_security", "Apex security", "SOQL injection, CRUD/FLS, sharing, DML and error handling in Apex.", "active", ["APEX-SOQLI-001", "AURA-CRUD-001", "AURA-ERR-001"], ["Prefer bind variables / Database.queryWithBinds", "Use WITH USER_MODE or stripInaccessible"], ["Apex file/line"], ["secure_coding", "apex_enforce", "apex_usermode"]),
    ("salesforce_sharing_security", "Sharing model security", "OWD, sharing rules, Experience Cloud sharing and sharing keywords.", "seed", ["AURA-SHARING-001"], ["Declare sharing mode explicitly", "Effective exposure depends on OWD and sharing rules (Phase 2 metadata)"], ["Apex class declaration", "sharing metadata"], ["apex_sharing"]),
    ("salesforce_flow_security", "Flow security", "Flows running in system context, record access and screen flow exposure.", "planned", [], ["Requires org metadata (Phase 2)"], ["Flow metadata"], ["secure_coding"]),
    ("salesforce_api_security", "Salesforce API security", "REST/Apex REST authorization, OAuth scopes, rate limiting.", "planned", [], ["Agent 05 is not implemented in Phase 1"], ["HTTP traces"], ["owasp_api_top10"]),
    ("owasp_web_security", "OWASP web security", "OWASP Top 10 mapped to Salesforce web surfaces.", "seed", ["RECON-HDR-001", "RECON-INFO-001"], ["Map findings to Top 10 categories"], ["Finding references"], ["owasp_top10"]),
    ("owasp_api_security", "OWASP API security", "OWASP API Top 10 (BOLA, BOPLA, business flows).", "seed", ["AURA-BOLA-001", "LWC-RESP-002"], ["Map findings to API Top 10 categories"], ["Finding references"], ["owasp_api_top10", "owasp_api1", "owasp_api3"]),
    ("business_logic_security", "Business logic security", "Price/discount/quantity/status tampering and approval bypass.", "active", ["AURA-BIZ-001", "TRUST-002", "TRUST-003"], ["Server must recompute prices and validate state transitions"], ["Apex line", "LWC line"], ["owasp_api6"]),
    ("cross_tenant_security", "Cross-tenant security", "Isolation between customer accounts (ACCOUNT_A vs ACCOUNT_B).", "active", ["LWC-RESP-004", "AURA-BOLA-001"], ["Use synthetic USER_A/USER_B; never real customer data", "Foreign-tenant markers in a user's responses are strong signals but still need validation"], ["Foreign Ids/markers in HAR", "two-user test run (Phase 3)"], ["owasp_api1", "owasp_a01"]),
    ("sensitive_data_exposure", "Sensitive data exposure", "Credentials, PII, financial and commercial data returned by the server.", "active", ["LWC-RESP-001", "LWC-RESP-002", "LWC-RESP-003", "AURA-EXPOSE-001"], ["Seller-internal commercial fields (cost, margin) are never customer-facing", "Own-account PII is not automatically a leak"], ["JSON path", "masked value"], ["owasp_api3"]),
    ("vulnerability_validation", "Vulnerability validation", "Rules for controlled, authorised validation and the finding state machine.", "seed", [], ["CONFIRMED only via validation engine/human with evidence", "Active tests need scope allowlist + human approval", "Non-destructive by default"], ["Validation run evidence"], []),
    ("vulnerability_scoring", "Vulnerability scoring", "Severity and CVSS guidance applied after validation.", "seed", [], ["Findings are not CVSS-scored until validated; severity is an analysis estimate"], ["CVSS vector"], []),
]

for sid, title, desc, status, rules, guidance, evidence, refs in SKILLS:
    d = ROOT / sid
    d.mkdir(parents=True, exist_ok=True)
    (d / "skill.json").write_text(
        json.dumps(
            {"id": sid, "title": title, "description": desc, "status": status, "covers_rules": rules, "audit_guidance": guidance, "expected_evidence": evidence, "references": ref(*refs)},
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
print(f"wrote {len(SKILLS)} skills")
