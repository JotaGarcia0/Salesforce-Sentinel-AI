"""Generates the Experience Cloud check catalogue (skill schema v2): ``skills/<id>/skill.json``.

Source of truth for the *content* is the official documentation listed in each check (``section`` + ``source_url``);
statements are paraphrased, never copied. Content was read on ``RETRIEVED_ON``. Re-read the sources and bump the
date when the catalogue is reviewed. ``rule_ids`` stay empty until a rule really implements the check.

Honesty rules for this catalogue:
  * ``observability`` says what a black-box tester can do, not what we have implemented.
  * ``confidence=unverified`` marks techniques that must be validated on a lab site before they are trusted.
  * Anything that needs org setup/metadata/source is ``not_observable`` + ``future_white_box``.
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).parent
RETRIEVED_ON = "2026-12-14"

DEV = "https://developer.salesforce.com/docs/platform/communities-dev/guide/"
ATLAS = "https://developer.salesforce.com/docs/atlas.en-us.communities_dev.meta/communities_dev/"
HELP = "https://help.salesforce.com/s/articleView?id="

U_DECL = DEV + "communities-dev-security-guest-users-declarative-access.html"
U_MODEL = DEV + "communities-dev-security-guest-users-choosing-model.html"
U_GUIDE = DEV + "communities-dev-security-guest-user-guidelines.html"
U_APEX = DEV + "communities-dev-security-guest-users-apex-access.html"
U_FLOW = DEV + "communities-dev-security-guest-users-flows.html"
U_SOQLI = DEV + "communities-dev-security-guest-users-soql-injection.html"
U_CSP_DEV = DEV + "communities-dev-security-locker-csp.html"
U_LOCKER_CONFLICTS = ATLAS + "communities_dev_security_locker_conflicts_resolve.htm"
U_CSP_LEVEL = HELP + "sf.networks_security_csp_scriptlevel.htm&type=5"
U_CSP_OVERVIEW = HELP + "networks_security_csp_overview.htm&type=5"
U_CLICK = HELP + "sf.networks_clickjack_protection.htm&type=5"
U_CLICK_CFG = HELP + "sf.security_clickjack_protection_configure.htm&type=5"
U_COOKIES = HELP + "xcloud.platform_cookies.htm&type=5"
U_SESSION = HELP + "sf.admin_sessions.htm&type=5"
U_AUTH = HELP + "sf.networks_authentication_options.htm&type=5"
U_PASSWORDLESS = HELP + "xcloud.external_identity_passwordless_login_use_cases.htm&type=5"
U_IDV = HELP + "xcloud.security_auth_setup_identity_verification.htm&type=5"
U_ENC_BEFORE = HELP + "xcloud.security_shield_pe_prep.htm&type=5"
U_ENC_FILES = HELP + "xcloud.security_pe_overview_files.htm&type=5"
U_SHARING_SET = HELP + "sf.networks_setting_light_users.htm&type=5"
U_EXT_BEST = HELP + "platform.networks_access_best_practices.htm&type=5"
U_GUEST_RULES = HELP + "platform.security_sharing_rules_guest.htm&type=5"
U_GUEST_POLICY = HELP + "sf.networks_guest_policies_timelines.htm&type=5"
U_FLOW_GUEST = HELP + "experience.rss_flow_guestuser.htm&type=5"
U_LWS_FAQ = HELP + "000392327&type=1"

P = {"phase2": "phase2", "phase3": "phase3", "wb": "future_white_box"}


def check(cid, title, requirement, section, url, obs, phase, applies, evidence, verification, conf="direct"):
    return {
        "id": cid,
        "title": title,
        "requirement": requirement,
        "section": section,
        "source_url": url,
        "observability": obs,
        "confidence": conf,
        "planned_phase": P[phase],
        "applies_to": applies,
        "evidence_required": evidence,
        "verification": verification,
        "rule_ids": [],
        "implemented": False,
    }


# --------------------------------------------------------------------------- doc 1: authenticated and guest users
GUEST_AUTH = [
    check("XC-DECL-001", "External users can read only the objects they need", "Granting object access lets external users read it through standard controllers, so grant only what users may use without mediation.", "Limit Declarative Access", U_DECL,
          "active_read", "phase3", ["guest", "authenticated"], ["UI API object-info / record responses per identity", "identity used"],
          "Enumerate the objects and records each identity can reach through the UI API (read-only) and compare with the expected access of the persona."),
    check("XC-DECL-002", "External users hold no more than the permissions they need (create/update/delete)", "Create, update and delete access is exercised as granted; do not grant excess permissions, and guests are limited to read by policy.", "Limit Declarative Access; Guest User Security Policies", U_DECL,
          "active_read", "phase3", ["guest", "authenticated"], ["object-info createable/updateable/deletable flags per identity"],
          "Read per-object permission flags exposed by the UI API for the identity. Proving a write really works needs a write test (not done without approval).", "inferred"),
    check("XC-MODEL-001", "Controllers match the chosen security model (with sharing vs without sharing + procedural checks)", "Use the declarative model with 'with sharing' controllers when possible; a custom model requires removing declarative access and enforcing rules in code.", "Determine a Security Model", U_MODEL,
          "not_observable", "wb", ["guest", "authenticated"], ["Apex class declaration", "profile / permission set metadata"],
          "The sharing keyword and permissions are server-side facts; black box can only infer behaviour (see XC-MODEL-002)."),
    check("XC-MODEL-002", "Behaviour of exposed controllers is consistent with the intended model", "Where a custom model is used, procedural checks must hold; where declarative, sharing/CRUD/FLS must hold.", "Determine a Security Model", U_MODEL,
          "active_read", "phase3", ["guest", "authenticated"], ["responses to the same call with USER_A vs USER_B vs guest"],
          "Differential testing of observed Apex calls across synthetic identities, read-only methods first.", "inferred"),
    check("XC-GUIDE-001", "Guests do not look up records by raw record Id", "Do not let guests look records up by record Id unless public; use an encrypted/opaque token instead.", "Unauthenticated Guest User Guidelines - Encrypt Record IDs", U_GUIDE,
          "passive", "phase2", ["guest"], ["guest-context requests carrying 15/18-char record Ids as lookup parameters"],
          "Flag observed guest calls whose parameters are raw Salesforce Ids; real exposure is confirmed in phase 3 by Id tampering.", "inferred"),
    check("XC-GUIDE-002", "Data readable by guests is intentionally public", "Letting guests read records exposes the data to the public; review exactly what is shared.", "Unauthenticated Guest User Guidelines - Read Records", U_GUIDE,
          "active_read", "phase3", ["guest"], ["records/fields returned to an unauthenticated session"],
          "Enumerate (read-only) which entities and records a guest can read and flag sensitive ones for human review."),
    check("XC-GUIDE-003", "Guest create access is limited to intended objects", "Create access for guests is granted through the guest profile on the specific objects needed.", "Unauthenticated Guest User Guidelines - Create Records", U_GUIDE,
          "active_read", "phase3", ["guest"], ["object-info createable flag for guest"],
          "Read the createable flag per object for the guest; creating records to prove it needs explicit approval and synthetic data.", "inferred"),
    check("XC-GUIDE-004", "Guest updates require a verified token and run in controlled system context", "Guest updates must run in system context after verifying a previously issued token and record ownership data.", "Unauthenticated Guest User Guidelines - Update Records", U_GUIDE,
          "active_write", "phase3", ["guest"], ["observed guest update calls", "result of replaying with a foreign/forged token (synthetic records only)"],
          "Observe update calls available to guests; test token validation with a synthetic record only after human approval."),
    check("XC-APEX-001", "Inventory of Apex methods called by guest/external users", "Guest and external users should be able to call only the classes they must call.", "Limit Access to Apex Classes", U_APEX,
          "passive", "phase2", ["guest", "authenticated"], ["observed Class.method calls per identity"],
          "List the Apex methods observed in traffic per identity; this is what is demonstrably reachable, not the full allowed set."),
    check("XC-APEX-002", "No unneeded Apex classes callable by guest/external users", "Exposed methods (@AuraEnabled, @InvocableMethod, @RestResource, webservice) are callable with arbitrary parameters if the class is permitted.", "Limit Access to Apex Classes", U_APEX,
          "active_write", "phase3", ["guest", "authenticated"], ["response of probing classes/methods not seen in normal use"],
          "Probe candidate methods per identity (read-only ones first). Side effects of an unknown method cannot be ruled out, so it needs approval."),
    check("XC-APEX-003", "Apex REST endpoints are not open to guests beyond need", "@RestResource classes are subject to the same class-access restriction.", "Limit Access to Apex Classes", U_APEX,
          "active_read", "phase3", ["guest", "authenticated"], ["responses from /services/apexrest/ paths observed or discovered"],
          "Check observed apexrest paths and, with approval, GET-probe them as the guest identity."),
    check("XC-FLOW-001", "Flows are exposed individually to guest/external profiles", "Override flow permission so only specific profiles/permission sets or the guest profile of the site can run each flow.", "Flow Security; Allow Guest Users to Access Flows", U_FLOW,
          "active_read", "phase3", ["guest", "authenticated"], ["flow names observed in traffic", "result of starting flows not exposed in the UI"],
          "Inventory flows observed per identity, then test (with approval) whether other flows can be started."),
    check("XC-FLOW-002", "Screen flow inputs are not trusted", "A user allowed to run a screen flow can start it with their own parameters, view/modify start variables and cancel it.", "Flow Security", U_FLOW,
          "active_write", "phase3", ["guest", "authenticated"], ["flow start parameters observed", "effect of modified parameters on a synthetic record"],
          "Identify flows whose start variables carry Ids or privileged values; confirm by tampering only with approval."),
    check("XC-FLOW-003", "Subflows and invocable methods are not directly reachable", "Grant access only to the top-level flow; avoid granting access to subflows and to invocable Apex used by flows.", "Flow Security", U_FLOW,
          "not_observable", "wb", ["guest", "authenticated"], ["flow metadata", "flow access / class access metadata"],
          "Flow access lists are org configuration; black box can only try to start a subflow by name (see XC-FLOW-001)."),
    check("XC-SOQLI-001", "Dynamic SOQL/SOSL does not accept user-controlled structure", "User-controlled data in dynamic queries lets callers change the query structure or values; use bind variables.", "SOQL Injection", U_SOQLI,
          "active_read", "phase3", ["guest", "authenticated"], ["response to benign-structure payloads (quote, boolean tail) vs baseline"],
          "Send non-destructive injection probes to observed Apex methods that take string parameters; needs allowlist, rate limit and approval."),
    check("XC-SOQLI-002", "Responses do not reveal query errors", "Query construction problems surface as errors; they hint at dynamic queries.", "SOQL Injection", U_SOQLI,
          "passive", "phase2", ["guest", "authenticated"], ["response bodies with query error text (e.g. malformed query messages)"],
          "Search captured responses for query-parse errors; a hit is a lead for XC-SOQLI-001, not a confirmed injection.", "inferred"),
    check("XC-SOQLI-003", "WITH SECURITY_ENFORCED is not used as an injection control", "That keyword protects SELECT/FROM only, not WHERE clauses.", "SOQL Injection", U_SOQLI,
          "not_observable", "wb", ["guest", "authenticated"], ["Apex source"],
          "Source-level property; not decidable from outside."),
]

# --------------------------------------------------------------------------- doc 2: CSP, LWS, Locker
CSP_LWS = [
    check("XC-CSP-001", "Site documents send a Content-Security-Policy", "CSP is delivered as a response header and applies per page to all third-party components and custom code.", "CSP", U_CSP_DEV,
          "passive", "phase2", ["all"], ["response headers of each site document"],
          "Check the header on every HTML document observed; pages without it are listed."),
    check("XC-CSP-002", "CSP is consistent across site pages", "CSP rules are page-level, so a page can differ from the rest.", "CSP", U_CSP_DEV,
          "passive", "phase2", ["all"], ["CSP of each distinct page template"],
          "Compare policies across observed documents and report differences."),
    check("XC-CSP-003", "Script sources are restricted (no wildcard / no plain http: / no data:)", "Default framework policy allows content only from HTTPS URLs.", "CSP; Select a Security Level", U_CSP_LEVEL,
          "passive", "phase2", ["all"], ["script-src / default-src values"],
          "Parse the policy and flag '*', 'http:' / 'data:' schemes and overly broad host sources in script-src/default-src."),
    check("XC-CSP-004", "Inline scripts are blocked (Strict CSP) or the relaxation is intentional", "Strict CSP blocks inline scripts; Relaxed CSP allows them.", "Select a Security Level", U_CSP_LEVEL,
          "passive", "phase2", ["all"], ["'unsafe-inline' / nonce / hash in script-src", "inline scripts present in the page"],
          "Infer the level (strict / relaxed / permissive) from the observed policy and report it as an inference."),
    check("XC-CSP-005", "The legacy 'allow any host / inline' level is not in use", "The most permissive level blocks nothing; it was removed for old sites in Spring '22 and applies only to pre-Spring '19 sites.", "Select a Security Level", U_CSP_LEVEL,
          "passive", "phase2", ["all"], ["policy that allows any script host and inline scripts"],
          "A policy that allows any script host plus inline scripts, or no policy, matches the legacy level; report as inference."),
    check("XC-CSP-006", "Trusted script hosts are narrow", "Trust the specific resource folder, not a whole domain, to avoid extending trust to every resource on it.", "Select a Security Level - Trusted Sites for Scripts", U_CSP_LEVEL,
          "passive", "phase2", ["all"], ["script-src host entries"],
          "Flag host sources without a path and wildcard hosts; list every third-party script host."),
    check("XC-CSP-007", "Non-script resource hosts (img/style/font/connect/frame) are narrow", "Hosts for non-script resources must be explicitly allowed (Trusted URLs) and apply across the org's sites.", "Where to Allowlist Third-Party Hosts", U_CSP_OVERVIEW,
          "passive", "phase2", ["all"], ["img-src, style-src, font-src, connect-src, frame-src, form-action values"],
          "Flag wildcard or scheme-only sources in each directive."),
    check("XC-CSP-008", "Third-party scripts loaded by the site are inventoried", "Third-party components and custom code are subject to CSP and, in head markup, can bypass Locker.", "CSP; Resolve Lightning Locker Conflicts", U_LOCKER_CONFLICTS,
          "passive", "phase2", ["all"], ["script tags (src host, inline, integrity attribute) of each page"],
          "Inventory script tags from the page snapshot: external hosts, inline blocks and missing Subresource Integrity."),
    check("XC-CSP-009", "Custom code in the head markup is minimal and reviewed", "Locker does not protect against code in head markup, which can introduce vulnerabilities.", "Resolve Lightning Locker Conflicts - Use JavaScript Custom Events", U_LOCKER_CONFLICTS,
          "passive", "phase2", ["aura"], ["inline/external scripts in <head> of site pages"],
          "Report scripts in <head>, their origin and whether CSP lets them run."),
    check("XC-LOCK-001", "Site architecture identified (Aura vs LWR)", "Aura sites use Lightning Locker (or LWS if enabled org-wide); LWR sites have their own LWS instance independent of the org setting.", "Lightning Locker and Lightning Web Security", U_CSP_DEV,
          "passive", "phase2", ["all"], ["framework markers in requests/documents"],
          "Classify the site from traffic (Aura endpoints vs LWR runtime) and state which isolation model should apply."),
    check("XC-LOCK-002", "Locker/LWS is on for the site", "Strict CSP implies Locker or LWS is on; the setting is only exposed under Relaxed CSP and disabling it removes component isolation.", "Lightning Locker and Lightning Web Security", U_CSP_DEV,
          "passive", "phase2", ["all"], ["CSP level inferred", "isolation markers in page/framework responses"],
          "Combine the inferred CSP level with candidate runtime markers. Techniques are NOT validated against a real site yet; report only as 'inferred' until lab-validated.", "unverified"),
    check("XC-LOCK-003", "LWS vs Locker state follows the documented rules", "With org-level LWS on, an Aura site uses LWS instead of Locker; for LWR the site-level setting alone decides.", "How LWS Applies at the Org and Site Levels", U_CSP_DEV,
          "passive", "phase2", ["aura", "lwr"], ["site type", "any observable LWS/Locker marker"],
          "The org setting is not visible from outside; report the site type and the applicable rule as context, not as a finding.", "unverified"),
    check("XC-LOCK-004", "B2B/D2C LWR storefronts do not rely on LWS", "For the B2B and D2C store LWR templates LWS is off by default and cannot be enabled.", "Lightning Locker and Lightning Web Security - Note", U_CSP_DEV,
          "passive", "phase2", ["lwr"], ["storefront markers (commerce APIs/webstore paths)"],
          "If a storefront is detected, add an informational note that component isolation is not provided by LWS there.", "inferred"),
    check("XC-LOCK-005", "Third-party managed components work with Locker off only if configured", "With Locker off, packaged third-party components must be available at design time and render at runtime.", "Lightning Locker and Lightning Web Security", U_CSP_DEV,
          "not_observable", "wb", ["all"], ["installed package / component metadata"],
          "Installed-package configuration is not visible from outside."),
    check("XC-LOCK-006", "No Aura component is pinned to API 39.0 to bypass Locker", "Setting a component to API 39.0 disables Locker for it and weakens isolation.", "Resolve Lightning Locker Conflicts - Set an Aura Component to API 39.0", U_LOCKER_CONFLICTS,
          "not_observable", "wb", ["aura"], ["component metadata (apiVersion)"],
          "Component API versions are metadata; a future white-box phase can check them."),
    check("XC-LOCK-007", "Data passed through custom events is not sensitive", "Any script on the page, including third-party ones, can listen for custom events and read their detail.", "Resolve Lightning Locker Conflicts - Custom Events", U_LOCKER_CONFLICTS,
          "not_observable", "wb", ["all"], ["head markup and listener source"],
          "Event payloads live in the browser at runtime; a static review of head scripts (XC-CSP-009) is the only partial signal."),
]

# --------------------------------------------------------------------------- Help article: Secure Your Experience Cloud Site
HARDENING = [
    # clickjack
    check("XC-CLICK-001", "Clickjack protection is present on site pages", "Pages should restrict who may frame them; Salesforce applies CSP frame-ancestors (it replaces the obsolete X-Frame-Options).", "Enable Clickjack Protection; Configure Clickjack Protection", U_CLICK,
          "passive", "phase2", ["all"], ["frame-ancestors in CSP, X-Frame-Options on each site document"],
          "Check each observed document for frame-ancestors or X-Frame-Options and list pages without either."),
    check("XC-CLICK-002", "Framing level is not 'any page'", "The weakest level lets any external domain frame the site.", "Enable Clickjack Protection - levels", U_CLICK,
          "passive", "phase2", ["all"], ["frame-ancestors value"],
          "Infer the level: none / self / list of domains / any (absent header or '*'); report as inference."),
    check("XC-CLICK-003", "Trusted framing domains are few and specific", "External framing should be limited to listed domains; up to 100 per Builder site and header size matters.", "Enable Clickjack Protection - Trusted Domains", U_CLICK,
          "passive", "phase2", ["all"], ["frame-ancestors host list"],
          "Flag wildcards, 'http:' sources, large lists and oversized CSP header."),
    check("XC-CLICK-004", "Both Experience Builder and Visualforce pages are protected", "Mixed sites need clickjack protection in both locations.", "Enable Clickjack Protection - Tip", U_CLICK,
          "passive", "phase2", ["all"], ["frame-ancestors / X-Frame-Options on Builder pages and on Visualforce/Force.com paths"],
          "Compare headers between page families seen in traffic."),
    # authentication
    check("XC-AUTH-001", "Login page options are inventoried", "Users can sign in with username/password, SAML, authentication providers (e.g. social), passwordless and Login Discovery; self-registration may be offered.", "Authenticate Experience Cloud Site Users", U_AUTH,
          "passive", "phase2", ["all"], ["login page HTML/snapshot"],
          "From the login page already captured, list the visible sign-in methods and whether self-registration and 'forgot password' exist."),
    check("XC-AUTH-002", "Credentials are never sent in URLs and login uses HTTPS", "Authentication must run over secure connections.", "Authenticate Experience Cloud Site Users; Secure Connections", U_SESSION,
          "passive", "phase2", ["all"], ["login request URLs and method"],
          "Flag login requests carrying credentials or tokens in the query string or over http.", "inferred"),
    check("XC-AUTH-003", "MFA / identity verification is applied to external users", "MFA and verification methods (email, SMS, TOTP, passkeys) are configured per org/site.", "Define Identity Verification Settings; Passwordless Login", U_IDV,
          "passive", "phase2", ["authenticated"], ["verification pages seen during the tester's login"],
          "Only visible if the tester's login flow is captured (a verification challenge appears). Absence in a capture does not prove MFA is off.", "inferred"),
    check("XC-AUTH-004", "Self-registration abuse resistance", "Self-registration lets visitors create accounts for business or person accounts.", "Salesforce Customer Identity - Self-Registration", U_AUTH,
          "active_write", "phase3", ["guest"], ["registration form behaviour with synthetic data"],
          "Creating accounts is state-changing: only with explicit approval and synthetic identities."),
    check("XC-AUTH-005", "Session settings (lock to domain, HttpOnly requirement, timeouts) are hardened", "Session settings are org configuration.", "Modify Session Security Settings", U_SESSION,
          "not_observable", "wb", ["all"], ["Session Settings metadata"],
          "Only the visible effect (cookie flags) is observable, see XC-COOKIE-001."),
    # encryption
    check("XC-ENC-001", "Transport is HTTPS with HSTS", "Salesforce requires HTTPS and upgrades HTTP via HSTS; third-party domains must also use HTTPS.", "Secure Connections (HTTPS) Settings; Encrypt Site Data", U_SESSION,
          "passive", "phase2", ["all"], ["Strict-Transport-Security header", "http:// URLs in captured traffic"],
          "Check HSTS (max-age, includeSubDomains) and flag any non-HTTPS resource observed (mixed content)."),
    check("XC-ENC-002", "HTTP is redirected to HTTPS", "HTTP requests are upgraded to HTTPS.", "Secure Connections (HTTPS) Settings", U_SESSION,
          "active_read", "phase3", ["all"], ["response to a single http:// request to the site"],
          "Needs one new request outside the captured traffic; done in phase 3 under the allowlist.", "inferred"),
    check("XC-ENC-003", "Sensitive fields/files are encrypted at rest (Shield Platform Encryption)", "Shield encrypts supported fields, files and attachments at rest; it is distinct from TLS and chosen from a data classification.", "Encrypt Experience Cloud Site Data; Before You Encrypt", U_ENC_BEFORE,
          "not_observable", "wb", ["all"], ["Encryption policy / encrypted field metadata"],
          "Encryption at rest is not visible to a client; explicitly reported as not verifiable in black box."),
    # cookies
    check("XC-COOKIE-001", "Session cookies are Secure and HttpOnly", "Salesforce can require HttpOnly on the session cookie; session cookies should only travel over HTTPS.", "Modify Session Security Settings; Experience Cloud Cookies", U_SESSION,
          "passive", "phase2", ["all"], ["Set-Cookie headers for session cookies (e.g. sid)"],
          "Parse Set-Cookie attributes of session-bearing cookies; values are never stored (masked)."),
    check("XC-COOKIE-002", "Cookies declare SameSite", "Cookie attributes including SameSite can be set for custom cookies.", "Experience Cloud Cookies; Apex Cookie class", U_COOKIES,
          "passive", "phase2", ["all"], ["Set-Cookie SameSite attribute"],
          "Report cookies without SameSite and SameSite=None without Secure.", "inferred"),
    check("XC-COOKIE-003", "Cookie inventory matches the documented platform cookies", "Salesforce documents the required platform cookies and their purpose; others are custom or third party.", "Experience Cloud Cookies (Salesforce Platform Cookies)", U_COOKIES,
          "passive", "phase2", ["all"], ["names/attributes of all cookies set"],
          "Classify cookies as documented platform / custom / third-party and flag custom cookies that look like they hold sensitive data."),
    check("XC-COOKIE-004", "Non-required cookies respect the consent mechanism", "Marketing, preference and statistics cookies must follow the visitor's consent.", "Experience Cloud Cookies; Cookie Consent", U_COOKIES,
          "passive", "phase2", ["all"], ["cookies set on first load before any consent interaction", "CookieConsent / CookieConsentPolicy cookies"],
          "Report non-required cookies observed on first load; whether that is a privacy issue depends on the client's consent policy.", "inferred"),
    # CRM sharing
    check("XC-SHARE-001", "External org-wide defaults are Private where possible", "Keep external OWD Private so external users see only records they own or are shared.", "External User Access Best Practices", U_EXT_BEST,
          "not_observable", "wb", ["authenticated"], ["Sharing settings metadata"],
          "OWD is org metadata; the black-box proxy is cross-user access (XC-SHARE-002)."),
    check("XC-SHARE-002", "Authenticated external users see only records tied to their account/contact", "Sharing sets grant access via account/contact mapping; access should not extend to other accounts.", "Create a Sharing Set; External User Access Best Practices", U_SHARING_SET,
          "active_read", "phase3", ["authenticated"], ["same read as USER_A and USER_B (different synthetic accounts)", "foreign-account markers"],
          "Differential read of the same objects/records with two synthetic identities from different accounts."),
    check("XC-SHARE-003", "Guest access comes only from guest sharing rules and is read-only", "Guest sharing rules are criteria-based and grant read only; guests cannot update/delete, cannot have View/Modify All or own records.", "Create Guest User Sharing Rules; Guest User Security Policies", U_GUEST_RULES,
          "active_read", "phase3", ["guest"], ["guest-visible records per object", "object-info permission flags for guest"],
          "Enumerate what the guest reads (UI API) and the permission flags exposed; rules themselves are metadata."),
    check("XC-SHARE-004", "Guests cannot see other site members", "Guests cannot have the View All Users permission; member visibility is configured per site.", "Guest User Security Policies", U_GUEST_POLICY,
          "active_read", "phase3", ["guest"], ["response of reading User/Contact records as guest"],
          "Attempt a read-only listing of users as guest through the UI API. Phase 3b only checks whether the User object is in the guest's UI API object directory "
          "(object-level reach, never a record); a record-level listing test is still pending.", "inferred"),
    check("XC-SHARE-005", "Sharing rules and groups do not widen external access unintentionally", "Public groups can be nested and may include external users; super-user access should be sparing.", "External User Access Best Practices", U_EXT_BEST,
          "not_observable", "wb", ["authenticated"], ["sharing rules, public group and role metadata"],
          "Group and rule membership is metadata."),
    check("XC-SHARE-006", "Guest-created records are owned by a default active user", "Records created by guests must be assigned to a default owner; guests cannot own records.", "Guest User Security Policies", U_GUEST_POLICY,
          "not_observable", "wb", ["guest"], ["guest default owner / record ownership metadata"],
          "Ownership assignment is server-side and not visible to the creator."),
]

# Phase-3 checks the validation engine can run today (an evaluator exists in sentinel.validation.evaluators; enforced by tests).
PHASE3_IMPLEMENTED = {
    "XC-ENC-002",  # 3a: plain-HTTP redirect probe
    "XC-DECL-001", "XC-DECL-002", "XC-GUIDE-002", "XC-GUIDE-003", "XC-SHARE-003", "XC-SHARE-004",  # 3b: UI API enumeration (LWR sites)
}

# Rules that raise findings for a check (checks without an entry are evaluated as observations only).
RULES = {
    "XC-ENC-002": ["ACTIVE-ENC-001"],
    "XC-DECL-001": ["ACTIVE-DECL-001"], "XC-DECL-002": ["ACTIVE-SHARE-001", "ACTIVE-GUIDE-002"], "XC-GUIDE-002": ["ACTIVE-GUIDE-001"],
    "XC-GUIDE-003": ["ACTIVE-GUIDE-002"], "XC-SHARE-003": ["ACTIVE-SHARE-001"],
    "XC-CSP-001": ["POSTURE-CSP-001"], "XC-CSP-003": ["POSTURE-CSP-003"], "XC-CSP-004": ["POSTURE-CSP-004"], "XC-CSP-005": ["POSTURE-CSP-005"],
    "XC-CSP-006": ["POSTURE-CSP-006"], "XC-CSP-007": ["POSTURE-CSP-007"], "XC-CSP-008": ["POSTURE-SCRIPT-001"],
    "XC-CLICK-001": ["POSTURE-CLICK-001"], "XC-CLICK-002": ["POSTURE-CLICK-002"], "XC-CLICK-003": ["POSTURE-CLICK-003"],
    "XC-ENC-001": ["POSTURE-TLS-001", "POSTURE-TLS-002"], "XC-COOKIE-001": ["RECON-COOKIE-001"], "XC-COOKIE-002": ["POSTURE-COOKIE-001"],
    "XC-COOKIE-003": ["POSTURE-COOKIE-002"], "XC-AUTH-002": ["POSTURE-AUTH-001", "POSTURE-AUTH-002"],
    "XC-GUIDE-001": ["POSTURE-GUEST-001"], "XC-SOQLI-002": ["POSTURE-ERR-001"],
}

SKILLS = [
    {
        "id": "salesforce_guest_user_security",
        "title": "Guest and external user security (Experience Cloud)",
        "description": "Controls from 'Develop Secure Sites: Authenticated and Guest Users': declarative access, security model, Apex class access, flows, SOQL injection and guest guidelines.",
        "status": "active",
        "audit_guidance": [
            "Guest and external users are different populations: judge each finding against the identity that made the call",
            "Black box can inventory what is reachable; proving over-permission needs active read tests in phase 3 with approval",
            "Never report a control as met just because nothing was observed: say 'not verified'",
        ],
        "expected_evidence": ["Observed Apex calls per identity", "UI API responses per identity (phase 3)", "Query error responses"],
        "references": [
            {"title": "Develop Secure Sites: Authenticated and Guest Users", "url": DEV + "communities-dev-security-authenticated-and-guest-users.html"},
            {"title": "Unauthenticated Guest User Guidelines", "url": U_GUIDE},
        ],
        "checks": GUEST_AUTH,
    },
    {
        "id": "experience_cloud_csp_lws_locker",
        "title": "CSP, Lightning Web Security and Lightning Locker (Experience Cloud)",
        "description": "Controls from 'Develop Secure Sites: CSP, LWS, and Lightning Locker': policy analysis, third-party script inventory and isolation model per site type.",
        "status": "active",
        "audit_guidance": [
            "CSP is page-level and per site; analyse every distinct document, not only the landing page",
            "Locker/LWS state is not directly observable: report it as an inference with its basis, never as fact",
            "Aura sites and LWR sites follow different rules; LWR has its own LWS instance regardless of the org setting",
        ],
        "expected_evidence": ["Content-Security-Policy header per page", "Script tags (src host, inline, integrity) per page"],
        "references": [
            {"title": "Develop Secure Sites: CSP, LWS, and Lightning Locker", "url": U_CSP_DEV},
            {"title": "Select a Security Level in Experience Builder Sites", "url": U_CSP_LEVEL},
            {"title": "Resolve Lightning Locker Conflicts in Aura Sites", "url": U_LOCKER_CONFLICTS},
        ],
        "checks": CSP_LWS,
    },
    {
        "id": "experience_cloud_site_hardening",
        "title": "Experience Cloud site hardening (clickjack, authentication, encryption, cookies, sharing)",
        "description": "Controls from the Help article 'Secure Your Experience Cloud Site' and its topics.",
        "status": "active",
        "audit_guidance": [
            "Report what the transport and headers show; encryption at rest and sharing configuration are not visible from outside",
            "Cookie values are never stored or shown; only names and attributes",
            "Cross-user sharing checks need two synthetic identities and belong to phase 3",
        ],
        "expected_evidence": ["Response headers per page", "Set-Cookie attributes", "Login page snapshot"],
        "references": [
            {"title": "Secure Your Experience Cloud Site", "url": HELP + "sf.networks_security.htm&type=5"},
            {"title": "Enable Clickjack Protection in Experience Cloud Sites", "url": U_CLICK},
            {"title": "Authenticate Experience Cloud Site Users", "url": U_AUTH},
            {"title": "Experience Cloud Cookies (Salesforce Platform Cookies)", "url": U_COOKIES},
        ],
        "checks": HARDENING,
    },
]


def main() -> None:
    seen: set[str] = set()
    for skill in SKILLS:
        for c in skill["checks"]:
            assert c["id"] not in seen, f"duplicate check id {c['id']}"
            seen.add(c["id"])
            c["rule_ids"] = RULES.get(c["id"], [])
            # every passive phase-2 check is evaluated by sentinel.analyzers.posture (enforced by tests)
            c["implemented"] = (c["observability"] == "passive" and c["planned_phase"] == "phase2") or c["id"] in PHASE3_IMPLEMENTED
        skill = {**skill, "schema_version": 2, "retrieved_on": RETRIEVED_ON, "covers_rules": []}
        d = ROOT / skill["id"]
        d.mkdir(parents=True, exist_ok=True)
        (d / "skill.json").write_text(json.dumps(skill, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {len(SKILLS)} skills / {len(seen)} checks")


if __name__ == "__main__":
    main()
