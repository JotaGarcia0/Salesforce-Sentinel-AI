"""Documentation references used by findings.

Only official Salesforce / OWASP sources. URLs are static references to well-known documentation
landing pages; the knowledge base (Phase 4) will add dated, versioned snapshots of the content.
"""

from __future__ import annotations

from sentinel.domain.models import DocRef

APEX_SHARING = DocRef(
    title="Apex Developer Guide - Using the with sharing, without sharing, and inherited sharing Keywords",
    url="https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_classes_keywords_sharing.htm",
)
APEX_ENFORCE_SECURITY = DocRef(
    title="Apex Developer Guide - Enforcing Object and Field Permissions",
    url="https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_classes_perms_enforcing.htm",
)
APEX_USER_MODE = DocRef(
    title="Apex Developer Guide - Enforce User Mode for Database Operations",
    url="https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_classes_enforce_usermode.htm",
)
APEX_SOQL_INJECTION = DocRef(
    title="Secure Coding Guide - SOQL Injection",
    url="https://developer.salesforce.com/docs/atlas.en-us.secure_coding_guide.meta/secure_coding_guide/secure_coding_sql_injection.htm",
)
AURA_ENABLED = DocRef(
    title="Lightning Web Components Developer Guide - Call Apex Methods",
    url="https://developer.salesforce.com/docs/platform/lwc/guide/apex.html",
)
SECURE_CODING_GUIDE = DocRef(
    title="Salesforce Secure Coding Guide",
    url="https://developer.salesforce.com/docs/atlas.en-us.secure_coding_guide.meta/secure_coding_guide/",
)
OWASP_API1_BOLA = DocRef(
    title="OWASP API Security Top 10 2023 - API1: Broken Object Level Authorization",
    url="https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
)
OWASP_API3_BOPLA = DocRef(
    title="OWASP API Security Top 10 2023 - API3: Broken Object Property Level Authorization (excessive data exposure)",
    url="https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/",
)
OWASP_API6 = DocRef(
    title="OWASP API Security Top 10 2023 - API6: Unrestricted Access to Sensitive Business Flows",
    url="https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/",
)
OWASP_A01 = DocRef(
    title="OWASP Top 10 2021 - A01: Broken Access Control",
    url="https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
)
OWASP_A04 = DocRef(
    title="OWASP Top 10 2021 - A04: Insecure Design",
    url="https://owasp.org/Top10/A04_2021-Insecure_Design/",
)
OWASP_A05 = DocRef(
    title="OWASP Top 10 2021 - A05: Security Misconfiguration",
    url="https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
)
OWASP_A03 = DocRef(
    title="OWASP Top 10 2021 - A03: Injection",
    url="https://owasp.org/Top10/A03_2021-Injection/",
)
OWASP_SECURE_HEADERS = DocRef(
    title="OWASP Secure Headers Project",
    url="https://owasp.org/www-project-secure-headers/",
)
OWASP_ERROR_HANDLING = DocRef(
    title="OWASP Cheat Sheet - Error Handling",
    url="https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html",
)
OWASP_SESSION = DocRef(
    title="OWASP Cheat Sheet - Session Management",
    url="https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
)


# --- Experience Cloud posture (passive checks, Phase 2) ---
XC_CSP_LEVELS = DocRef(
    title="Salesforce Help - Select a Security Level in Experience Builder Sites",
    url="https://help.salesforce.com/s/articleView?id=sf.networks_security_csp_scriptlevel.htm&type=5",
)
XC_CSP_LWS_LOCKER = DocRef(
    title="Experience Cloud Developer Guide - Develop Secure Sites: CSP, LWS, and Lightning Locker",
    url="https://developer.salesforce.com/docs/platform/communities-dev/guide/communities-dev-security-locker-csp.html",
)
XC_LOCKER_CONFLICTS = DocRef(
    title="Experience Cloud Developer Guide - Resolve Lightning Locker Conflicts in Aura Sites",
    url="https://developer.salesforce.com/docs/atlas.en-us.communities_dev.meta/communities_dev/communities_dev_security_locker_conflicts_resolve.htm",
)
XC_CLICKJACK = DocRef(
    title="Salesforce Help - Enable Clickjack Protection in Experience Cloud Sites",
    url="https://help.salesforce.com/s/articleView?id=sf.networks_clickjack_protection.htm&type=5",
)
XC_COOKIES = DocRef(
    title="Salesforce Help - Salesforce Platform Cookies",
    url="https://help.salesforce.com/s/articleView?id=xcloud.platform_cookies.htm&type=5",
)
XC_SESSION_SETTINGS = DocRef(
    title="Salesforce Help - Modify Session Security Settings",
    url="https://help.salesforce.com/s/articleView?id=sf.admin_sessions.htm&type=5",
)
XC_AUTH_OPTIONS = DocRef(
    title="Salesforce Help - Authenticate Experience Cloud Site Users",
    url="https://help.salesforce.com/s/articleView?id=sf.networks_authentication_options.htm&type=5",
)
XC_GUEST_GUIDELINES = DocRef(
    title="Experience Cloud Developer Guide - Unauthenticated Guest User Guidelines",
    url="https://developer.salesforce.com/docs/platform/communities-dev/guide/communities-dev-security-guest-user-guidelines.html",
)
XC_SOQL_INJECTION = DocRef(
    title="Experience Cloud Developer Guide - SOQL Injection (guest and external users)",
    url="https://developer.salesforce.com/docs/platform/communities-dev/guide/communities-dev-security-guest-users-soql-injection.html",
)
XC_UI_API_OBJECT_INFO = DocRef(
    title="User Interface API Developer Guide - Get Object Metadata / Object Info",
    url="https://developer.salesforce.com/docs/atlas.en-us.uiapi.meta/uiapi/ui_api_responses_object_info.htm",
)
