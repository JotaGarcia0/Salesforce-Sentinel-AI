"""Passive reconnaissance on captured traffic: technologies, endpoints, headers, cookies, CORS."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field

from sentinel.analyzers.har.models import HarCapture, HarEntry, TrafficKind
from sentinel.domain import references as refs
from sentinel.domain.enums import (
    AgentId,
    AuditMode,
    Category,
    EvidenceKind,
    Likelihood,
    Severity,
    ValidationState,
)
from sentinel.domain.factory import FindingKind, new_finding
from sentinel.domain.models import EvidenceRef, Finding

AGENT = AgentId.RECONNAISSANCE
# CSP, clickjack (frame-ancestors / X-Frame-Options) and HSTS are evaluated by the Experience Cloud posture analyzer
# (sentinel.analyzers.posture: POSTURE-CSP-*, POSTURE-CLICK-*, POSTURE-TLS-*); only generic hardening headers stay here.
_SECURITY_HEADERS = {
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
}
_ID_SEG = re.compile(r"/(?:[a-zA-Z0-9]{15}|[a-zA-Z0-9]{18})(?=/|$)")


@dataclass
class ReconSummary:
    technologies: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    endpoints: list[dict] = field(default_factory=list)
    apex_methods: list[str] = field(default_factory=list)
    cookies: list[dict] = field(default_factory=list)
    missing_headers: dict[str, list[str]] = field(default_factory=dict)


def _tech(entry: HarEntry) -> set[str]:
    t: set[str] = set()
    if entry.kind == TrafficKind.AURA or "/aura" in entry.path:
        t.add("Salesforce Aura framework")
    if entry.kind == TrafficKind.LWR_APEX or "/webruntime" in entry.path:
        t.add("Lightning Web Runtime (LWR) site")
    if re.search(r"\.my\.site\.com|\.force\.com|/s/", entry.url):
        t.add("Salesforce Experience Cloud")
    if entry.kind == TrafficKind.REST:
        t.add("Salesforce REST API")
    if entry.kind == TrafficKind.APEX_REST:
        t.add("Apex REST")
    if "/apex/" in entry.path:
        t.add("Visualforce")
    if "auraFW" in entry.response_body or "aura_prod" in entry.response_body:
        t.add("Salesforce Aura framework")
    return t


def recon_capture(capture: HarCapture) -> tuple[ReconSummary, list[Finding]]:
    summary = ReconSummary()
    techs: set[str] = set()
    hosts: set[str] = set()
    endpoints: Counter[tuple[str, str, str]] = Counter()
    methods: set[str] = set()
    findings: list[Finding] = []
    cookie_issues: list[tuple[HarEntry, str, list[str]]] = []
    missing: dict[str, list[str]] = {}
    cors: list[HarEntry] = []
    server_disclosure: list[tuple[HarEntry, str]] = []

    for e in capture.entries:
        techs |= _tech(e)
        if e.host:
            hosts.add(e.host)
        endpoints[(e.method, e.host, _ID_SEG.sub("/{id}", e.path))] += 1
        for c in e.apex_calls:
            methods.add(c.qualified_name)

        is_html = e.response_mime == "text/html" and 200 <= e.status < 300
        if is_html:
            absent = [label for key, label in _SECURITY_HEADERS.items() if key not in e.response_headers]
            if absent:
                missing.setdefault(e.host, [])
                for a in absent:
                    if a not in missing[e.host]:
                        missing[e.host].append(a)
        for c in e.set_cookies:
            problems = []
            if e.url.startswith("https://") and not c.secure:
                problems.append("missing Secure")
            if not c.http_only:
                problems.append("missing HttpOnly")
            if (c.same_site or "").lower() == "none" and not c.secure:
                problems.append("SameSite=None without Secure")
            if problems:
                cookie_issues.append((e, c.name, problems))
            summary.cookies.append({"name": c.name, "secure": c.secure, "http_only": c.http_only, "same_site": c.same_site, "host": e.host})
        acao = e.response_headers.get("access-control-allow-origin")
        if acao == "*" and e.response_headers.get("access-control-allow-credentials", "").lower() == "true":
            cors.append(e)
        srv = e.response_headers.get("server") or e.response_headers.get("x-powered-by")
        if srv and re.search(r"\d+\.\d+", srv):
            server_disclosure.append((e, srv))

    summary.technologies = sorted(techs)
    summary.hosts = sorted(hosts)
    summary.apex_methods = sorted(methods)
    summary.endpoints = [{"method": m, "host": h, "path": p, "count": n} for (m, h, p), n in sorted(endpoints.items())]
    summary.missing_headers = missing

    def ev(e: HarEntry, desc: str, excerpt: str | None = None) -> EvidenceRef:
        return EvidenceRef(
            kind=EvidenceKind.HTTP, description=desc, source=capture.source, entry_index=e.index,
            request_summary=e.summary, response_status=e.status, excerpt=excerpt,
        )

    for host, absent in missing.items():
        entry = next(e for e in capture.entries if e.host == host and e.response_mime == "text/html")
        findings.append(
            new_finding(
                rule_id="RECON-HDR-001",
                title=f"{host}: security response headers missing on HTML documents",
                description=f"The HTML response from {host} lacks: {', '.join(absent)}.",
                category=Category.SECURITY_HEADERS,
                mode=AuditMode.BLACK_BOX,
                kind=FindingKind.HARDENING,
                state=ValidationState.DETECTED,
                state_reason="Header absent in captured response",
                asset=host,
                method=entry.path,
                severity=Severity.LOW,
                impact="Reduced defence in depth against MIME sniffing and referrer leakage.",
                recommendation="Add the missing headers where the platform or the fronting CDN/WAF allows (CSP and clickjack protection are reported separately).",
                remediation="If the site is fronted by a CDN/WAF, add the headers there.",
                evidence=[ev(entry, f"Missing headers: {', '.join(absent)}")],
                references=[refs.OWASP_SECURE_HEADERS, refs.OWASP_A05],
                limitations=["Salesforce may add some headers on other routes or via platform settings not captured in this HAR."],
                produced_by=AGENT,
                tags=["headers"],
            )
        )
    for e, name, problems in cookie_issues[:8]:
        findings.append(
            new_finding(
                rule_id="RECON-COOKIE-001",
                title=f"Cookie '{name}' set with weak attributes ({', '.join(problems)})",
                description=f"{e.host} sets cookie '{name}' with: {', '.join(problems)}.",
                category=Category.SESSION,
                mode=AuditMode.BLACK_BOX,
                kind=FindingKind.HARDENING,
                state=ValidationState.DETECTED,
                state_reason="Attributes observed in Set-Cookie header",
                asset=e.host,
                method=e.path,
                severity=Severity.LOW,
                impact="Cookies readable by script or sent over insecure channels increase session-theft risk. Some Salesforce UI cookies are intentionally script-readable; verify before acting.",
                recommendation="Set Secure/HttpOnly/SameSite where the cookie is not required by client scripts.",
                remediation="Review whether the cookie is platform-managed; if custom, set `Secure; HttpOnly; SameSite=Lax|Strict`.",
                evidence=[ev(e, f"Set-Cookie '{name}': {', '.join(problems)}")],
                references=[refs.OWASP_SESSION],
                limitations=["Cookie values are never stored; only attributes are evaluated."],
                produced_by=AGENT,
                tags=["cookies"],
            )
        )
    for e in cors[:3]:
        findings.append(
            new_finding(
                rule_id="RECON-CORS-001",
                title=f"{e.host}: CORS wildcard origin combined with credentials",
                description="Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true indicates a misconfigured CORS policy (browsers reject the combination, but it reveals an unsafe configuration or a reflecting proxy).",
                category=Category.CONFIGURATION,
                mode=AuditMode.BLACK_BOX,
                kind=FindingKind.INSECURE_CONFIG,
                state=ValidationState.DETECTED,
                state_reason="Header pair observed",
                asset=e.host,
                method=e.path,
                severity=Severity.LOW,
                impact="If the policy is changed to reflect arbitrary origins it allows cross-origin reads of authenticated responses.",
                likelihood=Likelihood.LOW,
                recommendation="Restrict allowed origins to an explicit allowlist.",
                remediation="Configure CORS in Setup with explicit origins; avoid wildcard with credentials.",
                evidence=[ev(e, "CORS headers", f"ACAO={e.response_headers.get('access-control-allow-origin')} ACAC=true")],
                references=[refs.OWASP_A05],
                produced_by=AGENT,
                tags=["cors"],
            )
        )
    for e, srv in server_disclosure[:2]:
        findings.append(
            new_finding(
                rule_id="RECON-INFO-001",
                title=f"{e.host}: server version disclosed in headers",
                description=f"Response header reveals product/version: '{srv}'.",
                category=Category.CONFIGURATION,
                mode=AuditMode.BLACK_BOX,
                kind=FindingKind.HARDENING,
                state=ValidationState.DETECTED,
                state_reason="Version string in Server/X-Powered-By",
                asset=e.host,
                method=e.path,
                severity=Severity.INFO,
                impact="Helps attackers pick known exploits for the disclosed version.",
                recommendation="Remove or genericise version banners.",
                remediation="Configure the fronting proxy/CDN to strip version details.",
                evidence=[ev(e, "Server banner", srv)],
                references=[refs.OWASP_A05],
                produced_by=AGENT,
                tags=["fingerprinting"],
            )
        )
    return summary, findings
