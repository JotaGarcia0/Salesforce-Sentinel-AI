"""Passive Experience Cloud posture analysis (Phase 2): evaluates the passive checks of the catalogue on a capture.

Nothing here sends a request. Every check yields exactly one ``CheckObservation`` (so the coverage matrix can say
"verified", "deviates" or "not observed" for it) and, where the observation deviates from the documented control,
findings in analyzer states only (DETECTED / POTENTIAL). Absence of data is reported as NOT_OBSERVED, never as a pass.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from sentinel.analyzers.har.models import HarCapture, HarEntry, TrafficKind
from sentinel.analyzers.posture import csp as cspmod
from sentinel.analyzers.posture.csp import ScriptLevel, parse_csp
from sentinel.analyzers.posture.html_scan import HtmlFacts, scan_html
from sentinel.analyzers.sensitivity import find_sf_ids
from sentinel.core.redaction import redact_text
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
from sentinel.domain.models import DocRef, EvidenceRef, Finding
from sentinel.domain.posture import CheckObservation, CheckStatus

AGENT = AgentId.RECONNAISSANCE
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
_SESSION_COOKIE = re.compile(r"(?i)^(sid|sid_client|[\w.\-]*session[\w.\-]*)$")
_SUSPICIOUS_COOKIE = re.compile(r"(?i)(token|jwt|auth|passw|secret|email|ssn|user(name)?)")
# Cookie names that appear in the "Salesforce Platform Cookies" reference (partial excerpt read on 2026-12-14).
DOCUMENTED_PLATFORM_COOKIES = {"BrowserId", "clientSrc", "CookieConsent", "CookieConsentPolicy", "_sid", "52609e00b7ee307e"}
_CONSENT_COOKIES = {"CookieConsent", "CookieConsentPolicy"}
_QUERY_ERROR = re.compile(r"(?i)(QueryException|MALFORMED_QUERY|unexpected token|No such column|SELECT\s.{1,120}?\sFROM\s)")
_PWD_KEYS = {"pw", "password", "passwd", "pwd"}
_USER_KEYS = {"un", "username", "user"}
_HSTS_MIN_AGE = 31_536_000
_CSP_HEADER_WARN_BYTES = 12_000  # documentation: keep the CSP header under 12 KB when many framing domains are allowed
_FRAME_RANK = {"none": 4, "self": 3, "list": 2, "any": 1, "absent": 0}


@dataclass
class PostureResult:
    observations: list[CheckObservation] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    facts: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


def framing_of(headers: dict[str, str]) -> tuple[str, list[str]]:
    """Clickjack level served by one response: 'none' | 'self' | 'list' | 'any' | 'absent', plus the allowed domains."""
    levels: list[tuple[str, list[str]]] = []
    for p in parse_csp(headers.get("content-security-policy", "")):
        fa = p.directives.get("frame-ancestors")
        if fa is None:
            continue
        low = [t.lower() for t in fa]
        if "'none'" in low:
            levels.append(("none", []))
        elif "*" in low or "https:" in low or "http:" in low:
            levels.append(("any", []))
        elif low == ["'self'"]:
            levels.append(("self", []))
        else:
            levels.append(("list", [t for t in fa if not t.startswith("'")]))
    xfo = headers.get("x-frame-options", "").strip().upper()
    if xfo == "DENY":
        levels.append(("none", []))
    elif xfo == "SAMEORIGIN":
        levels.append(("self", []))
    elif xfo.startswith("ALLOW-FROM"):
        levels.append(("list", [xfo.split(None, 1)[1]] if " " in xfo else []))
    if not levels:
        return "absent", []
    best = max(levels, key=lambda lv: _FRAME_RANK[lv[0]])
    domains = [d for lv, ds in levels if lv == "list" for d in ds]
    return best[0], domains


def _hsts(value: str) -> tuple[int | None, bool]:
    m = re.search(r"max-age\s*=\s*(\d+)", value, re.I)
    return (int(m.group(1)) if m else None), "includesubdomains" in value.lower()


def _script_host(src: str, doc_host: str) -> str:
    if src.startswith("//"):
        src = "https:" + src
    sp = urlsplit(src)
    return (sp.hostname or doc_host).lower()


def _fp(path: str) -> str:
    return re.sub(r"/(?:[a-zA-Z0-9]{15}|[a-zA-Z0-9]{18})(?=/|$)", "/{id}", path)


def first_party_hosts(capture: HarCapture) -> set[str]:
    """Hosts of the Salesforce-kind traffic (or the first HTML document's host when there is none)."""
    kinds = {TrafficKind.AURA, TrafficKind.LWR_APEX, TrafficKind.REST, TrafficKind.APEX_REST, TrafficKind.SALESFORCE_OTHER}
    fp = {e.host for e in capture.entries if e.kind in kinds and e.host}
    html = [e for e in capture.entries if e.response_mime == "text/html" and 200 <= e.status < 300]
    if not fp and html:
        fp = {html[0].host}
    return {h.lower() for h in fp}


class _Posture:
    def __init__(self, capture: HarCapture, identity: str) -> None:
        self.cap = capture
        self.identity = identity
        self.res = PostureResult()
        html = [e for e in capture.entries if e.response_mime == "text/html" and 200 <= e.status < 300]
        self.first_party = first_party_hosts(capture)
        seen: set[tuple[str, str]] = set()
        self.docs: list[HarEntry] = []
        for e in html:
            if e.host.lower() not in self.first_party:
                continue
            key = (e.host, _fp(e.path))
            if key not in seen:
                seen.add(key)
                self.docs.append(e)
        self.docs_by_host: dict[str, list[HarEntry]] = defaultdict(list)
        for d in self.docs:
            self.docs_by_host[d.host].append(d)

    # ------------------------------------------------------------------ helpers
    def obs(self, check_id: str, status: CheckStatus, summary: str, *, entries: list[HarEntry] | None = None,
            inferred: bool = False, rules: list[str] | None = None, **details: Any) -> None:
        self.res.observations.append(
            CheckObservation(
                check_id=check_id, status=status, summary=summary, inferred=inferred,
                entry_indexes=sorted({e.index for e in (entries or [])})[:12], source=self.cap.source,
                finding_rule_ids=rules or [], details=details,
            )
        )

    def ev(self, e: HarEntry, desc: str, excerpt: str | None = None) -> EvidenceRef:
        return EvidenceRef(
            kind=EvidenceKind.HTTP, description=desc, source=self.cap.source, entry_index=e.index,
            request_summary=e.summary, response_status=e.status, excerpt=(redact_text(excerpt)[:300] if excerpt else None),
        )

    def finding(self, rule_id: str, title: str, description: str, *, checks: list[str], host: str, entries: list[HarEntry],
                ev_desc: str, excerpt: str | None, severity: Severity, kind: FindingKind, impact: str, recommendation: str,
                remediation: str, references: list[DocRef], state: ValidationState = ValidationState.DETECTED,
                state_reason: str = "Observed in captured response", category: Category = Category.CONFIGURATION,
                limitations: list[str] | None = None, tags: list[str] | None = None, likelihood: Likelihood = Likelihood.UNKNOWN) -> None:
        self.res.findings.append(
            new_finding(
                rule_id=rule_id, title=title, description=description, category=category, mode=AuditMode.BLACK_BOX, kind=kind,
                state=state, state_reason=state_reason, asset=host, method=entries[0].path if entries else None, severity=severity,
                impact=impact, recommendation=recommendation, remediation=remediation,
                evidence=[self.ev(e, ev_desc, excerpt) for e in entries[:3]], references=references, likelihood=likelihood,
                limitations=limitations or [], produced_by=AGENT, tags=(tags or []) + ["xc-posture"],
                attributes={"check_ids": checks},
            )
        )

    def no_docs(self, check_ids: list[str], why: str = "no first-party HTML document in the capture") -> None:
        for cid in check_ids:
            self.obs(cid, CheckStatus.NOT_OBSERVED, f"Not decidable: {why}.")

    # ------------------------------------------------------------------ site type
    def site_type(self) -> None:
        aura = any(e.kind == TrafficKind.AURA or "/aura" in e.path for e in self.cap.entries)
        lwr = any(e.kind == TrafficKind.LWR_APEX or "/webruntime" in e.path for e in self.cap.entries)
        store = [e for e in self.cap.entries if re.search(r"/commerce/webstores/", e.path)]
        kinds = [k for k, on in (("aura", aura), ("lwr", lwr)) if on]
        self.res.facts["site_types"] = kinds
        self.res.facts["storefront_detected"] = bool(store)
        ent = [e for e in self.cap.entries if e.kind in (TrafficKind.AURA, TrafficKind.LWR_APEX)][:3]
        if kinds:
            self.obs("XC-LOCK-001", CheckStatus.INFO, f"Site architecture observed: {', '.join(k.upper() for k in kinds)}.", entries=ent, site_types=kinds)
        else:
            self.obs("XC-LOCK-001", CheckStatus.NOT_OBSERVED, "No Aura or LWR runtime traffic in the capture, architecture unknown.")
        if "aura" in kinds and "lwr" not in kinds:
            ctx = "Aura site: Lightning Locker applies, or LWS if it is enabled org-wide (the org setting is not visible from outside)."
        elif "lwr" in kinds and "aura" not in kinds:
            ctx = "LWR site: it has its own LWS instance, independent of the org-level LWS setting."
        elif kinds:
            ctx = "Both Aura and LWR traffic present: the rules of each architecture apply to its own pages."
        else:
            ctx = "Architecture unknown: the documented Locker/LWS rules cannot be applied."
        self.obs("XC-LOCK-003", CheckStatus.INFO if kinds else CheckStatus.NOT_OBSERVED, ctx, inferred=True, entries=ent)
        if store and "lwr" in kinds:
            self.res.notes.append(
                "Storefront (Commerce webstore API) on an LWR site detected: for the B2B/D2C store LWR templates LWS is not enabled by default "
                "and cannot be enabled (Experience Cloud Developer Guide), so component isolation does not rely on LWS here."
            )
            self.obs("XC-LOCK-004", CheckStatus.INFO, "Commerce storefront on LWR detected: LWS is not available for the B2B/D2C store LWR templates.", entries=store[:3], inferred=True)
        elif store:
            self.obs("XC-LOCK-004", CheckStatus.INFO, "Commerce storefront detected but the LWR runtime was not seen; the LWS note may not apply.", entries=store[:3], inferred=True)
        else:
            self.obs("XC-LOCK-004", CheckStatus.NOT_APPLICABLE, "No Commerce storefront traffic detected.")

    # ------------------------------------------------------------------ CSP (CSP-001..007) + Locker/LWS (LOCK-002)
    def csp(self) -> None:
        ids = ["XC-CSP-001", "XC-CSP-002", "XC-CSP-003", "XC-CSP-004", "XC-CSP-005", "XC-CSP-006", "XC-CSP-007", "XC-LOCK-002"]
        if not self.docs:
            self.no_docs(ids)
            return
        lacking: dict[str, list[HarEntry]] = defaultdict(list)
        report_only: list[HarEntry] = []
        levels: dict[str, dict[ScriptLevel, list[HarEntry]]] = defaultdict(lambda: defaultdict(list))
        weak: dict[str, list[tuple[HarEntry, list[str]]]] = defaultdict(list)
        broad: dict[str, list[tuple[HarEntry, list[str]]]] = defaultdict(list)
        other_weak: dict[str, list[tuple[HarEntry, list[str]]]] = defaultdict(list)
        fingerprints: dict[str, set[Any]] = defaultdict(set)
        eval_allowed: list[HarEntry] = []
        for d in self.docs:
            policies = parse_csp(d.response_headers.get("content-security-policy", ""))
            if not policies:
                lacking[d.host].append(d)
                if "content-security-policy-report-only" in d.response_headers:
                    report_only.append(d)
                continue
            levels[d.host][cspmod.script_level(policies)].append(d)
            for p in policies:
                fingerprints[d.host].add(cspmod.normalise(p))
                w = cspmod.weak_script_sources(p)
                if w:
                    weak[d.host].append((d, w))
                b = cspmod.broad_third_party_hosts(p.script_sources() or [])
                if b:
                    broad[d.host].append((d, b))
                if "'unsafe-eval'" in [s.lower() for s in (p.script_sources() or [])]:
                    eval_allowed.append(d)
                ow: list[str] = []
                for directive in cspmod.OTHER_FETCH_DIRECTIVES:
                    srcs = p.sources(directive) or []
                    ow += [f"{directive} {s}" for s in srcs if s == "*" or s.lower() == "http:"]
                if ow:
                    other_weak[d.host].append((d, ow))

        # CSP-001 presence
        if lacking:
            host = next(iter(lacking))
            ents = lacking[host]
            names = ", ".join(sorted(lacking))
            self.finding(
                "POSTURE-CSP-001", f"{names}: site documents served without an enforced Content-Security-Policy",
                f"{sum(len(v) for v in lacking.values())} HTML document(s) carry no enforced Content-Security-Policy header"
                + (" (a Report-Only policy is present on some, which is not enforced)." if report_only else "."),
                checks=["XC-CSP-001"], host=host, entries=ents, ev_desc="Response without Content-Security-Policy", excerpt=None,
                severity=Severity.MEDIUM, kind=FindingKind.INSECURE_CONFIG,
                impact="Without CSP the browser has no page-level control over where scripts and other content may load from, so XSS and third-party content have fewer barriers.",
                recommendation="Set the site's CSP security level in Experience Builder (Settings > Security & Privacy); Strict CSP is the default for new sites.",
                remediation="Choose Strict CSP (or Relaxed CSP with explicitly trusted script hosts) and re-test the affected pages.",
                references=[refs.XC_CSP_LEVELS, refs.XC_CSP_LWS_LOCKER], category=Category.SECURITY_HEADERS,
                limitations=["Only the documents present in the capture were examined.", "A fronting CDN/proxy could strip or add the header."],
                tags=["csp"],
            )
            self.obs("XC-CSP-001", CheckStatus.NOT_MET, f"{sum(len(v) for v in lacking.values())} of {len(self.docs)} document(s) have no enforced CSP.",
                     entries=[e for v in lacking.values() for e in v], rules=["POSTURE-CSP-001"])
        else:
            self.obs("XC-CSP-001", CheckStatus.MET, f"All {len(self.docs)} first-party document(s) send a Content-Security-Policy.", entries=self.docs)

        # CSP-002 consistency
        diverging = {h: len(f) for h, f in fingerprints.items() if len(f) > 1}
        if diverging:
            self.obs("XC-CSP-002", CheckStatus.INFO, "CSP differs between pages of the same host (can be legitimate, e.g. Builder vs Visualforce pages): " + ", ".join(f"{h} ({n} variants)" for h, n in diverging.items()) + ".", entries=self.docs, variants=diverging)
        elif fingerprints:
            self.obs("XC-CSP-002", CheckStatus.MET, "Every host serves the same CSP on all captured documents.", entries=self.docs)
        else:
            self.obs("XC-CSP-002", CheckStatus.NOT_OBSERVED, "No CSP observed, so consistency cannot be compared.")

        # CSP-003 script sources wide
        if weak:
            host = next(iter(weak))
            toks = sorted({t for lst in weak.values() for _, w in lst for t in w})
            self.finding(
                "POSTURE-CSP-003", f"{host}: script sources allow broad origins ({', '.join(toks)})",
                f"The script policy contains {', '.join(toks)}, which lets scripts load from a very wide set of origins.",
                checks=["XC-CSP-003"], host=host, entries=[d for d, _ in weak[host]], ev_desc="script-src / default-src with broad sources",
                excerpt=", ".join(toks), severity=Severity.MEDIUM, kind=FindingKind.INSECURE_CONFIG,
                impact="Any script on an allowed origin can run in the site context; a compromised or attacker-controlled origin becomes an XSS vector.",
                recommendation="Allow only the specific third-party script hosts the site needs (Trusted Sites for Scripts) and use Strict CSP.",
                remediation="Remove wildcard/scheme-only sources and trust specific resource folders instead of whole domains.",
                references=[refs.XC_CSP_LEVELS], category=Category.SECURITY_HEADERS, tags=["csp"],
            )
            self.obs("XC-CSP-003", CheckStatus.NOT_MET, f"Broad script sources: {', '.join(toks)}.", entries=[d for lst in weak.values() for d, _ in lst], rules=["POSTURE-CSP-003"], tokens=toks)
        elif fingerprints:
            extra = " 'unsafe-eval' is allowed (the platform may need it; verify before acting)." if eval_allowed else ""
            self.obs("XC-CSP-003", CheckStatus.MET, "No wildcard, http:, data:, blob: or bare https: in the script sources." + extra, entries=self.docs, unsafe_eval=bool(eval_allowed))
        else:
            self.obs("XC-CSP-003", CheckStatus.NOT_OBSERVED, "No CSP observed.")

        # CSP-004/005 level inference + LOCK-002
        host_levels = {h: min(lv, key=lambda x: cspmod._RANK[x]) for h, lv in levels.items()}
        self.res.facts["csp_levels"] = {h: lv.value for h, lv in host_levels.items()}
        if not levels:
            for cid in ("XC-CSP-004", "XC-CSP-005", "XC-LOCK-002"):
                self.obs(cid, CheckStatus.NOT_OBSERVED, "No CSP observed: level cannot be inferred.")
        else:
            relaxed = {h: lv for h, lv in host_levels.items() if lv == ScriptLevel.RELAXED}
            permissive = {h: lv for h, lv in host_levels.items() if lv in (ScriptLevel.PERMISSIVE, ScriptLevel.NONE)}
            summary = "; ".join(f"{h}: {lv.value}" for h, lv in host_levels.items())
            for h in relaxed:
                self.finding(
                    "POSTURE-CSP-004", f"{h}: inline scripts allowed (Relaxed CSP inferred)",
                    "The script policy allows 'unsafe-inline', which matches the documented Relaxed CSP level (inferred from the header, not read from Builder).",
                    checks=["XC-CSP-004"], host=h, entries=levels[h][ScriptLevel.RELAXED], ev_desc="script-src allows 'unsafe-inline'", excerpt="'unsafe-inline'",
                    severity=Severity.LOW, kind=FindingKind.HARDENING,
                    impact="Inline script injection is not blocked by the browser; Strict CSP is the level recommended for optimum security.",
                    recommendation="Use Strict CSP unless a third-party component needs inline scripts; if Relaxed is required keep the trusted script hosts minimal.",
                    remediation="Switch the site to Strict CSP in Experience Builder and test the affected components.",
                    references=[refs.XC_CSP_LEVELS], category=Category.SECURITY_HEADERS, tags=["csp"],
                    limitations=["Level inferred from the served policy only."],
                )
            self.obs("XC-CSP-004", CheckStatus.NOT_MET if relaxed else CheckStatus.MET,
                     ("Inline scripts allowed (Relaxed CSP inferred). " if relaxed else "Inline scripts are not allowed by the script policy. ") + f"Inferred levels: {summary}.",
                     inferred=True, entries=[e for lv in levels.values() for es in lv.values() for e in es][:12], rules=["POSTURE-CSP-004"] if relaxed else [], levels=self.res.facts["csp_levels"])
            for h in permissive:
                if h in lacking and h not in levels:
                    continue
                self.finding(
                    "POSTURE-CSP-005", f"{h}: CSP does not restrict scripts (matches the legacy 'allow any host and inline' level)",
                    "The script policy allows any origin and inline scripts, the shape of the legacy level that blocks nothing (removed for old sites in Spring '22).",
                    checks=["XC-CSP-005"], host=h, entries=levels[h][host_levels[h]], ev_desc="Permissive script policy", excerpt=None,
                    severity=Severity.MEDIUM, kind=FindingKind.INSECURE_CONFIG,
                    impact="The CSP adds no protection against script injection.",
                    recommendation="Move the site to Strict (or at least Relaxed) CSP.", remediation="Update the script security level in Experience Builder and allow only needed hosts.",
                    references=[refs.XC_CSP_LEVELS], category=Category.SECURITY_HEADERS, tags=["csp"],
                    limitations=["Level inferred from the served policy only."],
                )
            self.obs("XC-CSP-005", CheckStatus.NOT_MET if permissive else CheckStatus.MET,
                     "A policy equivalent to the legacy permissive level is served." if permissive else "No policy matches the legacy 'blocks nothing' level.",
                     inferred=True, rules=["POSTURE-CSP-005"] if permissive else [], entries=self.docs)
            strict_hosts = [h for h, lv in host_levels.items() if lv == ScriptLevel.STRICT]
            if strict_hosts and len(strict_hosts) == len(host_levels):
                self.obs("XC-LOCK-002", CheckStatus.MET,
                         "Strict CSP inferred. By the documented rule the Locker/LWS setting is only exposed under Relaxed CSP, so isolation is expected to be on. Derived from documentation, not observed at runtime.",
                         inferred=True, entries=self.docs[:6])
            else:
                self.obs("XC-LOCK-002", CheckStatus.NOT_OBSERVED,
                         "CSP is not Strict, so the site administrator could have turned Locker/LWS off; its state is not observable from outside without a validated technique.",
                         inferred=True, entries=self.docs[:6])

        # CSP-006 trusted hosts narrow
        if broad:
            host = next(iter(broad))
            hosts = sorted({h for lst in broad.values() for _, b in lst for h in b})
            self.finding(
                "POSTURE-CSP-006", f"{host}: script policy trusts whole third-party domains or wildcards ({len(hosts)})",
                f"These script sources have no resource path or use wildcards: {', '.join(hosts[:10])}.",
                checks=["XC-CSP-006"], host=host, entries=[d for d, _ in broad[host]], ev_desc="Third-party script sources without path", excerpt=", ".join(hosts[:6]),
                severity=Severity.LOW, kind=FindingKind.HARDENING,
                impact="Trusting a whole domain extends trust to every resource on it, including user-controlled or compromised content.",
                recommendation="Trust the specific resource folder (e.g. https://host/path/) instead of the whole domain.",
                remediation="Edit Trusted Sites for Scripts in Experience Builder and use full folder URLs ending in '/'.",
                references=[refs.XC_CSP_LEVELS], category=Category.SECURITY_HEADERS, tags=["csp"],
            )
            self.obs("XC-CSP-006", CheckStatus.NOT_MET, f"{len(hosts)} third-party script source(s) trust a whole domain or use wildcards.", entries=[d for lst in broad.values() for d, _ in lst], rules=["POSTURE-CSP-006"], hosts=hosts[:20])
        elif fingerprints:
            self.obs("XC-CSP-006", CheckStatus.MET, "Third-party script sources, if any, are scoped to a path (Salesforce-owned domains excluded).", entries=self.docs)
        else:
            self.obs("XC-CSP-006", CheckStatus.NOT_OBSERVED, "No CSP observed.")

        # CSP-007 other fetch directives
        if other_weak:
            host = next(iter(other_weak))
            toks = sorted({t for lst in other_weak.values() for _, w in lst for t in w})
            self.finding(
                "POSTURE-CSP-007", f"{host}: non-script directives allow any origin ({', '.join(toks[:4])})",
                f"Directives other than script-src use '*' or http: sources: {', '.join(toks)}.",
                checks=["XC-CSP-007"], host=host, entries=[d for d, _ in other_weak[host]], ev_desc="Wide non-script CSP sources", excerpt=", ".join(toks[:6]),
                severity=Severity.LOW, kind=FindingKind.HARDENING,
                impact="Data can be sent to or loaded from any origin (exfiltration through connect-src/img-src, framing of foreign content, plain-HTTP content).",
                recommendation="Allow only the hosts needed for images, styles, fonts, connections and frames (Trusted URLs).", remediation="Replace wildcards with explicit hosts in Setup > Trusted URLs.",
                references=[refs.XC_CSP_LWS_LOCKER], category=Category.SECURITY_HEADERS, tags=["csp"],
            )
            self.obs("XC-CSP-007", CheckStatus.NOT_MET, f"Wide sources in non-script directives: {', '.join(toks[:6])}.", entries=[d for lst in other_weak.values() for d, _ in lst], rules=["POSTURE-CSP-007"])
        elif fingerprints:
            self.obs("XC-CSP-007", CheckStatus.MET, "No wildcard or http: source in img/style/font/connect/frame/media/object/form-action.", entries=self.docs)
        else:
            self.obs("XC-CSP-007", CheckStatus.NOT_OBSERVED, "No CSP observed.")

    # ------------------------------------------------------------------ third-party scripts (CSP-008, CSP-009)
    def scripts(self) -> None:
        third: dict[str, dict[str, Any]] = {}
        inline_count = 0
        any_body = False
        no_sri: list[tuple[str, HarEntry]] = []
        head_third: list[tuple[str, HarEntry]] = []

        def is_third(host: str) -> bool:
            return host.lower() not in self.first_party and not cspmod.is_salesforce_owned(host)

        for d in self.docs:
            if not d.response_body:
                continue
            any_body = True
            facts: HtmlFacts = scan_html(d.response_body)
            for s in facts.scripts:
                if s.inline:
                    inline_count += 1
                    continue
                h = _script_host(s.src or "", d.host)
                if not is_third(h):
                    continue
                rec = third.setdefault(h, {"count": 0, "html": True, "network": False, "sri": 0})
                rec["count"] += 1
                rec["sri"] += int(s.integrity)
                if not s.integrity:
                    no_sri.append((h, d))
                if s.in_head:
                    head_third.append((h, d))
        net_entries = [e for e in self.cap.entries if ("javascript" in e.response_mime or re.search(r"\.js(\?|$)", e.url)) and is_third(e.host)]
        for e in net_entries:
            rec = third.setdefault(e.host.lower(), {"count": 0, "html": False, "network": True, "sri": 0})
            rec["network"] = True
        self.res.facts["third_party_script_hosts"] = sorted(third)

        if not any_body and not net_entries:
            self.obs("XC-CSP-008", CheckStatus.NOT_OBSERVED, "The capture has neither HTML bodies nor script requests: scripts cannot be inventoried (export the HAR with response content).")
            self.obs("XC-CSP-009", CheckStatus.NOT_OBSERVED, "HTML bodies are not in the capture: head markup cannot be inspected.")
            return
        hosts = sorted(third)
        ents = net_entries[:6] + [d for _, d in no_sri[:3]]
        if no_sri:
            by_host = sorted({h for h, _ in no_sri})
            host0 = no_sri[0][1].host
            self.finding(
                "POSTURE-SCRIPT-001", f"{host0}: third-party scripts loaded without Subresource Integrity ({len(by_host)} host(s))",
                f"External scripts from {', '.join(by_host[:8])} are included without an integrity attribute.",
                checks=["XC-CSP-008"], host=host0, entries=[d for _, d in no_sri[:3]], ev_desc="Third-party <script src> without integrity", excerpt=", ".join(by_host[:6]),
                severity=Severity.LOW, kind=FindingKind.HARDENING,
                impact="If the third-party host is compromised, the modified script runs with the privileges of the site.",
                recommendation="Review every third-party script; pin versions with SRI where the vendor allows it, and remove what is not needed.",
                remediation="Add integrity/crossorigin attributes for static versioned scripts; for tag managers, restrict who can publish and trust only specific folders in CSP.",
                references=[refs.XC_LOCKER_CONFLICTS, refs.XC_CSP_LEVELS], category=Category.CLIENT_SIDE_TRUST,
                limitations=["Many analytics/tag-manager scripts cannot use SRI because they change; treat as a review list, not a defect list."], tags=["third-party-scripts"],
            )
        self.obs("XC-CSP-008", CheckStatus.INFO,
                 f"{len(hosts)} third-party script host(s): {', '.join(hosts[:8]) or 'none'}; {inline_count} inline script block(s) in captured HTML; {len(no_sri)} external third-party tag(s) without SRI.",
                 entries=ents, rules=["POSTURE-SCRIPT-001"] if no_sri else [], hosts=hosts[:30], inline_scripts=inline_count)
        if not any_body:
            self.obs("XC-CSP-009", CheckStatus.NOT_OBSERVED, "HTML bodies are not in the capture: head markup cannot be inspected.")
        elif head_third:
            hh = sorted({h for h, _ in head_third})
            self.obs("XC-CSP-009", CheckStatus.INFO, f"Third-party scripts in <head>: {', '.join(hh[:8])}. They run outside Locker's protection and need a manual review.", entries=[d for _, d in head_third[:6]], hosts=hh[:20])
        else:
            self.obs("XC-CSP-009", CheckStatus.INFO, "No third-party external script found in <head> of the captured documents (inline blocks may still be framework bootstrap code).", entries=self.docs[:6])

    # ------------------------------------------------------------------ clickjack
    def clickjack(self) -> None:
        ids = ["XC-CLICK-001", "XC-CLICK-002", "XC-CLICK-003", "XC-CLICK-004"]
        if not self.docs:
            self.no_docs(ids)
            return
        per_doc = [(d, *framing_of(d.response_headers)) for d in self.docs]
        absent = [d for d, lv, _ in per_doc if lv == "absent"]
        anyf = [d for d, lv, _ in per_doc if lv == "any"]
        self.res.facts["framing"] = {d.host: lv for d, lv, _ in per_doc}
        if absent:
            self.finding(
                "POSTURE-CLICK-001", f"{absent[0].host}: {len(absent)} page(s) without clickjack protection",
                "These HTML documents have neither CSP frame-ancestors nor X-Frame-Options, so any site can frame them.",
                checks=["XC-CLICK-001"], host=absent[0].host, entries=absent, ev_desc="No frame-ancestors / X-Frame-Options", excerpt=None,
                severity=Severity.MEDIUM, kind=FindingKind.INSECURE_CONFIG,
                impact="An attacker page can frame the site and trick users into clicking hidden controls (clickjacking).",
                recommendation="Set Clickjack Protection Level to 'Allow framing by the same origin only' (default) in Settings > Security & Privacy.",
                remediation="Re-enable the platform default and, for each page family (Builder / Visualforce), confirm the header is present.",
                references=[refs.XC_CLICKJACK], category=Category.SECURITY_HEADERS, tags=["clickjacking"],
                limitations=["Salesforce applies frame-ancestors only when it recognises browser support for it; capture with a current browser before concluding."],
            )
            self.obs("XC-CLICK-001", CheckStatus.NOT_MET, f"{len(absent)} of {len(per_doc)} document(s) have no clickjack protection.", entries=absent, rules=["POSTURE-CLICK-001"])
        else:
            self.obs("XC-CLICK-001", CheckStatus.MET, f"All {len(per_doc)} document(s) restrict framing.", entries=self.docs)
        if anyf:
            self.finding(
                "POSTURE-CLICK-002", f"{anyf[0].host}: framing allowed by any page",
                "frame-ancestors allows any origin ('*' or a bare scheme), the 'no protection' level.",
                checks=["XC-CLICK-002"], host=anyf[0].host, entries=anyf, ev_desc="frame-ancestors allows any origin", excerpt=None,
                severity=Severity.MEDIUM, kind=FindingKind.INSECURE_CONFIG,
                impact="Same as having no clickjack protection.", recommendation="Restrict framing to the same origin or to specific trusted domains.",
                remediation="Set the clickjack level to same-origin or list only the trusted domains.", references=[refs.XC_CLICKJACK], category=Category.SECURITY_HEADERS, tags=["clickjacking"],
            )
            self.obs("XC-CLICK-002", CheckStatus.NOT_MET, "Framing allowed by any origin (level: no protection).", entries=anyf, rules=["POSTURE-CLICK-002"], inferred=True)
        elif absent and len(absent) == len(per_doc):
            self.obs("XC-CLICK-002", CheckStatus.NOT_MET, "No framing restriction at all (see XC-CLICK-001).", entries=absent, inferred=True, rules=["POSTURE-CLICK-001"])
        else:
            levels = sorted({lv for _, lv, _ in per_doc})
            self.obs("XC-CLICK-002", CheckStatus.MET, f"Framing levels observed: {', '.join(levels)}.", entries=self.docs, inferred=True, levels=levels)
        # CLICK-003 list breadth
        lists = [(d, doms) for d, lv, doms in per_doc if lv == "list"]
        if lists:
            bad: list[str] = []
            for _d, doms in lists:
                bad += [t for t in doms if ("*" in t and not cspmod.is_salesforce_owned(t)) or t.lower().startswith("http://")]
            big = [d for d, _ in lists if len(d.response_headers.get("content-security-policy", "").encode()) > _CSP_HEADER_WARN_BYTES]
            if bad or big:
                host = lists[0][0].host
                self.finding(
                    "POSTURE-CLICK-003", f"{host}: framing allow-list is broad or the CSP header is very large",
                    "The frame-ancestors list contains wildcards/http: sources" + (" and the CSP header exceeds 12 KB" if big else "") + ".",
                    checks=["XC-CLICK-003"], host=host, entries=[d for d, _ in lists], ev_desc="frame-ancestors allow-list", excerpt=", ".join(sorted(set(bad))[:6]) or None,
                    severity=Severity.LOW, kind=FindingKind.HARDENING,
                    impact="Wildcard or plain-HTTP framers widen who can frame the site; very large headers can be truncated or rejected by intermediaries.",
                    recommendation="List only specific trusted HTTPS domains and keep the header under 12 KB.", remediation="Review Trusted Domains for Inline Framing in Experience Builder.",
                    references=[refs.XC_CLICKJACK], category=Category.SECURITY_HEADERS, tags=["clickjacking"],
                )
                self.obs("XC-CLICK-003", CheckStatus.NOT_MET, "Framing allow-list contains wildcards/http: sources or the header is oversized.", entries=[d for d, _ in lists], rules=["POSTURE-CLICK-003"])
            else:
                self.obs("XC-CLICK-003", CheckStatus.MET, f"Framing allow-list of {sum(len(x) for _, x in lists)} domain(s) without wildcard or http: sources.", entries=[d for d, _ in lists])
        else:
            self.obs("XC-CLICK-003", CheckStatus.NOT_APPLICABLE, "No external framing allow-list observed (levels: none/self/absent/any).")
        # CLICK-004 page families
        fam: dict[str, list[tuple[HarEntry, str]]] = defaultdict(list)
        for d, lv, _ in per_doc:
            family = "visualforce" if (d.path.startswith("/apex/") or "visualforce.com" in d.host or d.path.startswith("/servlet/")) else "builder"
            fam[family].append((d, lv))
        if len(fam) == 2:
            weakest = {k: min(v, key=lambda x: _FRAME_RANK[x[1]])[1] for k, v in fam.items()}
            unprotected = sorted(k for k, lv in weakest.items() if _FRAME_RANK[lv] <= _FRAME_RANK["any"])
            ents = [d for v in fam.values() for d, _ in v]
            if unprotected:
                self.obs("XC-CLICK-004", CheckStatus.NOT_MET, f"Page family without effective protection: {', '.join(unprotected)} (weakest level per family: {weakest}).", entries=ents, levels=weakest)
            else:
                self.obs("XC-CLICK-004", CheckStatus.MET, f"Both page families restrict framing (weakest level per family: {weakest}).", entries=ents, levels=weakest)
        else:
            self.obs("XC-CLICK-004", CheckStatus.NOT_OBSERVED, f"Only the '{next(iter(fam))}' page family appears in the capture; the other cannot be compared.")

    # ------------------------------------------------------------------ transport
    def transport(self) -> None:
        plain = [e for e in self.cap.entries if e.url.startswith("http://") and e.host.lower() not in _LOCAL_HOSTS]
        https_docs = [d for d in self.docs if d.url.startswith("https://")]
        missing = [d for d in https_docs if "strict-transport-security" not in d.response_headers]
        weak_age = []
        for d in https_docs:
            v = d.response_headers.get("strict-transport-security")
            if v:
                age, _ = _hsts(v)
                if age is None or age < _HSTS_MIN_AGE:
                    weak_age.append(d)
        problems: list[str] = []
        if plain:
            h = plain[0].host
            self.finding(
                "POSTURE-TLS-002", f"{h}: traffic over plain HTTP observed ({len(plain)} request(s))",
                "Requests were made over http:// to non-local hosts.",
                checks=["XC-ENC-001"], host=h, entries=plain, ev_desc="Request over plain HTTP", excerpt=None,
                severity=Severity.MEDIUM, kind=FindingKind.INSECURE_CONFIG,
                impact="Content loaded over HTTP can be read or modified in transit and can downgrade pages that are otherwise HTTPS (mixed content).",
                recommendation="Serve every resource over HTTPS; Salesforce requires HTTPS for third-party domains.", remediation="Replace http:// resource URLs and add HSTS.",
                references=[refs.XC_SESSION_SETTINGS], category=Category.CONFIGURATION, tags=["tls"],
                limitations=["The HAR may include requests that were redirected to HTTPS afterwards."],
            )
            problems.append(f"{len(plain)} plain-HTTP request(s)")
        if missing or weak_age:
            d0 = (missing or weak_age)[0]
            self.finding(
                "POSTURE-TLS-001", f"{d0.host}: HSTS missing or short on HTTPS documents",
                f"{len(missing)} document(s) lack Strict-Transport-Security and {len(weak_age)} use a max-age below one year.",
                checks=["XC-ENC-001"], host=d0.host, entries=missing + weak_age, ev_desc="Strict-Transport-Security", excerpt=d0.response_headers.get("strict-transport-security"),
                severity=Severity.LOW, kind=FindingKind.HARDENING,
                impact="Browsers can be tricked into a first plain-HTTP request (downgrade / SSL stripping).",
                recommendation="Send Strict-Transport-Security with max-age of at least one year (Salesforce upgrades HTTP to HTTPS via HSTS by default).", remediation="Enable HSTS at the platform or in the fronting CDN/WAF.",
                references=[refs.XC_SESSION_SETTINGS], category=Category.SECURITY_HEADERS, tags=["tls"],
                limitations=["The one-year threshold is a common practice, not a Salesforce documented value."],
            )
            problems.append("HSTS missing/short")
        if problems:
            self.obs("XC-ENC-001", CheckStatus.NOT_MET, "; ".join(problems) + ".", entries=plain + missing + weak_age, rules=["POSTURE-TLS-001" if (missing or weak_age) else "POSTURE-TLS-002"] + (["POSTURE-TLS-002"] if plain and (missing or weak_age) else []))
        elif https_docs:
            self.obs("XC-ENC-001", CheckStatus.MET, "HTTPS documents send HSTS (max-age >= 1 year) and no plain-HTTP traffic was observed.", entries=https_docs[:6])
        else:
            self.obs("XC-ENC-001", CheckStatus.NOT_OBSERVED, "No HTTPS first-party document in the capture to evaluate HSTS.")

    # ------------------------------------------------------------------ cookies
    def cookies(self) -> None:
        rows: list[tuple[HarEntry, Any]] = [(e, c) for e in self.cap.entries for c in e.set_cookies]
        if not rows:
            for cid in ("XC-COOKIE-001", "XC-COOKIE-002", "XC-COOKIE-003", "XC-COOKIE-004"):
                self.obs(cid, CheckStatus.NOT_OBSERVED, "No Set-Cookie header in the capture.")
            return
        sess = [(e, c) for e, c in rows if _SESSION_COOKIE.match(c.name)]
        if not sess:
            self.obs("XC-COOKIE-001", CheckStatus.NOT_OBSERVED, "No session cookie (e.g. sid) in the capture; expected for a guest capture. Authenticated captures are needed.")
        else:
            bad = [(e, c) for e, c in sess if (e.url.startswith("https://") and not c.secure) or not c.http_only]
            if bad:
                self.obs("XC-COOKIE-001", CheckStatus.NOT_MET, f"Session cookie(s) {sorted({c.name for _, c in bad})} lack Secure or HttpOnly.", entries=[e for e, _ in bad], rules=["RECON-COOKIE-001"])
            else:
                self.obs("XC-COOKIE-001", CheckStatus.MET, f"Session cookie(s) {sorted({c.name for _, c in sess})} are Secure and HttpOnly.", entries=[e for e, _ in sess])
        nosame = [(e, c) for e, c in rows if not c.same_site]
        nonesec = [(e, c) for e, c in rows if (c.same_site or "").lower() == "none" and not c.secure]
        if nosame:
            e0 = nosame[0][0]
            names = sorted({c.name for _, c in nosame})
            self.finding(
                "POSTURE-COOKIE-001", f"{e0.host}: {len(names)} cookie(s) set without a SameSite attribute",
                f"Cookies without SameSite: {', '.join(names[:10])}.",
                checks=["XC-COOKIE-002"], host=e0.host, entries=[e for e, _ in nosame], ev_desc="Set-Cookie without SameSite", excerpt=None,
                severity=Severity.INFO, kind=FindingKind.HARDENING,
                impact="Browsers apply their own default (Lax in current Chromium); older or other clients may send the cookie cross-site.",
                recommendation="Declare SameSite explicitly on cookies you control.", remediation="Set SameSite=Lax or Strict (None only with Secure).",
                references=[refs.XC_COOKIES, refs.OWASP_SESSION], category=Category.SESSION, tags=["cookies"],
                limitations=["Platform-managed cookies are not configurable by the site owner; review only custom cookies."],
            )
        if nosame or nonesec:
            self.obs("XC-COOKIE-002", CheckStatus.NOT_MET, f"{len({c.name for _, c in nosame})} cookie(s) without SameSite; {len(nonesec)} with SameSite=None but not Secure.",
                     entries=[e for e, _ in nosame + nonesec], rules=(["POSTURE-COOKIE-001"] if nosame else []) + (["RECON-COOKIE-001"] if nonesec else []), inferred=True)
        else:
            self.obs("XC-COOKIE-002", CheckStatus.MET, "Every cookie declares SameSite and SameSite=None is always Secure.", entries=[e for e, _ in rows][:6], inferred=True)
        # inventory
        names = {c.name for _, c in rows}
        documented = sorted(names & DOCUMENTED_PLATFORM_COOKIES)
        other = sorted(names - DOCUMENTED_PLATFORM_COOKIES)
        suspicious = sorted(n for n in other if _SUSPICIOUS_COOKIE.search(n) and not _SESSION_COOKIE.match(n))
        if suspicious:
            e0 = next(e for e, c in rows if c.name == suspicious[0])
            self.finding(
                "POSTURE-COOKIE-002", f"{e0.host}: cookie name(s) suggest sensitive content ({', '.join(suspicious[:4])})",
                f"Cookies whose names suggest tokens, identities or credentials: {', '.join(suspicious)}. Values are not stored; review what they carry.",
                checks=["XC-COOKIE-003"], host=e0.host, entries=[e for e, c in rows if c.name in suspicious], ev_desc="Cookie with a sensitive-sounding name", excerpt=None,
                severity=Severity.INFO, kind=FindingKind.HARDENING,
                impact="Sensitive data in cookies is readable by scripts (unless HttpOnly) and sent on every request.",
                recommendation="Keep tokens and personal data out of non-HttpOnly cookies; prefer server-side session state.", remediation="Review the cookie's producer and attributes.",
                references=[refs.XC_COOKIES], category=Category.SESSION, tags=["cookies"],
                limitations=["Name-based heuristic; the cookie may be harmless."],
            )
        self.obs("XC-COOKIE-003", CheckStatus.INFO,
                 f"{len(names)} cookie(s): {len(documented)} in the documented platform list ({', '.join(documented) or 'none'}), {len(other)} not in the excerpt we hold (custom, third-party or platform).",
                 entries=[e for e, _ in rows][:8], rules=["POSTURE-COOKIE-002"] if suspicious else [], documented=documented, other=other[:30])
        third = sorted({(e.host, c.name) for e, c in rows if e.host.lower() not in self.first_party and not cspmod.is_salesforce_owned(e.host)})
        consent = bool(names & _CONSENT_COOKIES)
        self.obs("XC-COOKIE-004", CheckStatus.INFO,
                 f"Consent cookies {'seen' if consent else 'not seen'}; {len(third)} cookie(s) set by third-party hosts" + (f": {', '.join(f'{c}@{h}' for h, c in third[:6])}" if third else "") + ". Whether they were set before consent is not decidable from a HAR without interaction history.",
                 entries=[e for e, _ in rows if e.host.lower() not in self.first_party][:6], inferred=True, consent_cookies=consent, third_party=[f"{c}@{h}" for h, c in third[:20]])

    # ------------------------------------------------------------------ authentication
    def authentication(self) -> None:
        logins: list[tuple[HarEntry, HtmlFacts]] = []
        for e in self.cap.entries:
            if e.response_mime == "text/html" and e.response_body:
                f = scan_html(e.response_body)
                if f.password_inputs:
                    logins.append((e, f))
        if not logins:
            self.obs("XC-AUTH-001", CheckStatus.NOT_OBSERVED, "No login form (password input) in the captured HTML; capture the login page to inventory sign-in options.")
        else:
            e, f = logins[0]
            hrefs = " ".join(f.link_hrefs).lower()
            texts = " ".join(f.link_texts).lower()
            opts = {
                "password_form": True,
                "self_registration_link": bool(re.search(r"selfregister|self-register", hrefs) or re.search(r"sign ?up|register|not a member", texts)),
                "forgot_password_link": bool(re.search(r"forgotpassword", hrefs) or "forgot" in texts),
                "sso_or_auth_provider_link": bool(re.search(r"/services/auth/(sso|oauth)|saml|/sso/", hrefs)),
            }
            self.obs("XC-AUTH-001", CheckStatus.INFO, "Login page options seen: " + ", ".join(k.replace("_", " ") for k, v in opts.items() if v) + ".", entries=[x for x, _ in logins[:4]], inferred=True, options=opts)
            insecure = [x for x, _ in logins if x.url.startswith("http://") and x.host.lower() not in _LOCAL_HOSTS]
            if insecure:
                self.finding(
                    "POSTURE-AUTH-001", f"{insecure[0].host}: login form served over plain HTTP",
                    "A page with a password field was delivered over http://.", checks=["XC-AUTH-002"], host=insecure[0].host, entries=insecure,
                    ev_desc="Password input on an http:// page", excerpt=None, severity=Severity.MEDIUM, kind=FindingKind.INSECURE_CONFIG,
                    impact="Credentials can be intercepted or the form replaced in transit.", recommendation="Serve login pages only over HTTPS.", remediation="Redirect HTTP to HTTPS and enable HSTS.",
                    references=[refs.XC_AUTH_OPTIONS], category=Category.SESSION, tags=["authentication"],
                )
        cred_urls = []
        for e in self.cap.entries:
            keys = {k.lower() for k in e.query}
            if keys & _PWD_KEYS:
                cred_urls.append(e)
        if cred_urls:
            self.finding(
                "POSTURE-AUTH-002", f"{cred_urls[0].host}: credentials sent in the URL query string",
                "A request carries a password-like parameter in the query string (value not stored).", checks=["XC-AUTH-002"], host=cred_urls[0].host, entries=cred_urls,
                ev_desc="Password-like parameter in URL", excerpt=None, severity=Severity.MEDIUM, kind=FindingKind.INSECURE_CONFIG,
                impact="URLs are stored in browser history, proxies and server logs and sent in Referer headers.", recommendation="Send credentials only in a POST body over HTTPS.",
                remediation="Remove credential parameters from GET URLs.", references=[refs.XC_AUTH_OPTIONS, refs.OWASP_SESSION], category=Category.SESSION, tags=["authentication"],
                state=ValidationState.DETECTED, limitations=["Parameter name heuristic; the value was not inspected."],
            )
        bad = bool(cred_urls) or any(x.url.startswith("http://") and x.host.lower() not in _LOCAL_HOSTS for x, _ in logins)
        posts = [e for e in self.cap.entries if e.method == "POST" and e.request_body and re.search(r"(?i)(^|&|\")(pw|password|passwd)(=|\")", e.request_body)]
        if bad:
            rules = (["POSTURE-AUTH-002"] if cred_urls else []) + (["POSTURE-AUTH-001"] if any(x.url.startswith("http://") and x.host.lower() not in _LOCAL_HOSTS for x, _ in logins) else [])
            self.obs("XC-AUTH-002", CheckStatus.NOT_MET, "Credentials in a URL or a login page over HTTP.", entries=cred_urls + [x for x, _ in logins], rules=rules, inferred=True)
        elif posts or logins:
            self.obs("XC-AUTH-002", CheckStatus.MET, "Login submission/page uses HTTPS and no credential parameter was seen in URLs.", entries=(posts + [x for x, _ in logins])[:6], inferred=True)
        else:
            self.obs("XC-AUTH-002", CheckStatus.NOT_OBSERVED, "No login page or submission in the capture.")
        idv = [e for e in self.cap.entries if re.search(r"/identity/verification|/_ui/identity/", e.path)]
        if idv:
            self.obs("XC-AUTH-003", CheckStatus.INFO, "An identity-verification step appears in the login flow (MFA/verification is in use for this identity). Path pattern is an observed one, not documented.", entries=idv[:4], inferred=True)
        else:
            self.obs("XC-AUTH-003", CheckStatus.NOT_OBSERVED, "No verification step in the capture. Absence does not prove MFA is off (the captured login may not have required it).")

    # ------------------------------------------------------------------ Apex / guest guidance
    def apex(self) -> None:
        calls = self.cap.apex_calls()
        by_idx = {e.index: e for e in self.cap.entries}
        if calls:
            names = sorted({c.qualified_name for c in calls})
            self.obs("XC-APEX-001", CheckStatus.INFO, f"{len(names)} Apex method(s) observed for identity '{self.identity}': {', '.join(names[:10])}{'...' if len(names) > 10 else ''}.",
                     entries=[by_idx[c.entry_index] for c in calls if c.entry_index in by_idx][:8], methods=names[:50])
        else:
            self.obs("XC-APEX-001", CheckStatus.NOT_OBSERVED, "No Apex call in the capture.")
        if self.identity == "authenticated":
            self.obs("XC-GUIDE-001", CheckStatus.NOT_APPLICABLE, "Guest-only check; this capture is declared as an authenticated identity.")
        elif self.identity == "unknown":
            self.obs("XC-GUIDE-001", CheckStatus.NOT_OBSERVED, "The capture's identity kind is not declared: say whether it belongs to a guest (actor.identity) to evaluate this check.")
        elif not calls:
            self.obs("XC-GUIDE-001", CheckStatus.NOT_OBSERVED, "Guest capture without Apex calls.")
        else:
            hits: list[tuple[Any, str, str]] = []
            for c in calls:
                for _, key, _sid, typ in find_sf_ids(c.params, "$"):
                    hits.append((c, key, typ))
            if hits:
                host = by_idx[hits[0][0].entry_index].host if hits[0][0].entry_index in by_idx else ""
                ents = [by_idx[c.entry_index] for c, _, _ in hits if c.entry_index in by_idx][:3]
                methods = sorted({c.qualified_name for c, _, _ in hits})
                self.finding(
                    "POSTURE-GUEST-001", f"Guest passes raw record Ids to Apex ({', '.join(methods[:3])})",
                    f"The guest-context call(s) {', '.join(methods)} send Salesforce record Ids as parameters ({', '.join(sorted({f'{k}:{t}' for _, k, t in hits})[:6])}).",
                    checks=["XC-GUIDE-001"], host=host, entries=ents, ev_desc="Raw record Id in a guest Apex call", excerpt=None,
                    severity=Severity.MEDIUM, kind=FindingKind.VULNERABILITY, state=ValidationState.POTENTIAL,
                    state_reason="Raw Ids observed in a guest call; whether other records can be read needs a controlled test",
                    impact="If the method returns or changes the record without further checks, a guest who guesses or obtains other Ids can read or modify records they should not (the documentation advises opaque tokens).",
                    recommendation="Replace raw Ids with encrypted/opaque tokens for guest flows and verify them server-side.", remediation="Issue a token (record Id + timestamps, encrypted) at creation and require it on later calls.",
                    references=[refs.XC_GUEST_GUIDELINES], category=Category.IDOR_BOLA, likelihood=Likelihood.UNKNOWN, tags=["guest"],
                    limitations=["Seen only in the captured calls; exploitability requires Phase 3 validation with synthetic data."],
                )
                self.obs("XC-GUIDE-001", CheckStatus.NOT_MET, f"Raw record Ids in guest call(s): {', '.join(methods[:5])}.", entries=ents, rules=["POSTURE-GUEST-001"], inferred=True)
            else:
                self.obs("XC-GUIDE-001", CheckStatus.MET, "No raw record Id among the parameters of the observed guest Apex calls (observed calls only).", inferred=True)

    def query_errors(self) -> None:
        hits: list[tuple[HarEntry, str]] = []
        for e in self.cap.entries:
            if e.kind not in (TrafficKind.AURA, TrafficKind.LWR_APEX, TrafficKind.APEX_REST, TrafficKind.REST) or not e.response_body:
                continue
            m = _QUERY_ERROR.search(e.response_body)
            if m:
                s = max(0, m.start() - 40)
                hits.append((e, e.response_body[s: m.end() + 80]))
        if hits:
            e0 = hits[0][0]
            self.finding(
                "POSTURE-ERR-001", f"{e0.host}: response reveals query construction errors ({len(hits)})",
                "Responses contain query-engine error text, which can indicate dynamic SOQL/SOSL built from user input.",
                checks=["XC-SOQLI-002"], host=e0.host, entries=[e for e, _ in hits], ev_desc="Query error text in response", excerpt=hits[0][1],
                severity=Severity.MEDIUM, kind=FindingKind.VULNERABILITY, state=ValidationState.POTENTIAL,
                state_reason="Query error surfaced to the client; injection itself is not demonstrated",
                impact="Query error details help an attacker shape injection payloads and may reveal object/field names.",
                recommendation="Catch exceptions server-side and return generic messages; use bind variables in dynamic queries.", remediation="Replace string-concatenated queries with bind variables or Database.queryWithBinds.",
                references=[refs.XC_SOQL_INJECTION, refs.OWASP_ERROR_HANDLING], category=Category.INJECTION, tags=["soql"],
                limitations=["An error message is a lead, not proof of injection."],
            )
            self.obs("XC-SOQLI-002", CheckStatus.NOT_MET, f"{len(hits)} response(s) expose query-engine error text.", entries=[e for e, _ in hits], rules=["POSTURE-ERR-001"], inferred=True)
        else:
            api = [e for e in self.cap.entries if e.kind in (TrafficKind.AURA, TrafficKind.LWR_APEX, TrafficKind.APEX_REST, TrafficKind.REST)]
            if api:
                self.obs("XC-SOQLI-002", CheckStatus.MET, f"No query error text in {len(api)} Salesforce API response(s) (only normal-use traffic was seen).", entries=api[:4], inferred=True)
            else:
                self.obs("XC-SOQLI-002", CheckStatus.NOT_OBSERVED, "No Salesforce API response in the capture.")


def analyze_posture(capture: HarCapture, identity: str = "unknown") -> PostureResult:
    p = _Posture(capture, identity)
    p.site_type()
    p.csp()
    p.scripts()
    p.clickjack()
    p.transport()
    p.cookies()
    p.authentication()
    p.apex()
    p.query_errors()
    p.res.observations.sort(key=lambda o: o.check_id)
    return p.res
