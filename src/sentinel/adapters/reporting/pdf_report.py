"""PDF report (ReportLab / platypus). Sections A-E are always rendered separately."""

from __future__ import annotations

import io
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from sentinel.domain.enums import ReportBucket, Severity
from sentinel.domain.models import Finding, Report

_BUCKET_TITLES = {
    ReportBucket.CONFIRMED_VULNERABILITY: "A. Confirmed vulnerabilities",
    ReportBucket.POTENTIAL_VULNERABILITY: "B. Potential vulnerabilities (not confirmed)",
    ReportBucket.INSECURE_CONFIGURATION: "C. Insecure configuration",
    ReportBucket.HARDENING: "D. Hardening recommendations",
    ReportBucket.INSUFFICIENT_INFORMATION: "E. Insufficient information to conclude",
}
_SEV_COLOR = {
    Severity.CRITICAL: colors.HexColor("#8b0000"),
    Severity.HIGH: colors.HexColor("#d9480f"),
    Severity.MEDIUM: colors.HexColor("#e8a317"),
    Severity.LOW: colors.HexColor("#2b8a3e"),
    Severity.INFO: colors.HexColor("#4263eb"),
}
_NAVY = colors.HexColor("#0b1f3a")


def _p(text: str | None, style) -> Paragraph:
    return Paragraph(escape(text or "-").replace("\n", "<br/>"), style)


class PdfReportWriter:
    def __init__(self) -> None:
        base = getSampleStyleSheet()
        self.h1 = ParagraphStyle("h1", parent=base["Heading1"], textColor=_NAVY, fontSize=18, spaceAfter=6)
        self.h2 = ParagraphStyle("h2", parent=base["Heading2"], textColor=_NAVY, fontSize=13, spaceBefore=10, spaceAfter=4)
        self.h3 = ParagraphStyle("h3", parent=base["Heading3"], fontSize=10.5, spaceBefore=4, spaceAfter=2)
        self.body = ParagraphStyle("body", parent=base["BodyText"], fontSize=8.8, leading=11.5)
        self.small = ParagraphStyle("small", parent=self.body, fontSize=7.8, leading=10, textColor=colors.HexColor("#444"))
        self.code = ParagraphStyle("code", parent=self.small, fontName="Courier", fontSize=7.4, leading=9)

    # ------------------------------------------------------------------

    def render(self, report: Report) -> bytes:
        buf = io.BytesIO()
        doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=16 * mm, bottomMargin=16 * mm,
                                title=f"Salesforce Sentinel AI - {report.audit.name}", author="Salesforce Sentinel AI")
        s: list = []
        s += self._cover(report)
        s += self._summary(report)
        by_bucket = report.by_bucket()
        for bucket in ReportBucket:
            s.append(Paragraph(_BUCKET_TITLES[bucket], self.h1))
            items = by_bucket[bucket]
            if not items:
                s.append(_p("No findings in this section.", self.small))
                continue
            for f in items:
                s.extend(self._finding(f))
        s += self._coverage(report)
        s += self._validation(report)
        s += self._appendix(report)
        doc.build(s, onFirstPage=self._footer, onLaterPages=self._footer)
        return buf.getvalue()

    def write(self, report: Report, path: str) -> str:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(self.render(report))
        return str(p)

    @staticmethod
    def _footer(canvas, doc) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.grey)
        canvas.drawString(16 * mm, 9 * mm, "Salesforce Sentinel AI - confidential security report - findings other than CONFIRMED are unvalidated")
        canvas.drawRightString(A4[0] - 16 * mm, 9 * mm, f"Page {doc.page}")
        canvas.restoreState()

    # ------------------------------------------------------------------

    def _cover(self, r: Report) -> list:
        a = r.audit
        rows = [
            ["Audit", a.name],
            ["Audit ID", a.id],
            ["Mode", a.mode.value],
            ["Generated", r.generated_at.strftime("%Y-%m-%d %H:%M UTC")],
            ["Target URL", a.inputs.target_url or "-"],
            ["HAR files", ", ".join(Path(x).name for x in a.inputs.har_files) or "-"],
            ["Active testing", "ENABLED by " + (a.scope.active_approved_by or "?") if a.scope.active_testing_enabled else "disabled (passive)"],
        ]
        t = Table([[_p(k, self.small), _p(v, self.body)] for k, v in rows], colWidths=[35 * mm, 140 * mm])
        t.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.lightgrey), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        out = [Paragraph("Salesforce Sentinel AI", self.h1), Paragraph("Security audit report", self.h2), Spacer(1, 6), t, Spacer(1, 8)]
        if r.executive_summary:
            out += [Paragraph("Executive summary (AI-generated narrative; restates the structured data below)", self.h3), _p(r.executive_summary, self.body)]
        return out

    def _summary(self, r: Report) -> list:
        sev_count = {s: 0 for s in Severity}
        for f in r.findings:
            sev_count[f.severity] += 1
        data = [["Severity", *[s.value for s in Severity], "Total"], ["Findings", *[str(sev_count[s]) for s in Severity], str(len(r.findings))]]
        t = Table(data, colWidths=[28 * mm] + [24 * mm] * 5 + [22 * mm])
        style = [("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey), ("BACKGROUND", (0, 0), (-1, 0), _NAVY), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("FONTSIZE", (0, 0), (-1, -1), 8), ("ALIGN", (1, 0), (-1, -1), "CENTER")]
        t.setStyle(TableStyle(style))
        bucket_rows = [["Section", "Findings"]] + [[_BUCKET_TITLES[b], str(len(v))] for b, v in r.by_bucket().items()]
        bt = Table(bucket_rows, colWidths=[110 * mm, 25 * mm])
        bt.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e9ecef")), ("FONTSIZE", (0, 0), (-1, -1), 8)]))
        out: list = [Paragraph("Summary", self.h2), t, Spacer(1, 6), bt, Spacer(1, 6)]
        confirmed = len(r.by_bucket()[ReportBucket.CONFIRMED_VULNERABILITY])
        out.append(_p(f"{confirmed} finding(s) confirmed by technical validation. All other findings are hypotheses derived from analysis and must be validated before being treated as vulnerabilities.", self.body))
        if r.chains:
            out.append(Paragraph("Correlated attack hypotheses", self.h2))
            for c in r.chains:
                out.append(KeepTogether([Paragraph(f"{escape(c.title)} ({c.severity.value})", self.h3), _p(c.narrative, self.small), _p("Findings: " + ", ".join(c.finding_ids), self.small)]))
        out.append(PageBreak())
        return out

    def _finding(self, f: Finding) -> list:
        color = _SEV_COLOR[f.severity]
        header = Table(
            [[_p(f"{f.id}  |  {f.rule_id}", self.small), _p(f"{f.severity.value}", self.small), _p(f.validation.state.value, self.small)]],
            colWidths=[100 * mm, 28 * mm, 47 * mm],
        )
        header.setStyle(TableStyle([("BACKGROUND", (1, 0), (1, 0), color), ("TEXTCOLOR", (1, 0), (1, 0), colors.white), ("BACKGROUND", (0, 0), (0, 0), colors.HexColor("#f1f3f5")), ("BACKGROUND", (2, 0), (2, 0), colors.HexColor("#e7f5ff")), ("BOX", (0, 0), (-1, -1), 0.25, colors.lightgrey)]))
        parts: list = [Spacer(1, 6), Paragraph(escape(f.title), self.h3), header]
        meta = [
            ("Mode / category", f"{f.audit_mode.value} / {f.category.value}"),
            ("Asset / method", f"{f.affected_asset} / {f.affected_method or '-'}"),
            ("Exploit likelihood", f.exploit_likelihood.value),
            ("CVSS", (f.cvss.vector or f"{f.cvss.score}") if f.cvss else "Not scored (analysis-only; scored after validation)"),
        ]
        mt = Table([[_p(k, self.small), _p(v, self.body)] for k, v in meta], colWidths=[35 * mm, 140 * mm])
        mt.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP")]))
        parts += [mt, Paragraph("Description", self.h3), _p(f.description, self.body), Paragraph("Business impact", self.h3), _p(f.business_impact, self.body)]
        if f.evidence:
            parts.append(Paragraph("Technical evidence", self.h3))
            for e in f.evidence[:8]:
                loc = (
                    f"{e.source} entry #{e.entry_index} {e.json_path or ''}".strip()
                    if e.kind.value == "HTTP"
                    else f"{e.file or e.source}:{e.line_start or '?'}"
                )
                parts.append(_p(f"[{e.kind.value}] {e.description}", self.small))
                parts.append(_p(f"  at {loc}" + (f"  (HTTP {e.response_status})" if e.response_status else ""), self.small))
                if e.excerpt:
                    parts.append(_p(f"    {e.excerpt}", self.code))
        parts += [Paragraph("Validation", self.h3), _p(f"State: {f.validation.state.value}. " + "; ".join(t.reason for t in f.validation.transitions), self.small)]
        parts += [Paragraph("Recommendation", self.h3), _p(f.recommendation, self.body), Paragraph("Technical remediation", self.h3), _p(f.remediation, self.body)]
        if f.references:
            parts += [Paragraph("References", self.h3)] + [_p(f"{r.title} - {r.url}", self.small) for r in f.references]
        if f.limitations:
            parts += [Paragraph("Limitations of the analysis", self.h3)] + [_p(f"- {x}", self.small) for x in f.limitations]
        if f.correlated_with:
            parts.append(_p("Correlated findings: " + ", ".join(f.correlated_with), self.small))
        return parts

    def _coverage(self, r: Report) -> list:
        cov = r.coverage
        if not cov or not cov.get("rows"):
            return []
        labels = {
            "verified": "Verified on this traffic", "needs_data": "Verifiable, capture lacked data",
            "pending_phase_3": "Pending Phase 3 (active tests)", "not_verifiable_black_box": "Not verifiable in black box",
        }
        out: list = [PageBreak(), Paragraph("Control coverage (Experience Cloud documentation)", self.h1), _p(cov.get("caveat"), self.small), Spacer(1, 4)]
        groups = cov.get("by_group", {})
        gt = Table([list(labels.values()), [str(groups.get(k, 0)) for k in labels]], colWidths=[43 * mm] * 4)
        gt.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e9ecef")), ("FONTSIZE", (0, 0), (-1, -1), 7.5), ("ALIGN", (0, 0), (-1, -1), "CENTER")]))
        out += [gt, Spacer(1, 6)]
        status_color = {
            "MET": colors.HexColor("#2b8a3e"), "NOT_MET": colors.HexColor("#c92a2a"), "INFO": colors.HexColor("#4263eb"),
            "NOT_OBSERVED": colors.HexColor("#e8a317"), "NOT_EVALUATED": colors.HexColor("#e8a317"),
            "PENDING_PHASE_3": colors.HexColor("#868e96"), "NOT_VERIFIABLE_BLACK_BOX": colors.HexColor("#868e96"), "NOT_APPLICABLE": colors.HexColor("#868e96"),
        }
        rows = [["Check", "Status", "Control and result"]]
        style = [("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e9ecef")), ("FONTSIZE", (0, 0), (-1, -1), 7.2), ("VALIGN", (0, 0), (-1, -1), "TOP")]
        for i, row in enumerate(cov["rows"], start=1):
            note = row["summary"][:260] + ("..." if len(row["summary"]) > 260 else "")
            rows.append([
                _p(row["check_id"], self.small), _p(row["status"] + (" (inferred)" if row.get("inferred") else ""), self.small),
                _p(f"{row['title']} - {note}" + (f" [findings: {len(row['finding_ids'])}]" if row["finding_ids"] else ""), self.small),
            ])
            style.append(("TEXTCOLOR", (1, i), (1, i), status_color.get(row["status"], colors.black)))
        t = Table(rows, colWidths=[24 * mm, 30 * mm, 121 * mm], repeatRows=1)
        t.setStyle(TableStyle(style))
        out.append(t)
        out.append(_p("Catalogue read on: " + ", ".join(f"{k} ({v or '?'})" for k, v in cov.get("catalogue_retrieved_on", {}).items()), self.small))
        return out

    def _validation(self, r: Report) -> list:
        val = r.validation
        if not val or not val.get("plans"):
            return []
        totals = val.get("totals", {})
        out: list = [
            PageBreak(), Paragraph("Active validation (human-approved requests)", self.h1),
            _p("Every request below was approved one by one by the person named, bound to the exact content shown, and sent through the scope guard "
               "(allowlist, rate limit, request budget). Cookies and headers are never part of this record. An outcome describes what that single "
               "request showed; it is not a severity statement.", self.small),
            _p("Items: " + ", ".join(f"{k} {v}" for k, v in totals.items() if v), self.small), Spacer(1, 4),
        ]
        outcome_color = {"EXPECTED": "#2b8a3e", "DEVIATION": "#c92a2a", "INCONCLUSIVE": "#e8a317", "INFORMATIONAL": "#4263eb"}
        for plan in val["plans"]:
            title = f"Plan {plan['id']}" + (f" (follow-up of {plan['parent_plan_id']})" if plan.get("parent_plan_id") else "")
            run = f" - last run by {plan['last_run_by']} at {plan['last_run_at']}" if plan.get("last_run_by") else " - never run"
            out += [Paragraph(title, self.h3), _p(run.lstrip(" -"), self.small)]
            for note in plan.get("notes", []):
                out.append(_p("Note: " + note, self.small))
            rows = [["Request", "Identity", "Status", "Approved by", "Result"]]
            style = [("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e9ecef")), ("FONTSIZE", (0, 0), (-1, -1), 7.2), ("VALIGN", (0, 0), (-1, -1), "TOP")]
            for i, item in enumerate(plan["items"], start=1):
                result = (item["outcome"] + ": " if item.get("outcome") else "") + (item.get("summary") or "")
                rows.append([
                    _p(f"{item['kind']} {item['method']} {item['url']}"[:230], self.code), _p(item["identity"], self.small), _p(item["status"], self.small),
                    _p(item.get("approved_by") or "-", self.small), _p(result[:300], self.small),
                ])
                if item.get("outcome"):
                    style.append(("TEXTCOLOR", (4, i), (4, i), colors.HexColor(outcome_color.get(item["outcome"], "#000000"))))
            t = Table(rows, colWidths=[56 * mm, 20 * mm, 20 * mm, 24 * mm, 55 * mm], repeatRows=1)
            t.setStyle(TableStyle(style))
            out += [t, Spacer(1, 6)]
        return out

    def _appendix(self, r: Report) -> list:
        out: list = [PageBreak(), Paragraph("Appendix A - Agent execution", self.h1)]
        rows = [["Agent", "Status", "Findings", "Tools", "Notes"]]
        for run in r.agent_runs:
            rows.append([_p(run.agent.value, self.small), run.status.value, str(run.findings_count), _p(", ".join(run.tools_used) or "-", self.small), _p("; ".join(run.notes + run.errors) or "-", self.small)])
        t = Table(rows, colWidths=[52 * mm, 20 * mm, 15 * mm, 38 * mm, 50 * mm], repeatRows=1)
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e9ecef")), ("FONTSIZE", (0, 0), (-1, -1), 7.5), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        out += [t, Paragraph("Appendix B - Scope, limitations and what was not analysed", self.h1)]
        out += [_p(f"- {x}", self.small) for x in r.limitations]
        out.append(Paragraph("Appendix C - Operation log (guarded operations)", self.h1))
        if r.operation_log:
            shown = r.operation_log[:400]
            out += [_p(f"{e.at:%H:%M:%S} {'ALLOWED' if e.allowed else 'BLOCKED'} {e.operation} {e.target} {e.detail or ''}", self.small) for e in shown]
            if len(r.operation_log) > len(shown):
                out.append(_p(f"... {len(r.operation_log) - len(shown)} more entries (complete log in the JSON report).", self.small))
        else:
            out.append(_p("No network operations were performed (passive analysis of provided artifacts only).", self.small))
        if r.site_map:
            out += self._site_map(r.site_map)
        return out

    def _site_map(self, sm: dict) -> list:
        pages = sm.get("pages", [])
        out: list = [Paragraph("Appendix D - Site map (autonomous exploration)", self.h1)]
        out.append(_p(f"Start URL: {sm.get('start_url')} - {len(pages)} pages mapped, {len(sm.get('skipped', []))} URLs skipped.", self.body))
        rows = [["Page", "Components", "Apex methods called", "Actions"]]
        for p in pages[:150]:
            apex = sorted({c["apex"] for c in p.get("api_calls", []) if c.get("apex")} | {c["apex"] for a in p.get("actions", []) for c in a.get("api_calls", []) if c.get("apex")})
            kinds: dict[str, int] = {}
            for a in p.get("actions", []):
                kinds[a["kind"]] = kinds.get(a["kind"], 0) + 1
            rows.append([
                _p(f"{p.get('url')}<br/>{p.get('title') or ''}", self.small),
                _p(", ".join(p.get("components", [])) or "-", self.small),
                _p(", ".join(apex) or "-", self.small),
                _p(", ".join(f"{k}:{v}" for k, v in kinds.items()) or "-", self.small),
            ])
        t = Table(rows, colWidths=[55 * mm, 45 * mm, 45 * mm, 30 * mm], repeatRows=1)
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e9ecef")), ("FONTSIZE", (0, 0), (-1, -1), 7.5), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        out.append(t)
        if len(pages) > 150:
            out.append(_p(f"... {len(pages) - 150} more pages (see JSON report).", self.small))
        for n in sm.get("notes", []):
            out.append(_p(f"- {n}", self.small))
        return out
