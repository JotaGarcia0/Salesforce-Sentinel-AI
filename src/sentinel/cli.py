"""Command line entry point.

  python -m sentinel.cli audit --har x.har --apex dir --lwc dir ...      analyse local artifacts (passive)
  python -m sentinel.cli crawl --start-url https://... --approved-by you  explore the site with a browser, then audit
  python -m sentinel.cli validate --audit-id AUD-... --approved-by you    active validation: you approve each request one by one
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from sentinel.core.config import get_settings
from sentinel.domain.enums import AuditMode
from sentinel.domain.models import ActorContext, AuditInputs, AuditScope
from sentinel.domain.sitemap import ActionCandidate
from sentinel.services.audit_service import AuditService


def _common() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(add_help=False)
    p.add_argument("--name", default="CLI audit")
    p.add_argument("--mode", choices=[m.value for m in AuditMode], default=AuditMode.COMBINED.value)
    p.add_argument("--har", action="append", default=[], help="HAR file (repeatable)")
    p.add_argument("--apex", action="append", default=[], help="Apex dir/file (repeatable)")
    p.add_argument("--lwc", action="append", default=[], help="LWC dir/file (repeatable)")
    p.add_argument("--account-id", action="append", default=[], help="Account Id(s) the captured user belongs to")
    p.add_argument("--foreign-marker", action="append", default=[], help="Id/name/email of synthetic ACCOUNT_B data")
    p.add_argument("--actor", default="USER_A")
    p.add_argument("--identity", choices=["unknown", "guest", "authenticated"], default="unknown", help="kind of identity the captured traffic belongs to")
    p.add_argument("--llm", action="store_true", help="consent: allow sending SANITISED data to the LLM provider for this audit")
    p.add_argument("--synthetic", action="store_true", help="declare the inputs synthetic/lab data (enables the full_lab data policy if configured)")
    p.add_argument("--out", default="out", help="output directory for report.json / report.pdf")
    return p


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="sentinel", description="Salesforce Sentinel AI")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("audit", parents=[_common()], help="run an audit on local artifacts (passive)")
    c = sub.add_parser("crawl", parents=[_common()], help="autonomously explore a site with a browser (needs human approval), then audit")
    c.add_argument("--start-url", required=True)
    c.add_argument("--approved-by", required=True, help="human who authorises active crawling of this target (recorded in the log)")
    c.add_argument("--allow-domain", action="append", default=[], help="in-scope host pattern (default: the start URL host)")
    c.add_argument("--login", action="store_true", help="open a browser window so YOU log in (MFA included); credentials never touch Sentinel")
    c.add_argument("--login-url", default=None)
    c.add_argument("--allow-write-actions", action="store_true", help="allow offering write/unknown UI actions for per-action approval")
    c.add_argument("--max-pages", type=int, default=40)
    c.add_argument("--max-depth", type=int, default=4)
    c.add_argument("--max-seconds", type=int, default=900)
    c.add_argument("--show-browser", action="store_true", help="run the exploration in a visible window")
    v = sub.add_parser("validate", help="active validation of an audited site: every request is approved by you, one by one")
    v.add_argument("--audit-id", required=True)
    v.add_argument("--approved-by", required=True, help="named human who approves and launches the run (recorded in the log)")
    v.add_argument("--login", action="append", default=[], metavar="LABEL=URL", help="log in as a synthetic identity (e.g. USER_A=https://site/login); session kept in memory only")
    v.add_argument("--expect-read", action="append", default=[], metavar="PERSONA=OBJ,OBJ", help="objects the persona (guest|authenticated) is MEANT to read; enables pass/fail instead of an inventory")
    v.add_argument("--expect-create", action="append", default=[], metavar="PERSONA=OBJ,OBJ", help="objects the persona is meant to be able to create")
    v.add_argument("--out", default="out")
    return ap


def _ask_item(item) -> bool:
    req = item.request
    print(f"\n[APPROVAL] {item.kind.value} test as {item.identity}: {item.title}\n  will send: {req.method} {req.url}\n  why: {item.hypothesis}")
    if item.kind.value == "WRITE":
        print("  WARNING: this request may change data. Use synthetic data only.")
    return input("  Approve and send exactly this request? [y/N] ").strip().lower() in ("y", "yes", "s", "si", "sí")


def _parse_expectations(specs: list[str], what: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for spec in specs:
        persona, _, names = spec.partition("=")
        if persona not in ("guest", "authenticated"):
            raise ValueError(f"--{what} expects guest=A,B or authenticated=A,B, got '{spec}'")
        out.setdefault(persona, []).extend(n.strip() for n in names.split(",") if n.strip())
    return out


def _review_and_run(svc: AuditService, plan, approved_by: str):
    for item in plan.items:
        if _ask_item(item):
            write_ack = item.kind.value == "WRITE" and input("  This changes data. Type 'yes' to acknowledge: ").strip() == "yes"
            try:
                svc.approve_item(plan.id, item.id, approved_by=approved_by, write_ack=write_ack)
            except ValueError as exc:
                print(f"  not approved: {exc}")
        else:
            svc.reject_item(plan.id, item.id, rejected_by=approved_by)
    plan = svc.run_plan(plan.id, run_by=approved_by)
    for item in plan.items:
        res = item.result.summary if item.result else (item.block_reason or "")
        print(f"  [{item.status.value:8}] {item.title}: {res}")
    print(f"{len(plan.new_finding_ids)} finding(s) raised by the validation engine in this plan")
    return plan


def _validate(svc: AuditService, args) -> int:
    try:
        read = _parse_expectations(getattr(args, "expect_read", []), "expect-read")
        create = _parse_expectations(getattr(args, "expect_create", []), "expect-create")
    except ValueError as exc:
        print(exc)
        return 2
    if read or create:
        svc.set_expectations(args.audit_id, read, create)
    for spec in args.login:  # log in first: the plan includes one enumeration per loaded identity
        label, _, url = spec.partition("=")
        if not url:
            print(f"--login expects LABEL=URL, got '{spec}'")
            return 2
        n = svc.capture_session(
            args.audit_id, label.strip(), url.strip(), approved_by=args.approved_by,
            login_waiter=lambda lb=label: input(f"\nLog in as {lb} in the browser window (MFA included), then press ENTER here... "),
        )
        print(f"{label}: {n} session cookie(s) kept in memory")
    plan = svc.create_plan(args.audit_id)
    for note in plan.notes:
        print(f"note: {note}")
    if not plan.items:
        print("The plan is empty: nothing to approve.")
        return 0
    while True:
        plan = _review_and_run(svc, plan, args.approved_by)
        if not plan.followup_plan_id:
            break
        plan = svc.store.get_plan(plan.followup_plan_id)
        print(f"\nFollow-up plan: {len(plan.items)} request(s) derived from the previous responses (each needs your approval).")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for fmt in ("json", "pdf"):
        data, _ = svc.export(args.audit_id, fmt)
        (out / f"report.{fmt}").write_bytes(data)
    return 0


def _ask_approval(action: ActionCandidate) -> bool:
    print(f"\n[APPROVAL] {action.kind.value} action on {action.page_url}\n  label: {action.label!r} ({action.tag}) - {action.reason}")
    return input("  Execute this action against the target? [y/N] ").strip().lower() in ("y", "yes", "s", "si", "sí")


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.cmd == "validate":
        return _validate(AuditService(), args)
    svc = AuditService()
    settings = get_settings()
    inputs = AuditInputs(
        har_files=[str(Path(p).resolve()) for p in args.har],
        apex_paths=[str(Path(p).resolve()) for p in args.apex],
        lwc_paths=[str(Path(p).resolve()) for p in args.lwc],
        actor=ActorContext(label=args.actor, identity=args.identity, account_ids=args.account_id, other_tenant_markers=args.foreign_marker),
    )
    scope = AuditScope(max_requests=settings.max_requests_per_audit)
    audit = svc.create_audit(args.name, AuditMode(args.mode), inputs, scope, llm_enabled=args.llm, data_is_synthetic=args.synthetic)

    if args.cmd == "crawl":
        sitemap = svc.crawl(
            audit.id,
            args.start_url,
            approved_by=args.approved_by,
            allowed_domains=args.allow_domain or None,
            allow_write_actions=args.allow_write_actions,
            login_waiter=(lambda: input("\nLog in in the browser window (MFA included), then press ENTER here to continue... ")) if args.login else None,
            approver=_ask_approval if args.allow_write_actions else None,
            login_url=args.login_url,
            headless=not args.show_browser,
            max_pages=args.max_pages,
            max_depth=args.max_depth,
            max_seconds=args.max_seconds,
        )
        s = sitemap.summary()
        print(f"site map: {s['pages']} pages, {s['components']} components, {s['apex_methods']} Apex methods, actions {s['actions']}")
        for note in sitemap.notes:
            print(f"  note: {note}")

    report = svc.run(audit.id)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for fmt in ("json", "pdf"):
        data, _ = svc.export(report.audit.id, fmt)
        (out / f"report.{fmt}").write_bytes(data)
    print(f"audit {report.audit.id}: {len(report.findings)} findings -> {out.resolve()}")
    for f in report.findings:
        print(f"  [{f.severity.value:8}] [{f.validation.state.value:19}] {f.rule_id:15} {f.title}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
