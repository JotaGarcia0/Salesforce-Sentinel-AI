"""SQLAlchemy persistence (SQLite now, PostgreSQL by changing SENTINEL_DATABASE_URL).

Rows keep a few indexed columns and the full normalised model as JSON, so schema evolution of the
domain models does not require a migration for every change.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from sentinel.domain.models import Audit, Finding, OperationLogEntry, Report
from sentinel.domain.validation import ValidationPlan


class Base(DeclarativeBase):
    pass


class AuditRow(Base):
    __tablename__ = "audits"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    mode: Mapped[str] = mapped_column(String(20))
    status: Mapped[str] = mapped_column(String(20))
    created_at: Mapped[datetime] = mapped_column(DateTime)
    payload: Mapped[str] = mapped_column(Text)  # Audit JSON


class ReportRow(Base):
    __tablename__ = "reports"
    audit_id: Mapped[str] = mapped_column(ForeignKey("audits.id"), primary_key=True)
    generated_at: Mapped[datetime] = mapped_column(DateTime)
    payload: Mapped[str] = mapped_column(Text)  # Report JSON


class FindingRow(Base):
    __tablename__ = "findings"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    audit_id: Mapped[str] = mapped_column(ForeignKey("audits.id"), index=True)
    rule_id: Mapped[str] = mapped_column(String(40), index=True)
    severity: Mapped[str] = mapped_column(String(10), index=True)
    state: Mapped[str] = mapped_column(String(24), index=True)
    bucket: Mapped[str] = mapped_column(String(2))
    category: Mapped[str] = mapped_column(String(40))
    method: Mapped[str | None] = mapped_column(String(200), nullable=True)
    payload: Mapped[str] = mapped_column(Text)


class OperationLogRow(Base):
    __tablename__ = "operation_log"
    pk: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    audit_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    at: Mapped[datetime] = mapped_column(DateTime)
    payload: Mapped[str] = mapped_column(Text)


class PlanRow(Base):
    __tablename__ = "validation_plans"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    audit_id: Mapped[str] = mapped_column(ForeignKey("audits.id"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime)
    payload: Mapped[str] = mapped_column(Text)  # ValidationPlan JSON (never contains credentials)


class Store:
    def __init__(self, url: str):
        connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
        self.engine = create_engine(url, connect_args=connect_args, future=True)
        Base.metadata.create_all(self.engine)
        self._session = sessionmaker(self.engine, expire_on_commit=False)

    def session(self) -> Session:
        return self._session()

    # ---- audits
    def save_audit(self, audit: Audit) -> None:
        with self.session() as s, s.begin():
            row = s.get(AuditRow, audit.id)
            payload = audit.model_dump_json()
            if row is None:
                s.add(AuditRow(id=audit.id, name=audit.name, mode=audit.mode.value, status=audit.status.value, created_at=audit.created_at.replace(tzinfo=None), payload=payload))
            else:
                row.status, row.payload, row.name = audit.status.value, payload, audit.name

    def get_audit(self, audit_id: str) -> Audit | None:
        with self.session() as s:
            row = s.get(AuditRow, audit_id)
            return Audit.model_validate_json(row.payload) if row else None

    def list_audits(self) -> list[Audit]:
        with self.session() as s:
            rows = s.scalars(select(AuditRow).order_by(AuditRow.created_at.desc())).all()
            return [Audit.model_validate_json(r.payload) for r in rows]

    # ---- reports / findings
    def save_report(self, report: Report) -> None:
        self.save_audit(report.audit)
        with self.session() as s, s.begin():
            for model in (ReportRow,):
                old = s.get(model, report.audit.id)
                if old:
                    s.delete(old)
            for row in s.scalars(select(FindingRow).where(FindingRow.audit_id == report.audit.id)).all():
                s.delete(row)
            for row in s.scalars(select(OperationLogRow).where(OperationLogRow.audit_id == report.audit.id)).all():
                s.delete(row)
            s.flush()
            s.add(ReportRow(audit_id=report.audit.id, generated_at=report.generated_at.replace(tzinfo=None), payload=report.model_dump_json()))
            for f in report.findings:
                s.add(
                    FindingRow(
                        id=f.id, audit_id=report.audit.id, rule_id=f.rule_id, severity=f.severity.value, state=f.validation.state.value,
                        bucket=f.bucket.value, category=f.category.value, method=f.affected_method, payload=f.model_dump_json(),
                    )
                )
            for e in report.operation_log:
                s.add(OperationLogRow(audit_id=report.audit.id, at=e.at.replace(tzinfo=None), payload=e.model_dump_json()))

    def get_report(self, audit_id: str) -> Report | None:
        with self.session() as s:
            row = s.get(ReportRow, audit_id)
            return Report.model_validate_json(row.payload) if row else None

    def list_findings(self, audit_id: str | None = None) -> list[Finding]:
        with self.session() as s:
            q = select(FindingRow)
            if audit_id:
                q = q.where(FindingRow.audit_id == audit_id)
            return [Finding.model_validate_json(r.payload) for r in s.scalars(q).all()]

    def operation_log(self, audit_id: str) -> list[OperationLogEntry]:
        with self.session() as s:
            rows = s.scalars(select(OperationLogRow).where(OperationLogRow.audit_id == audit_id).order_by(OperationLogRow.pk)).all()
            return [OperationLogEntry.model_validate_json(r.payload) for r in rows]

    # ---- validation plans
    def save_plan(self, plan: ValidationPlan) -> None:
        with self.session() as s, s.begin():
            row = s.get(PlanRow, plan.id)
            if row is None:
                s.add(PlanRow(id=plan.id, audit_id=plan.audit_id, created_at=plan.created_at.replace(tzinfo=None), payload=plan.model_dump_json()))
            else:
                row.payload = plan.model_dump_json()

    def get_plan(self, plan_id: str) -> ValidationPlan | None:
        with self.session() as s:
            row = s.get(PlanRow, plan_id)
            return ValidationPlan.model_validate_json(row.payload) if row else None

    def list_plans(self, audit_id: str) -> list[ValidationPlan]:
        with self.session() as s:
            rows = s.scalars(select(PlanRow).where(PlanRow.audit_id == audit_id).order_by(PlanRow.created_at)).all()
            return [ValidationPlan.model_validate_json(r.payload) for r in rows]
