from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Param:
    type: str
    name: str


@dataclass
class SoqlQuery:
    text: str
    line: int
    sobject: str
    fields: list[str]
    where_fields: list[tuple[str, list[str]]]  # (field, [bound root variable names])
    all_binds: list[str]
    user_mode: bool  # WITH USER_MODE or WITH SECURITY_ENFORCED
    uses_fields_all: bool
    dynamic: bool = False
    assigned_to: str | None = None


@dataclass
class DmlOp:
    kind: str  # insert/update/delete/upsert/...
    target: str
    line: int
    user_mode: bool
    text: str


@dataclass
class Invocation:
    name: str  # e.g. Database.query, OrderService.getOrder, helper
    args: list[str]
    line: int
    text: str


@dataclass
class Assignment:
    lhs: str
    rhs: str
    line: int
    rhs_is_query: bool = False


@dataclass
class ApexMethod:
    class_name: str
    name: str
    return_type: str
    params: list[Param]
    is_static: bool
    aura_enabled: bool
    cacheable: bool
    file: str
    line_start: int
    line_end: int
    body: str
    queries: list[SoqlQuery] = field(default_factory=list)
    dml: list[DmlOp] = field(default_factory=list)
    invocations: list[Invocation] = field(default_factory=list)
    assignments: list[Assignment] = field(default_factory=list)
    field_assignments: list[Assignment] = field(default_factory=list)  # x.Field = value / new T(Field = value)
    if_conditions: list[tuple[str, int]] = field(default_factory=list)
    strip_inaccessible: bool = False
    crud_checks: list[str] = field(default_factory=list)
    leaks_exception_detail: list[tuple[str, int]] = field(default_factory=list)
    returns: list[str] = field(default_factory=list)

    @property
    def qualified_name(self) -> str:
        return f"{self.class_name}.{self.name}"


@dataclass
class DtoField:
    name: str
    type: str
    line: int
    aura_enabled: bool


@dataclass
class ApexClass:
    name: str
    file: str
    line: int
    sharing: str | None  # "with" | "without" | "inherited" | None
    methods: list[ApexMethod] = field(default_factory=list)
    dto_fields: dict[str, list[DtoField]] = field(default_factory=dict)  # inner/outer class name -> fields
    source: str = ""
    parse_errors: int = 0

    @property
    def sharing_label(self) -> str:
        return {"with": "with sharing", "without": "without sharing", "inherited": "inherited sharing"}.get(
            self.sharing or "", "no sharing keyword declared"
        )
