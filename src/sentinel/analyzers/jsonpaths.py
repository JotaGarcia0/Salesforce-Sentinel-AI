"""JSON traversal helpers producing stable JSONPath-like strings (``$.a[0].b``)."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

_INDEX = re.compile(r"\[\d+\]")


def child_path(parent: str, key: str | int) -> str:
    if isinstance(key, int):
        return f"{parent}[{key}]"
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
        return f"{parent}.{key}"
    return f"{parent}['{key}']"


def template_path(path: str) -> str:
    """``$.a[3].b`` -> ``$.a[*].b`` (used to group repeated records)."""
    return _INDEX.sub("[*]", path)


def iter_leaves(obj: Any, path: str = "$") -> Iterator[tuple[str, str, Any]]:
    """Yield (path, leaf_key, value) for every scalar leaf."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from iter_leaves(v, child_path(path, k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from iter_leaves(v, child_path(path, i))
    else:
        key = path.rsplit(".", 1)[-1]
        key = re.sub(r"\[.*?\]$", "", key)
        yield path, key, obj


@dataclass
class SObjectRecord:
    path: str
    type: str | None
    fields: dict[str, Any]  # direct fields (scalar and nested) excluding "attributes"


def iter_records(obj: Any, path: str = "$") -> Iterator[SObjectRecord]:
    """Yield every dict that looks like an sObject record (has ``attributes.type``) or a generic object."""
    if isinstance(obj, dict):
        attrs = obj.get("attributes")
        if isinstance(attrs, dict) and "type" in attrs:
            yield SObjectRecord(path, attrs.get("type"), {k: v for k, v in obj.items() if k != "attributes"})
        for k, v in obj.items():
            if isinstance(v, dict | list):
                yield from iter_records(v, child_path(path, k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from iter_records(v, child_path(path, i))


def get_by_path(obj: Any, path: str) -> Any:
    """Resolve a path produced by ``child_path``. Raises KeyError/IndexError if missing."""
    tokens = re.findall(r"\.([A-Za-z_][A-Za-z0-9_]*)|\[(\d+)\]|\['(.*?)'\]", path)
    cur = obj
    for name, idx, quoted in tokens:
        if name:
            cur = cur[name]
        elif idx:
            cur = cur[int(idx)]
        else:
            cur = cur[quoted]
    return cur
