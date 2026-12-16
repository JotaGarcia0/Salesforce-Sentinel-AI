"""Search across a HAR capture: object, field, method, record id, sensitive pattern, keyword, data type."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from sentinel.analyzers.har.models import HarCapture
from sentinel.analyzers.jsonpaths import iter_leaves, iter_records
from sentinel.analyzers.sensitivity import find_sf_ids, scan_json
from sentinel.core.redaction import mask_value


@dataclass
class SearchHit:
    entry_index: int
    where: str  # "request" | "response"
    json_path: str | None
    kind: str  # object | field | method | record_id | sensitive | keyword | type
    match: str
    masked_value: str | None = None


class HarSearch:
    def __init__(self, capture: HarCapture):
        self.capture = capture

    def by_object(self, name: str) -> list[SearchHit]:
        hits = []
        for e in self.capture.entries:
            if e.response_json is None:
                continue
            for rec in iter_records(e.response_json):
                if rec.type and rec.type.lower() == name.lower():
                    hits.append(SearchHit(e.index, "response", rec.path, "object", rec.type))
        return hits

    def by_field(self, name: str) -> list[SearchHit]:
        hits = []
        lname = name.lower()
        for e in self.capture.entries:
            if e.response_json is None:
                continue
            for path, key, value in iter_leaves(e.response_json):
                if key.lower() == lname:
                    hits.append(SearchHit(e.index, "response", path, "field", key, mask_value(value)))
        return hits

    def by_method(self, name: str) -> list[SearchHit]:
        needle = name.lower()
        hits = []
        for e in self.capture.entries:
            for c in e.apex_calls:
                if needle in c.qualified_name.lower():
                    hits.append(SearchHit(e.index, "request", None, "method", c.qualified_name))
        return hits

    def by_record_id(self, record_id: str) -> list[SearchHit]:
        hits = []
        for e in self.capture.entries:
            if record_id in e.request_body or record_id in e.url:
                hits.append(SearchHit(e.index, "request", None, "record_id", record_id))
            if e.response_json is not None:
                for path, _key, rid, _t in find_sf_ids(e.response_json):
                    if rid == record_id or rid[:15] == record_id[:15]:
                        hits.append(SearchHit(e.index, "response", path, "record_id", rid))
            elif record_id in e.response_body:
                hits.append(SearchHit(e.index, "response", None, "record_id", record_id))
        return hits

    def sensitive(self) -> list[SearchHit]:
        hits = []
        for e in self.capture.entries:
            if e.response_json is None:
                continue
            for h in scan_json(e.response_json):
                hits.append(SearchHit(e.index, "response", h.path, "sensitive", f"{h.sclass.value}: {h.rule}", h.masked))
        return hits

    def keyword(self, word: str) -> list[SearchHit]:
        pat = re.compile(re.escape(word), re.I)
        hits = []
        for e in self.capture.entries:
            if pat.search(e.request_body) or pat.search(e.url):
                hits.append(SearchHit(e.index, "request", None, "keyword", word))
            if pat.search(e.response_body):
                hits.append(SearchHit(e.index, "response", None, "keyword", word))
        return hits

    def by_type(self, py_type: str) -> list[SearchHit]:
        """py_type: string | number | boolean | null | object | array - leaves of that JSON type."""
        mapping: dict[str, Any] = {"string": str, "number": (int, float), "boolean": bool}
        hits = []
        for e in self.capture.entries:
            if e.response_json is None:
                continue
            for path, key, value in iter_leaves(e.response_json):
                if py_type == "null" and value is None:
                    hits.append(SearchHit(e.index, "response", path, "type", key))
                elif py_type in mapping and isinstance(value, mapping[py_type]) and value is not None:
                    if py_type == "number" and isinstance(value, bool):
                        continue
                    hits.append(SearchHit(e.index, "response", path, "type", key, mask_value(value)))
        return hits
