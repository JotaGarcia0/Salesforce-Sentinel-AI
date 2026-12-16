"""Read-only UI API requests for LWR sites (Phase 3b).

Documented by Salesforce (User Interface API Developer Guide):
  GET /ui-api/object-info/                         directory of objects the context user can access
  GET /ui-api/object-info/batch/{objectApiNames}   metadata of several objects (object-level createable/updateable/deletable flags)

NOT documented by Salesforce (observed behaviour published by third parties, to be confirmed against each site):
  the LWR site prefix ``{site}/webruntime/api/services/data/{version}`` and the ``asGuest=true`` / ``htmlEncode=false`` query parameters.
Aura sites reach the same data through the internal Aura protocol, which is not implemented here.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

DEFAULT_VERSION = "v60.0"  # used only when the capture shows no /services/data/vNN.N path; stated in the plan notes
BATCH_SIZE = 50  # objects per batch request (keeps the URL short; the documented limit is 2,000)
MAX_OBJECTS = 300  # per persona; the plan says when the inventory was cut
_OBJECT_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,79}$")


def safe_object_names(names: list[str]) -> list[str]:
    """Object names come from a server response: only plain API names may become part of a later URL."""
    return sorted({n for n in names if isinstance(n, str) and _OBJECT_NAME.match(n)})


@dataclass(frozen=True)
class LwrEndpoint:
    base: str  # https://host/<site prefix>, no trailing slash
    version: str = DEFAULT_VERSION

    @classmethod
    def from_params(cls, params: dict[str, Any]) -> LwrEndpoint:
        ep = params["endpoint"]
        return cls(ep["base"], ep["version"])

    def as_params(self) -> dict[str, str]:
        return {"base": self.base, "version": self.version}

    @property
    def root(self) -> str:
        return f"{self.base}/webruntime/api/services/data/{self.version}/ui-api"

    @staticmethod
    def _query(persona: str) -> str:
        return "language=en-US&asGuest=true&htmlEncode=false" if persona == "guest" else "language=en-US&htmlEncode=false"

    def directory_url(self, persona: str) -> str:
        return f"{self.root}/object-info/?{self._query(persona)}"

    def batch_url(self, objects: list[str], persona: str) -> str:
        return f"{self.root}/object-info/batch/{','.join(objects)}?{self._query(persona)}"


def endpoint_from_capture(entries: list[Any]) -> tuple[LwrEndpoint | None, bool]:
    """Find the LWR runtime in the captured traffic: (endpoint, version_was_observed). ``entries`` are HarEntry objects."""
    version = None
    for e in entries:
        m = re.search(r"/services/data/(v\d+\.\d)/", e.path)
        if m:
            version = m.group(1)
            break
    for e in entries:
        idx = e.path.find("/webruntime/")
        if idx >= 0 and e.host:
            scheme = urlsplit(e.url).scheme or "https"
            return LwrEndpoint(f"{scheme}://{e.host}{e.path[:idx]}", version or DEFAULT_VERSION), version is not None
    return None, False


def chunks(items: list[str], size: int = BATCH_SIZE) -> list[list[str]]:
    return [items[i:i + size] for i in range(0, len(items), size)]
