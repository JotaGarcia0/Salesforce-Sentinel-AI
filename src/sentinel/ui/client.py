"""Thin HTTP client used by the Streamlit UI. The UI never imports the services: it talks to the API only."""

from __future__ import annotations

import os
from typing import Any

import httpx

DEFAULT_API_URL = "http://127.0.0.1:8000"


class ApiError(RuntimeError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def make_http_client() -> httpx.Client:
    """Factory kept separate so tests can swap in an in-process client."""
    return httpx.Client(base_url=os.environ.get("SENTINEL_API_URL", DEFAULT_API_URL), timeout=httpx.Timeout(900.0, connect=5.0))


class SentinelClient:
    def __init__(self, http: httpx.Client):
        self.http = http

    def _call(self, method: str, url: str, **kw: Any) -> Any:
        try:
            r = self.http.request(method, url, **kw)
        except httpx.HTTPError as exc:
            raise ApiError(0, f"API not reachable: {exc}. Start it with `sentinel-api` or `uvicorn sentinel.api.main:app`.") from exc
        if r.status_code >= 400:
            try:
                detail = r.json().get("detail", r.text)
            except ValueError:
                detail = r.text
            raise ApiError(r.status_code, str(detail))
        return r

    def _json(self, method: str, url: str, **kw: Any) -> Any:
        return self._call(method, url, **kw).json()

    # ---- audits
    def health(self) -> dict:
        return self._json("GET", "/health")

    def list_audits(self) -> list[dict]:
        return self._json("GET", "/audits")

    def create_audit(self, payload: dict) -> dict:
        return self._json("POST", "/audits", json=payload)

    def upload_har(self, audit_id: str, filename: str, content: bytes) -> dict:
        return self._json("POST", f"/audits/{audit_id}/har", files={"file": (filename, content)})

    def upload_source(self, audit_id: str, kind: str, filename: str, content: bytes) -> dict:
        return self._json("POST", f"/audits/{audit_id}/source", params={"kind": kind}, files={"file": (filename, content)})

    def upload_sitemap(self, audit_id: str, filename: str, content: bytes) -> dict:
        return self._json("POST", f"/audits/{audit_id}/sitemap", files={"file": (filename, content)})

    def crawl(self, audit_id: str, payload: dict) -> dict:
        """Anonymous (guest) exploration with a headless browser; can take as long as ``max_seconds``."""
        timeout = float(payload.get("max_seconds", 300)) + 180
        return self._json("POST", f"/audits/{audit_id}/crawl", json=payload, timeout=timeout)

    def run(self, audit_id: str) -> dict:
        return self._json("POST", f"/audits/{audit_id}/run")

    # ---- active validation (Phase 3)
    def get_audit(self, audit_id: str) -> dict:
        return self._json("GET", f"/audits/{audit_id}")

    def put_expectations(self, audit_id: str, body: dict) -> dict:
        return self._json("PUT", f"/audits/{audit_id}/expectations", json=body)

    def create_plan(self, audit_id: str) -> dict:
        return self._json("POST", f"/audits/{audit_id}/validation/plans")

    def plans(self, audit_id: str) -> list[dict]:
        return self._json("GET", f"/audits/{audit_id}/validation/plans")

    def approve_item(self, plan_id: str, item_id: str, payload: dict) -> dict:
        return self._json("POST", f"/validation/plans/{plan_id}/items/{item_id}/approve", json=payload)

    def reject_item(self, plan_id: str, item_id: str, payload: dict) -> dict:
        return self._json("POST", f"/validation/plans/{plan_id}/items/{item_id}/reject", json=payload)

    def run_plan(self, plan_id: str, run_by: str) -> dict:
        return self._json("POST", f"/validation/plans/{plan_id}/run", json={"run_by": run_by})

    def loaded_sessions(self) -> list[str]:
        return self._json("GET", "/validation/sessions")

    def clear_session(self, label: str) -> list[str]:
        return self._json("DELETE", f"/validation/sessions/{label}")

    def start_login(self, audit_id: str, payload: dict) -> dict:
        return self._json("POST", f"/audits/{audit_id}/validation/logins", json=payload)

    def logins(self, audit_id: str) -> list[dict]:
        return self._json("GET", f"/audits/{audit_id}/validation/logins")

    def finish_login(self, audit_id: str, label: str) -> dict:
        return self._json("POST", f"/audits/{audit_id}/validation/logins/{label}/finish", timeout=120)

    def cancel_login(self, audit_id: str, label: str) -> dict:
        return self._json("POST", f"/audits/{audit_id}/validation/logins/{label}/cancel", timeout=60)

    def report(self, audit_id: str) -> dict | None:
        try:
            return self._json("GET", f"/audits/{audit_id}/report")
        except ApiError as exc:
            if exc.status == 404:
                return None
            raise

    def sitemap(self, audit_id: str) -> dict | None:
        try:
            return self._json("GET", f"/audits/{audit_id}/sitemap")
        except ApiError as exc:
            if exc.status == 404:
                return None
            raise

    def decide_action(self, audit_id: str, payload: dict) -> dict:
        """Approve (runs it in a browser) or reject one pending write action of the site map."""
        return self._json("POST", f"/audits/{audit_id}/sitemap/actions/decide", json=payload, timeout=240.0)

    def transition(self, audit_id: str, finding_id: str, payload: dict) -> dict:
        return self._json("POST", f"/audits/{audit_id}/findings/{finding_id}/transition", json=payload)

    def export(self, audit_id: str, fmt: str) -> bytes:
        return self._call("GET", f"/audits/{audit_id}/export", params={"format": fmt}).content

    # ---- settings / knowledge
    def settings(self) -> dict:
        return self._json("GET", "/settings")

    def save_settings(self, payload: dict) -> dict:
        return self._json("PUT", "/settings", json=payload)

    def skills(self) -> list[dict]:
        return self._json("GET", "/skills")
