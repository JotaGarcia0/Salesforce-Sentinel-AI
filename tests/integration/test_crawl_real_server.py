"""The guest explorer through a REAL uvicorn process (not the in-process TestClient).

Playwright's sync API runs inside the API's worker thread: this is the case that depends on the platform's event-loop
policy (notably Windows), so it is exercised here against the local synthetic lab site only.
"""

import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

pytest.importorskip("playwright")
from tests.integration.lab_site import LabSite  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def server(tmp_path, browser_ok):
    (tmp_path / "runtime_settings.json").write_text(json.dumps({"allowed_domains": ["127.0.0.1"]}), encoding="utf-8")
    port = _free_port()
    env = {**os.environ, "SENTINEL_DATA_DIR": str(tmp_path), "SENTINEL_API_PORT": str(port)}
    proc = subprocess.Popen([sys.executable, "-m", "sentinel.api.server"], env=env, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    client = httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=300)
    try:
        for _ in range(60):
            try:
                client.get("/health").raise_for_status()
                break
            except httpx.HTTPError:
                time.sleep(1)
        else:
            pytest.fail("the API did not start")
        yield client
    finally:
        client.close()
        proc.kill()
        proc.wait(timeout=20)


def test_guest_exploration_works_inside_a_real_api_process(server):
    audit = server.post("/audits", json={"name": "live", "mode": "BLACK_BOX", "actor": {"label": "GUEST", "identity": "guest"}}).json()
    with LabSite() as site:
        r = server.post(f"/audits/{audit['id']}/crawl", json={"approved_by": "auditor@example.com", "start_url": site.base + "/", "max_pages": 6, "max_seconds": 60})
    assert r.status_code == 200, r.text
    assert r.json()["summary"]["pages"] >= 3
    run = server.post(f"/audits/{audit['id']}/run")
    assert run.status_code == 200 and run.json()["site_map"]["pages"]
