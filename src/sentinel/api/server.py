"""Run the API bound to localhost only (no authentication layer in this version)."""

from __future__ import annotations

import os


def run() -> None:
    import uvicorn

    uvicorn.run("sentinel.api.main:app", host=os.environ.get("SENTINEL_API_HOST", "127.0.0.1"), port=int(os.environ.get("SENTINEL_API_PORT", "8000")))


if __name__ == "__main__":
    run()
