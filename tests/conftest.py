
import pytest

from sentinel.core.config import Settings


@pytest.fixture
def settings(tmp_path):
    return Settings(_env_file=None, data_dir=tmp_path / "data", llm_retry_base_seconds=1, llm_retry_max_seconds=30)


@pytest.fixture(scope="session")
def browser_ok():
    """Skip browser tests when Playwright/Chromium is not installed (python -m playwright install chromium)."""
    pytest.importorskip("playwright")
    from playwright.sync_api import sync_playwright

    try:
        with sync_playwright() as p:
            p.chromium.launch().close()
    except Exception as exc:
        pytest.skip(f"Chromium not available: {exc}")
