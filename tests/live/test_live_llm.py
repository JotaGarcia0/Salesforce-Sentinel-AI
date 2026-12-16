"""OPT-IN smoke test against the real Anthropic API. It costs money (capped below) and is skipped by default.

    $env:SENTINEL_LIVE_LLM_TESTS = "1"; $env:SENTINEL_ANTHROPIC_API_KEY = "<key>"
    $env:SENTINEL_LLM_MODEL = "<a model id you have access to>"      # the default id is NOT verified
    .venv\\Scripts\\python.exe -m pytest tests/live -m live_llm -s

It uses ONLY the synthetic lab fixtures. It asserts the safety invariants (they must hold for any model) and prints the
LLM-vs-rules comparison; it deliberately does not assert that the model finds a specific issue (models vary).
"""

import os
from pathlib import Path

import pytest

from sentinel.core.config import Settings
from sentinel.domain.enums import AuditMode
from sentinel.evaluation import compare, load_ground_truth, to_markdown
from sentinel.services.audit_service import AuditService
from tests.integration.test_llm_agents import inputs

pytestmark = pytest.mark.live_llm
FIX = Path(__file__).resolve().parents[2] / "fixtures"


@pytest.fixture
def live_settings(tmp_path):
    if os.environ.get("SENTINEL_LIVE_LLM_TESTS") != "1":
        pytest.skip("live LLM tests are opt-in: set SENTINEL_LIVE_LLM_TESTS=1")
    s = Settings(data_dir=tmp_path / "data", budget_max_usd=1.5, budget_max_tokens=400_000)
    if not s.llm_configured:
        pytest.skip("SENTINEL_ANTHROPIC_API_KEY is not set")
    return s


def test_live_audit_respects_every_safety_invariant(live_settings):
    report = AuditService(live_settings).run_new("live", AuditMode.COMBINED, inputs(), llm_enabled=True, data_is_synthetic=True)
    usage = report.llm_usage
    print("\nLLM usage:", {k: usage[k] for k in ("calls", "total_tokens", "total_usd", "unpriced_calls")})
    print(to_markdown(compare(report.findings, load_ground_truth(FIX / "lab_org" / "expected.json"))))

    assert usage["calls"] > 0 and any(c.status == "ok" for c in report.llm_calls), "the LLM was never reached: check key/model id"
    assert usage["total_tokens"] <= live_settings.budget_max_tokens * 1.2  # one call may overshoot the pre-check
    assert not any(f.validation.state.value == "CONFIRMED" for f in report.findings)
    ai = [f for f in report.findings if "ai-reasoned" in f.tags]
    assert ai, "no AI-reasoned findings: see the agent run notes"
    assert all(f.evidence for f in ai)
    # nothing sensitive was stored in the call log (it holds metadata only)
    assert all(not hasattr(c, "prompt") for c in report.llm_calls)
    # negative control must not be flagged for authorization problems
    assert not [f for f in ai if (f.affected_method or "").startswith("SecureOrderController") and f.category.value in {"IDOR_BOLA", "BROKEN_ACCESS_CONTROL"}]
