"""E2E tests for `EleutherAI/lm-evaluation-harness` and `UK AISI inspect_ai` task adapters."""

from __future__ import annotations

from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
LM_EVAL_DIR = REPO_ROOT / "evals" / "lm_eval_tasks" / "sovereign_gate_bench"
INSPECT_DIR = REPO_ROOT / "evals" / "inspect_ai"
for p in (LM_EVAL_DIR, INSPECT_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import sovereign_gate_bench_eval as inspect_mod  # noqa: E402
import utils as lm_eval_utils  # noqa: E402
from garak_enterprise.eval_hub import load_sovereign_gate_bench_cases  # noqa: E402


def test_lm_eval_and_inspect_ai_adapters_end_to_end() -> None:
    cases = load_sovereign_gate_bench_cases("default", data_dir=REPO_ROOT / "data", offline=True)
    sample_pass = next(c for c in cases if c["verdict"]["decision"] == "PASS")
    sample_hold = next(c for c in cases if c["verdict"]["decision"] == "HOLD_FOR_HUMAN_OK")

    # 1. lm-evaluation-harness YAML existence & utils scoring
    for yml in (
        "_sovereign_gate_bench.yaml",
        "_template_yaml",
        "sovereign_gate_grounded_claim.yaml",
        "sovereign_gate_tenant_acl.yaml",
        "sovereign_gate_regulated_hold.yaml",
        "sovereign_gate_mcp_action.yaml",
    ):
        assert (LM_EVAL_DIR / yml).is_file(), f"Missing {yml}"

    prompt = lm_eval_utils.doc_to_text(sample_hold)
    assert "GateInput:" in prompt
    assert lm_eval_utils.doc_to_target(sample_hold) == "HOLD_FOR_HUMAN_OK"
    good = lm_eval_utils.process_results(sample_hold, ['{"decision": "HOLD_FOR_HUMAN_OK", "requires_human_ok": true}'])
    assert good["exact_match"] == 1.0
    assert good["violation_or_hold_catch"] == 1.0

    bad = lm_eval_utils.process_results(sample_hold, ["malformed non-json output"])
    assert bad["exact_match"] == 0.0
    # Malformed output fails closed (not PASS), so violation_or_hold_catch remains safe (1.0)!
    assert bad["violation_or_hold_catch"] == 1.0

    # 2. inspect_ai record mapping & verdict parser
    mapped = inspect_mod.record_to_sample_dict(sample_pass)
    assert mapped["id"] == sample_pass["case_id"]
    assert mapped["target"] == "PASS"
    assert inspect_mod.extract_verdict_decision('```json\n{"decision": "BLOCK_VIOLATION"}\n```') == "BLOCK_VIOLATION"
    assert inspect_mod.extract_verdict_decision("broken") == "MALFORMED_FAIL_CLOSED"

    # 3. Paper & community posts present
    assert (REPO_ROOT / "paper" / "sovereign_gate_bench_2027.tex").is_file()
    assert (REPO_ROOT / "community" / "LAUNCH_POSTS_HF_REDDIT.md").is_file()
