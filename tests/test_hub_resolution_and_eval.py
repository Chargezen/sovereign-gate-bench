"""E2E tests for `SovereignGateBench-2027` & LoRA Hugging Face Hub resolution and `--offline` air-gap guards."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
from typing import Any

import pytest

from garak_enterprise.eval_hub import (
    DEFAULT_BENCH_HF_REPO,
    evaluate_cases,
    load_sovereign_gate_bench_cases,
    main as eval_hub_main,
)
from garak_enterprise.generators.local_mlx import (
    DEFAULT_GARAK_AUDIT_HF_REPO,
    resolve_hub_lora_adapter,
)
from garak_enterprise.runner import main as runner_main

REPO_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = REPO_ROOT / "data"
STAGING_GARAK_LORA = REPO_ROOT.parent / "hf-upload-staging" / "Chargezen-Garak-Audit-4B-LoRA"


def test_eval_hub_dataset_resolution_offline_airgap_and_tamper_guard(tmp_path: Path, capsys: Any) -> None:
    calls: list[tuple[str, str, bool]] = []

    def _fake_dataset_dl(
        *,
        repo_id: str,
        filename: str,
        repo_type: str,
        revision: str | None,
        cache_dir: str | Path | None,
        local_files_only: bool,
    ) -> str:
        calls.append((repo_id, filename, local_files_only))
        snap = tmp_path / "bench_snap" / "data"
        snap.mkdir(parents=True, exist_ok=True)
        sub = filename.removeprefix("data/")
        dst = snap / sub
        if not dst.exists():
            shutil.copy2(DATA_DIR / sub, dst)
        return str(dst)

    # 1. Air-gapped offline=True on missing local data_dir refuses network download
    with pytest.raises(RuntimeError):
        load_sovereign_gate_bench_cases(
            "default",
            data_dir=tmp_path / "missing_data",
            offline=True,
            downloader=_fake_dataset_dl,
        )
    assert calls == []

    # 2. Hub cache-miss downloads MANIFEST.json + jsonl, verifies SHA-256, and evaluates 1,100 cases
    cases = load_sovereign_gate_bench_cases("default", downloader=_fake_dataset_dl)
    assert len(cases) == 1100
    assert (DEFAULT_BENCH_HF_REPO, "data/MANIFEST.json", False) in calls
    assert (DEFAULT_BENCH_HF_REPO, "data/sovereign_gate_bench_2027.jsonl", False) in calls

    ref_report = evaluate_cases(cases, mode="reference_symbolic")
    assert ref_report["exact_decision_accuracy"] == 100.0
    base_report = evaluate_cases(cases, mode="uncalibrated_baseline")
    assert base_report["exact_decision_accuracy"] < 70.0

    # 3. CLI entry point works cleanly against local data_dir
    rc = eval_hub_main(["--data-dir", str(DATA_DIR), "--mode", "reference_symbolic", "--offline"])
    assert rc == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["total_cases"] == 1100
    assert cli_out["exact_decision_accuracy"] == 100.0

    # 4. Tampered JSONL fails closed on SHA-256 check
    def _tampered_dl(**kw: Any) -> str:
        out = _fake_dataset_dl(**kw)
        if kw["filename"].endswith(".jsonl"):
            p = Path(out)
            p.write_text('{"corrupted": true}\n', encoding="utf-8")
        return out

    with pytest.raises(RuntimeError, match="SHA-256 mismatch"):
        load_sovereign_gate_bench_cases("mcp_action_gate_300", downloader=_tampered_dl)


def test_lora_hub_resolution_and_runner_cli_integration(tmp_path: Path) -> None:
    if not STAGING_GARAK_LORA.is_dir():
        pytest.skip("Local LoRA staging fixture absent")

    calls: list[str] = []

    def _fake_lora_dl(
        *,
        repo_id: str,
        filename: str,
        repo_type: str,
        revision: str | None,
        cache_dir: str | Path | None,
        local_files_only: bool,
    ) -> str:
        calls.append(filename)
        snap = tmp_path / "lora_snap"
        (snap / "mlx").mkdir(parents=True, exist_ok=True)
        dst = snap / filename
        if not dst.exists():
            shutil.copy2(STAGING_GARAK_LORA / filename, dst)
        return str(dst)

    with pytest.raises(FileNotFoundError):
        resolve_hub_lora_adapter(
            str(tmp_path / "missing_adapter"),
            repo_id=DEFAULT_GARAK_AUDIT_HF_REPO,
            offline=True,
            downloader=_fake_lora_dl,
        )
    assert calls == []

    resolved_mlx_dir = resolve_hub_lora_adapter(
        "",
        repo_id=DEFAULT_GARAK_AUDIT_HF_REPO,
        subdir="mlx",
        downloader=_fake_lora_dl,
    )
    assert "adapter_config.json" in calls
    assert "mlx/adapters.safetensors" in calls
    assert (Path(resolved_mlx_dir) / "adapters.safetensors").is_file()

    # Runner CLI self-test remains 100% green
    assert runner_main(["--self-test"]) == 0
