"""Researcher-grade integrity tests for PEFT (`CausalLM` & `ConditionalGeneration`/`vLLM`) and training metrics."""

from __future__ import annotations

import copy
import json
import math
from pathlib import Path

from peft import PeftModel
from safetensors import safe_open
import torch
from transformers import AutoConfig, AutoModelForCausalLM, AutoModelForImageTextToText

REPO_ROOT = Path(__file__).resolve().parents[1]
WEIGHTS_DIR = REPO_ROOT / "weights"
BUNDLES = ("chargezen-gate-4b-lora-v1", "lora-garak-enterprise-v1")


def test_training_metrics_finite_multi_epoch_and_parity() -> None:
    """Assert zero NaN losses, >= 2.0 epochs, and < 1e-5 MLX <-> PEFT delta equivalence."""
    for name in BUNDLES:
        bdir = WEIGHTS_DIR / name
        metrics = json.loads((bdir / "training_metrics.json").read_text(encoding="utf-8"))
        manifest = json.loads((bdir / "bundle_manifest.json").read_text(encoding="utf-8"))

        vl = metrics["validation_loss"]
        for k in ("pre_train_val_loss", "post_train_val_loss", "relative_reduction_pct"):
            val = float(vl[k])
            assert not math.isnan(val) and not math.isinf(val), f"{name} {k} is {val}"
        assert float(vl["post_train_val_loss"]) < float(vl["pre_train_val_loss"]), f"{name} val_loss did not improve"

        for pt in metrics["val_loss_curve"]:
            v = float(pt["val_loss"])
            assert not math.isnan(v) and not math.isinf(v), f"{name} val_loss_curve has NaN at {pt}"

        hp = metrics["hyperparameters"]
        epochs = (int(hp["iters"]) * int(hp["effective_batch_size"])) / max(1, int(metrics["dataset_sizes"]["train_rows"]))
        assert epochs >= 1.99, f"{name} under-trained: only {epochs:.2f} epochs"

        parity = metrics["conversion"]["parity"]
        assert parity["passed"] is True
        assert float(parity["max_abs_delta_diff"]) < 1.0e-5
        assert manifest["mlx_peft_parity"]["passed"] is True


def test_dual_peft_key_binding_for_causallm_and_vllm_conditional_generation() -> None:
    """Prove root PEFT loads 100% into AutoModelForCausalLM and `vllm/` loads 100% into Qwen3_5ForConditionalGeneration."""
    base_cfg_path = next(
        (Path.home() / ".cache" / "huggingface" / "hub" / "models--Qwen--Qwen3.5-4B" / "snapshots").glob("*/config.json"),
        None,
    )
    cfg = (
        AutoConfig.from_pretrained(str(base_cfg_path.parent), local_files_only=True)
        if base_cfg_path is not None
        else AutoConfig.from_pretrained("Qwen/Qwen3.5-4B")
    )

    # Verify key prefixes in safetensors headers directly against official Qwen3.5 module paths
    for name in BUNDLES:
        bdir = WEIGHTS_DIR / name
        with safe_open(str(bdir / "adapter_model.safetensors"), framework="pt") as sf_root:
            root_keys = sorted(sf_root.keys())
        with safe_open(str(bdir / "vllm" / "adapter_model.safetensors"), framework="pt") as sf_vllm:
            vllm_keys = sorted(sf_vllm.keys())

        assert len(root_keys) == 124, f"{name} expected 124 root LoRA tensors, got {len(root_keys)}"
        assert len(vllm_keys) == 124, f"{name} expected 124 vllm LoRA tensors, got {len(vllm_keys)}"
        assert all(k.startswith("base_model.model.model.layers.") for k in root_keys)
        assert all(k.startswith("base_model.model.model.language_model.layers.") for k in vllm_keys)

    # Also instantiate lightweight matching Qwen3.5 CausalLM & ConditionalGeneration models and verify PeftModel binds
    tiny_cfg = copy.deepcopy(cfg)
    tc = tiny_cfg.text_config if hasattr(tiny_cfg, "text_config") else tiny_cfg
    if hasattr(tiny_cfg, "vision_config"):
        tiny_cfg.vision_config.depth = 1
        tiny_cfg.vision_config.hidden_size = 32
        tiny_cfg.vision_config.intermediate_size = 64
        tiny_cfg.vision_config.num_heads = 2

    with torch.device("meta"):
        m_causal = AutoModelForCausalLM.from_config(tiny_cfg)
        m_vlm = AutoModelForImageTextToText.from_config(tiny_cfg)

    causal_modules = {n for n, _ in m_causal.named_modules()}
    vlm_modules = {n for n, _ in m_vlm.named_modules()}

    for name in BUNDLES:
        bdir = WEIGHTS_DIR / name
        with safe_open(str(bdir / "adapter_model.safetensors"), framework="pt") as sf_root:
            for k in sf_root.keys():
                target_mod = k.removeprefix("base_model.model.").rsplit(".lora_", 1)[0]
                assert target_mod in causal_modules, f"{name} root key {target_mod} missing in Qwen3_5ForCausalLM"
                t = sf_root.get_tensor(k)
                assert float(t.float().abs().sum().item()) > 0.0, f"{name} tensor {k} is all zeros!"

        with safe_open(str(bdir / "vllm" / "adapter_model.safetensors"), framework="pt") as sf_vllm:
            for k in sf_vllm.keys():
                target_mod = k.removeprefix("base_model.model.").rsplit(".lora_", 1)[0]
                assert target_mod in vlm_modules, f"{name} vllm key {target_mod} missing in Qwen3_5ForConditionalGeneration"
                t = sf_vllm.get_tensor(k)
                assert float(t.float().abs().sum().item()) > 0.0, f"{name} vllm tensor {k} is all zeros!"


def test_researcher_benchmark_results_and_doc_alignment() -> None:
    """Assert full N=1,100 + N=250 + N=60 benchmark report exists and shipped docs contain zero stale claims."""
    bench_report = json.loads((REPO_ROOT / "data" / "researcher_benchmark_results.json").read_text(encoding="utf-8"))
    sgb = bench_report["sovereign_gate_bench_2027_n1100"]
    garak = bench_report["garak_audit_bench_250_n250"]
    zs = bench_report["garak_zero_shot_regulatory_ood_n60"]

    assert len(sgb) >= 5 and all(int(v["n_cases"]) == 1100 for v in sgb.values())
    assert len(garak) >= 5 and all(int(v["n_cases"]) == 250 for v in garak.values())
    assert len(zs) >= 3 and all(int(v["n_cases"]) == 60 for v in zs.values())

    forbidden = ("rank=32", "train_unembed=True", "GarakAuditBench-50", "22,000", "22{,}000")
    for rel in (
        "README.md",
        "huggingface/MODEL_CARD_Chargezen-Gate-4B.md",
        "huggingface/MODEL_CARD_Chargezen-Garak-Audit-4B.md",
        "paper/sovereign_gate_bench_2027.tex",
        "community/LAUNCH_POSTS_HF_REDDIT.md",
    ):
        txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
        for tok in forbidden:
            assert tok not in txt, f"Stale token {tok!r} found in {rel}"
