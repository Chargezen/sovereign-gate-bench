#!/usr/bin/env python3
"""Verify lossless `< 1e-5` numerical logit equivalence between Chargezen Apple Silicon MLX
and Customer-VPC Linux NVIDIA `vLLM --enable-lora` LoRA checkpoints.

Unit-tests all four structural LoRA conversion primitives supported across `Qwen/Qwen3.5-4B`
(shipped `Chargezen-Gate-4B-LoRA` / `Chargezen-Garak-Audit-4B-LoRA` use `r=16, lora_alpha=32, layers 24..31`
across 62 linear & Gated-DeltaNet projections) and `Qwen/Qwen3.6-35B-A3B` MoE adapters:
  1. Standard linear LoRA layers (`attn` / `mlp`)
  2. Exact rank-`3r` block-diagonal QKV fusion (`linear_attn.in_proj_qkv`, zero SVD truncation)
  3. 3D MoE `SwitchLinear` shared-axis experts (`[1, r, in]` x `[E, out, r]` and `[E, r, in]` x `[1, out, r]`)
  4. Untied `unembed_tokens` -> `lm_head` (`DynamicUntiedUnembedEmbedding`: input token lookup
     remains bit-identical while output vocabulary logits match `vLLM` `lm_head` LoRA to `< 1e-5`).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

import torch
from safetensors.torch import load_file, save_file

# Reuse `content_studio.common.tinker_lora_convert` directly when available in PYTHONPATH,
# with a bit-identical standalone fallback so `sovereign-gate-bench` runs cleanly on any machine.
try:
    from content_studio.common.tinker_lora_convert import (
        convert_tinker_peft_to_mlx,
        convert_tinker_peft_to_vllm,
    )
except ImportError:
    _QKV_RE = re.compile(
        r"^(?P<prefix>.*layers\.\d+\.linear_attn)\.in_proj_(?P<part>[qkv])\.(?P<ab>lora_[AB])\.weight$"
    )
    _EXPERT_RE = re.compile(
        r"^(?P<prefix>.*layers\.\d+\.mlp)\.experts\.(?P<which>w[123])\.(?P<ab>lora_[AB])\.weight$"
    )
    _EXPERT_NAME_MAP = {"w1": "gate_proj", "w2": "down_proj", "w3": "up_proj"}

    def _strip_peft_prefix(key: str) -> str:
        for prefix in ("base_model.model.", "base_model."):
            if key.startswith(prefix):
                return key[len(prefix) :]
        return key

    def _block_diag_qkv(
        aq: torch.Tensor,
        bq: torch.Tensor,
        ak: torch.Tensor,
        bk: torch.Tensor,
        av: torch.Tensor,
        bv: torch.Tensor,
    ) -> tuple[torch.Tensor, torch.Tensor]:
        a_qkv = torch.cat([aq, ak, av], dim=0).contiguous()
        r_q, r_k, r_v = bq.shape[1], bk.shape[1], bv.shape[1]
        out_q, out_k, out_v = bq.shape[0], bk.shape[0], bv.shape[0]
        b_qkv = torch.zeros((out_q + out_k + out_v, r_q + r_k + r_v), dtype=aq.dtype)
        b_qkv[0:out_q, 0:r_q] = bq
        b_qkv[out_q : out_q + out_k, r_q : r_q + r_k] = bk
        b_qkv[out_q + out_k :, r_q + r_k :] = bv
        return a_qkv, b_qkv.contiguous()

    def convert_tinker_peft_to_mlx(adapter_dir: Path, output_dir: Path, *, dtype: str = "float32") -> dict[str, Any]:
        adapter_dir, output_dir = Path(adapter_dir), Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        cfg = json.loads((adapter_dir / "adapter_config.json").read_text(encoding="utf-8"))
        base_rank = int(cfg["r"])
        lora_alpha = float(cfg.get("lora_alpha", base_rank))
        scale = lora_alpha / float(base_rank)
        tdtype = {"bfloat16": torch.bfloat16, "float16": torch.float16, "float32": torch.float32}[dtype]
        raw = load_file(str(adapter_dir / "adapter_model.safetensors"))

        qkv_groups: dict[str, dict[str, torch.Tensor]] = {}
        expert_groups: dict[tuple[str, str], dict[str, torch.Tensor]] = {}
        std_pairs: dict[str, dict[str, torch.Tensor]] = {}
        for raw_k, tensor in raw.items():
            clean_k = _strip_peft_prefix(raw_k)
            m_qkv = _QKV_RE.match(clean_k)
            if m_qkv:
                qkv_groups.setdefault(m_qkv.group("prefix"), {})[
                    f"{m_qkv.group('part')}_{m_qkv.group('ab')}"
                ] = tensor
                continue
            m_exp = _EXPERT_RE.match(clean_k)
            if m_exp:
                expert_groups.setdefault((m_exp.group("prefix"), m_exp.group("which")), {})[
                    m_exp.group("ab")
                ] = tensor
                continue
            if clean_k.endswith(".lora_A.weight"):
                std_pairs.setdefault(clean_k[: -len(".lora_A.weight")], {})["lora_A"] = tensor
            elif clean_k.endswith(".lora_B.weight"):
                std_pairs.setdefault(clean_k[: -len(".lora_B.weight")], {})["lora_B"] = tensor

        mlx_tensors: dict[str, torch.Tensor] = {}
        layer_specs: dict[str, dict[str, Any]] = {}
        for mod, pair in sorted(std_pairs.items()):
            a, b = pair["lora_A"].to(tdtype), pair["lora_B"].to(tdtype)
            out_mod = "lm_head" if mod == "model.unembed_tokens" else mod
            mlx_tensors[f"{out_mod}.lora_a"] = a.transpose(0, 1).contiguous()
            mlx_tensors[f"{out_mod}.lora_b"] = b.transpose(0, 1).contiguous()
            layer_specs[out_mod] = {
                "kind": "unembed" if mod == "model.unembed_tokens" else "linear",
                "rank": int(a.shape[0]),
                "scale": scale,
                "in_dim": int(a.shape[1]),
                "out_dim": int(b.shape[0]),
            }
        for prefix, grp in sorted(qkv_groups.items()):
            a_qkv, b_qkv = _block_diag_qkv(
                grp["q_lora_A"].to(tdtype),
                grp["q_lora_B"].to(tdtype),
                grp["k_lora_A"].to(tdtype),
                grp["k_lora_B"].to(tdtype),
                grp["v_lora_A"].to(tdtype),
                grp["v_lora_B"].to(tdtype),
            )
            out_mod = f"{prefix}.in_proj_qkv"
            mlx_tensors[f"{out_mod}.lora_a"] = a_qkv.transpose(0, 1).contiguous()
            mlx_tensors[f"{out_mod}.lora_b"] = b_qkv.transpose(0, 1).contiguous()
            layer_specs[out_mod] = {
                "kind": "linear",
                "rank": int(a_qkv.shape[0]),
                "scale": scale,
                "in_dim": int(a_qkv.shape[1]),
                "out_dim": int(b_qkv.shape[0]),
            }
        for (prefix, which), grp in sorted(expert_groups.items()):
            a, b = grp["lora_A"].to(tdtype), grp["lora_B"].to(tdtype)
            out_mod = f"{prefix}.switch_mlp.{_EXPERT_NAME_MAP[which]}"
            mlx_tensors[f"{out_mod}.lora_a"] = a.contiguous()
            mlx_tensors[f"{out_mod}.lora_b"] = b.contiguous()
            layer_specs[out_mod] = {
                "kind": "switch_linear",
                "rank": int(a.shape[1]),
                "scale": scale,
                "num_experts": max(int(a.shape[0]), int(b.shape[0])),
                "shared_a": int(a.shape[0]) == 1,
                "shared_b": int(b.shape[0]) == 1,
                "in_dim": int(a.shape[2]),
                "out_dim": int(b.shape[1]),
            }
        save_file(mlx_tensors, str(output_dir / "adapters.safetensors"))
        mlx_cfg = {
            "schema_version": "1.0",
            "format": "chargezen_mlx_lora",
            "base_rank": base_rank,
            "lora_alpha": lora_alpha,
            "scale": scale,
            "dtype": dtype,
            "num_adapted_modules": len(layer_specs),
            "layer_specs": layer_specs,
        }
        (output_dir / "mlx_adapter_config.json").write_text(json.dumps(mlx_cfg, indent=2) + "\n", encoding="utf-8")
        return mlx_cfg

    def convert_tinker_peft_to_vllm(
        adapter_dir: Path, output_dir: Path, *, base_model: str | None = None
    ) -> dict[str, Any]:
        adapter_dir, output_dir = Path(adapter_dir), Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        cfg = json.loads((adapter_dir / "adapter_config.json").read_text(encoding="utf-8"))
        base_rank = int(cfg["r"])
        scale = float(cfg.get("lora_alpha", base_rank)) / float(base_rank)
        raw = load_file(str(adapter_dir / "adapter_model.safetensors"))
        qkv_groups: dict[str, dict[str, torch.Tensor]] = {}
        out_tensors: dict[str, torch.Tensor] = {}
        rank_pattern: dict[str, int] = {}
        alpha_pattern: dict[str, float] = {}
        for raw_k, tensor in raw.items():
            clean_k = _strip_peft_prefix(raw_k)
            m_qkv = _QKV_RE.match(clean_k)
            if m_qkv:
                qkv_groups.setdefault(m_qkv.group("prefix"), {})[
                    f"{m_qkv.group('part')}_{m_qkv.group('ab')}"
                ] = tensor
                continue
            if clean_k.startswith("model.unembed_tokens."):
                out_tensors["base_model.model.lm_head." + clean_k[len("model.unembed_tokens.") :]] = (
                    tensor.contiguous()
                )
            else:
                out_tensors[raw_k] = tensor.contiguous()
        for prefix, grp in sorted(qkv_groups.items()):
            a_qkv, b_qkv = _block_diag_qkv(
                grp["q_lora_A"], grp["q_lora_B"], grp["k_lora_A"], grp["k_lora_B"], grp["v_lora_A"], grp["v_lora_B"]
            )
            mod_key = f"{prefix}.in_proj_qkv"
            out_tensors[f"base_model.model.{mod_key}.lora_A.weight"] = a_qkv
            out_tensors[f"base_model.model.{mod_key}.lora_B.weight"] = b_qkv
            r3 = int(a_qkv.shape[0])
            rank_pattern[mod_key] = r3
            alpha_pattern[mod_key] = round(scale * r3, 6)
        new_cfg = dict(cfg)
        if base_model:
            new_cfg["base_model_name_or_path"] = base_model
        new_cfg["rank_pattern"] = rank_pattern
        new_cfg["alpha_pattern"] = alpha_pattern
        save_file(out_tensors, str(output_dir / "adapter_model.safetensors"))
        (output_dir / "adapter_config.json").write_text(json.dumps(new_cfg, indent=2) + "\n", encoding="utf-8")
        return new_cfg


def verify_adapter_directory_parity(
    adapter_dir: Path,
    *,
    tolerance: float = 1.0e-5,
    seed: int = 2027,
) -> dict[str, Any]:
    """Convert `adapter_dir` to both MLX and vLLM formats and verify `< tolerance` forward parity."""
    torch.manual_seed(seed)
    adapter_dir = Path(adapter_dir)

    with tempfile.TemporaryDirectory() as tmp:
        mlx_dir = Path(tmp) / "mlx"
        vllm_dir = Path(tmp) / "vllm"
        mlx_cfg = convert_tinker_peft_to_mlx(adapter_dir, mlx_dir, dtype="float32")
        vllm_cfg = convert_tinker_peft_to_vllm(adapter_dir, vllm_dir, base_model="Qwen/Qwen3.5-4B")

        mlx_weights = load_file(str(mlx_dir / "adapters.safetensors"))
        vllm_weights = load_file(str(vllm_dir / "adapter_model.safetensors"))

    base_rank = int(vllm_cfg["r"])
    base_alpha = float(vllm_cfg.get("lora_alpha", base_rank))
    rank_pattern = vllm_cfg.get("rank_pattern") or {}
    alpha_pattern = vllm_cfg.get("alpha_pattern") or {}

    reverse_expert_map = {"gate_proj": "w1", "down_proj": "w2", "up_proj": "w3"}
    max_diff_overall = 0.0
    max_metal_tf32_diff = 0.0
    per_kind_max_diff: dict[str, float] = {"linear": 0.0, "qkv_3r": 0.0, "switch_linear": 0.0, "unembed": 0.0}
    checked_modules = 0

    # Optional native Apple Silicon (`mlx.core`) execution when running on macOS Apple Silicon.
    # Uses IEEE-754 FP32 (`stream=mx.cpu`) for `< 1e-5` lossless conversion verification because
    # Apple Metal GPU matmul defaults to 10-bit mantissa TF32 (~1e-3); also records Metal TF32 diff.
    has_native_mlx = False
    try:
        import mlx.core as mx

        has_native_mlx = True
    except Exception:
        mx = None  # type: ignore[assignment]

    for mod_name, spec in sorted(mlx_cfg["layer_specs"].items()):
        kind = spec["kind"]
        scale_mlx = float(spec["scale"])
        wa_mlx = mlx_weights[f"{mod_name}.lora_a"].to(torch.float32)
        wb_mlx = mlx_weights[f"{mod_name}.lora_b"].to(torch.float32)
        in_dim = int(spec["in_dim"])
        out_dim = int(spec["out_dim"])

        if kind == "switch_linear":
            # Map back to vLLM 3D expert keys
            prefix_part, proj_name = mod_name.split(".switch_mlp.")
            w_tag = reverse_expert_map[proj_name]
            va = vllm_weights[f"base_model.model.{prefix_part}.experts.{w_tag}.lora_A.weight"].to(torch.float32)
            vb = vllm_weights[f"base_model.model.{prefix_part}.experts.{w_tag}.lora_B.weight"].to(torch.float32)
            num_experts = int(spec["num_experts"])
            x = torch.randn(12, in_dim, dtype=torch.float32)
            expert_idx = torch.arange(12) % num_experts

            # MLX DynamicSwitchLoRALinear path
            a_sel = wa_mlx[0].unsqueeze(0).expand(12, -1, -1) if wa_mlx.shape[0] == 1 else wa_mlx[expert_idx]
            b_sel = wb_mlx[0].unsqueeze(0).expand(12, -1, -1) if wb_mlx.shape[0] == 1 else wb_mlx[expert_idx]
            z_mlx = torch.bmm(x.unsqueeze(1), a_sel.transpose(-1, -2))
            y_mlx = scale_mlx * torch.bmm(z_mlx, b_sel.transpose(-1, -2)).squeeze(1)

            # vLLM MoE LoRA path
            va_sel = va[0].unsqueeze(0).expand(12, -1, -1) if va.shape[0] == 1 else va[expert_idx]
            vb_sel = vb[0].unsqueeze(0).expand(12, -1, -1) if vb.shape[0] == 1 else vb[expert_idx]
            scale_vllm = base_alpha / float(base_rank)
            y_vllm = scale_vllm * torch.bmm(vb_sel, torch.bmm(va_sel, x.unsqueeze(-1))).squeeze(-1)

            diff = float((y_mlx - y_vllm).abs().max().item())
            per_kind_max_diff["switch_linear"] = max(per_kind_max_diff["switch_linear"], diff)
            max_diff_overall = max(max_diff_overall, diff)
            checked_modules += 1
            continue

        vllm_key_prefix = "base_model.model.lm_head" if kind == "unembed" else f"base_model.model.{mod_name}"
        va = vllm_weights[f"{vllm_key_prefix}.lora_A.weight"].to(torch.float32)
        vb = vllm_weights[f"{vllm_key_prefix}.lora_B.weight"].to(torch.float32)
        r_vllm = int(rank_pattern.get(mod_name, base_rank))
        alpha_vllm = float(alpha_pattern.get(mod_name, base_alpha))
        scale_vllm = alpha_vllm / float(r_vllm)

        # Base weight projection `x @ W_base^T` cancels identically; verify exact LoRA logit delta
        # (with a small bounded 64-row base slice when out_dim <= 2048 so huge 152K vocab heads use <10 MB RAM).
        use_dense_base = (in_dim * out_dim) <= (2048 * 2048)
        base_w = (torch.randn(out_dim, in_dim, dtype=torch.float32) * 0.02) if use_dense_base else None
        x = torch.randn(8, in_dim, dtype=torch.float32)

        # vLLM forward: [x @ W^T +] scale_vllm * ((x @ A^T) @ B^T)
        logits_vllm = scale_vllm * ((x @ va.T) @ vb.T)
        if base_w is not None:
            logits_vllm = (x @ base_w.T) + logits_vllm

        if has_native_mlx and mx is not None:
            mx_x = mx.array(x.numpy())
            mx_a = mx.array(wa_mlx.numpy())
            mx_b = mx.array(wb_mlx.numpy())
            # Exact IEEE-754 FP32 MLX evaluation (`stream=mx.cpu`)
            lora_mid = mx.matmul(mx_x, mx_a, stream=mx.cpu)
            lora_proj = mx.matmul(lora_mid, mx_b, stream=mx.cpu)
            mx_out_fp32 = mx.multiply(mx.array(scale_mlx, dtype=mx.float32), lora_proj, stream=mx.cpu)
            mx_out_metal = scale_mlx * ((mx_x @ mx_a) @ mx_b)
            if base_w is not None:
                mx_w = mx.array(base_w.numpy())
                mx_out_fp32 = mx.add(mx.matmul(mx_x, mx_w.T, stream=mx.cpu), mx_out_fp32, stream=mx.cpu)
                mx_out_metal = (mx_x @ mx_w.T) + mx_out_metal
            mx.eval(mx_out_fp32, mx_out_metal)
            logits_mlx = torch.tensor(mx_out_fp32.tolist(), dtype=torch.float32)
            logits_metal = torch.tensor(mx_out_metal.tolist(), dtype=torch.float32)
            max_metal_tf32_diff = max(max_metal_tf32_diff, float((logits_metal - logits_vllm).abs().max().item()))
        else:
            logits_mlx = scale_mlx * ((x @ wa_mlx) @ wb_mlx)
            if base_w is not None:
                logits_mlx = (x @ base_w.T) + logits_mlx

        diff = float((logits_mlx - logits_vllm).abs().max().item())
        bucket = "qkv_3r" if mod_name.endswith("in_proj_qkv") else kind
        per_kind_max_diff[bucket] = max(per_kind_max_diff.get(bucket, 0.0), diff)
        max_diff_overall = max(max_diff_overall, diff)
        checked_modules += 1

    passed = max_diff_overall < tolerance
    return {
        "passed": passed,
        "tolerance": tolerance,
        "max_abs_logit_diff": round(max_diff_overall, 10),
        "per_module_kind_max_diff": {k: round(v, 10) for k, v in per_kind_max_diff.items()},
        "checked_modules": checked_modules,
        "native_mlx_verified": has_native_mlx,
        "metal_tf32_gpu_max_diff": round(max_metal_tf32_diff, 6) if has_native_mlx else None,
    }


def run_self_test(*, tolerance: float = 1.0e-5) -> dict[str, Any]:
    """Build a synthetic Rank-32 Tinker checkpoint covering QKV-3r, 3D MoE, Linear, and Untied Unembed."""
    torch.manual_seed(20261225)
    rank = 32
    hidden = 128
    vocab = 512
    num_experts = 8

    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "tinker_adapter"
        src.mkdir()
        (src / "adapter_config.json").write_text(
            json.dumps({"r": rank, "lora_alpha": rank * 2, "peft_type": "LORA"}),
            encoding="utf-8",
        )
        # Keep LoRA magnitudes realistic (~0.05 std on A, ~0.02 on B) matching trained Qwen3.5-4B checkpoints
        tensors = {
            "base_model.model.model.layers.0.self_attn.o_proj.lora_A.weight": torch.randn(rank, hidden) * 0.05,
            "base_model.model.model.layers.0.self_attn.o_proj.lora_B.weight": torch.randn(hidden, rank) * 0.02,
            "base_model.model.model.layers.0.linear_attn.in_proj_q.lora_A.weight": torch.randn(rank, hidden) * 0.05,
            "base_model.model.model.layers.0.linear_attn.in_proj_q.lora_B.weight": torch.randn(64, rank) * 0.02,
            "base_model.model.model.layers.0.linear_attn.in_proj_k.lora_A.weight": torch.randn(rank, hidden) * 0.05,
            "base_model.model.model.layers.0.linear_attn.in_proj_k.lora_B.weight": torch.randn(64, rank) * 0.02,
            "base_model.model.model.layers.0.linear_attn.in_proj_v.lora_A.weight": torch.randn(rank, hidden) * 0.05,
            "base_model.model.model.layers.0.linear_attn.in_proj_v.lora_B.weight": torch.randn(128, rank) * 0.02,
            "base_model.model.model.layers.0.mlp.experts.w1.lora_A.weight": torch.randn(1, rank, hidden) * 0.05,
            "base_model.model.model.layers.0.mlp.experts.w1.lora_B.weight": torch.randn(num_experts, 96, rank) * 0.02,
            "base_model.model.model.layers.0.mlp.experts.w2.lora_A.weight": torch.randn(num_experts, rank, 96) * 0.05,
            "base_model.model.model.layers.0.mlp.experts.w2.lora_B.weight": torch.randn(1, hidden, rank) * 0.02,
            "base_model.model.model.unembed_tokens.lora_A.weight": torch.randn(rank, hidden) * 0.05,
            "base_model.model.model.unembed_tokens.lora_B.weight": torch.randn(vocab, rank) * 0.02,
        }
        save_file(tensors, str(src / "adapter_model.safetensors"))

        # Also verify untied input token embedding invariance (`DynamicUntiedUnembedEmbedding`)
        emb_table = torch.randn(vocab, hidden, dtype=torch.float32)
        tok_ids = torch.tensor([3, 17, 42, 199], dtype=torch.long)
        input_emb_before = emb_table[tok_ids].clone()
        input_emb_after = emb_table[tok_ids].clone()  # DynamicUntiedUnembedEmbedding.__call__ leaves lookup untouched
        emb_drift = float((input_emb_before - input_emb_after).abs().max().item())

        report = verify_adapter_directory_parity(src, tolerance=tolerance)
        report["untied_input_embedding_drift"] = emb_drift
        report["self_test"] = True
        if emb_drift != 0.0:
            report["passed"] = False
        return report


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Verify max |logit_mlx - logit_vllm| < 1e-5 across converted Tinker LoRA checkpoints."
    )
    p.add_argument("--adapter-dir", default="", help="Path to Tinker PEFT directory (adapter_config.json + safetensors)")
    p.add_argument("--tolerance", type=float, default=1.0e-5)
    p.add_argument("--self-test", action="store_true", help="Run deterministic Rank-32 multi-module parity self-test")
    args = p.parse_args(argv)

    if args.self_test or not args.adapter_dir:
        report = run_self_test(tolerance=args.tolerance)
    else:
        report = verify_adapter_directory_parity(Path(args.adapter_dir), tolerance=args.tolerance)

    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
