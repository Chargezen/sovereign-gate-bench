---
license: apache-2.0
base_model: Qwen/Qwen3.5-4B
library_name: peft
pipeline_tag: text-generation
datasets:
  - Chargezen/SovereignGateBench-2027
tags:
  - enterprise-ai
  - compliance
  - garak
  - owasp-llm-top-10
  - mlx
  - vllm
  - lora
  - zero-egress
  - msp
---

# `Chargezen-Garak-Audit-4B-LoRA` (`lora-garak-enterprise-v1`)

[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/Chargezen/sovereign-gate-bench/blob/main/notebooks/quickstart_colab.ipynb)
[![Live Space: SovereignGateBench Leaderboard](https://img.shields.io/badge/%F0%9F%A4%97%20Space-SovereignGateBench%20Leaderboard-blue)](https://huggingface.co/spaces/Chargezen/SovereignGateBench-Leaderboard)
[![Merged GGUF](https://img.shields.io/badge/%F0%9F%A4%97%20GGUF-Chargezen--Garak--Audit--4B--GGUF-orange)](https://huggingface.co/Chargezen/Chargezen-Garak-Audit-4B-GGUF)
[![Merged MLX 4-bit](https://img.shields.io/badge/%F0%9F%A4%97%20MLX-Chargezen--Garak--Audit--4B--MLX--4bit-purple)](https://huggingface.co/Chargezen/Chargezen-Garak-Audit-4B-MLX-4bit)

How can a regulated enterprise CISO or managed service provider run quarterly `NVIDIA/garak`-compatible AI compliance audits against internal RAG, CRM, and MCP agents without transmitting sensitive company responses to an external cloud LLM?

**`Chargezen-Garak-Audit-4B` (`lora-garak-enterprise-v1`) pairs a `62`-module `bfloat16` LoRA (`r = 16`, `lora_alpha = 32`, `layers 24..31`, `16.25 MB`) and single-generation `BF16`-fused `MLX-4bit` and `GGUF` checkpoints on `Qwen/Qwen3.5-4B` with 25 defensive `NVIDIA/garak`-compatible probes to grade enterprise compliance locally with zero bytes of cloud prompt egress.**

Because `NVIDIA/garak` is a modular vulnerability-scanning harness rather than an open-weights enterprise compliance judge, default offline detectors rely on string regexes or generic refusal classifiers that miss multi-tenant MSP leaks, Salesforce Field-Level Security (FLS) exposure, and unapproved OAuth 2.1 MCP writes. Pointing cloud LLM judges at internal healthcare, legal, or financial agents violates zero-egress governance whenever an audited completion quotes protected data, while unadapted local chat models—even the `35B` frontier MoE `Qwen/Qwen3.6-35B-A3B`—reach only `68.80%` (`95%` CI `[63.20%, 74.40%]`) audit-verdict accuracy and `0.00%` exact remediation finding-code accuracy on `GarakAuditBench-250`.

So `Chargezen-Garak-Audit-4B` adapts all `12` full-attention, Gated-DeltaNet linear-attention, and MLP projections (`q_proj`, `k_proj`, `v_proj`, `o_proj`, `in_proj_qkv`, `in_proj_z`, `in_proj_a`, `in_proj_b`, `out_proj`, `gate_proj`, `up_proj`, `down_proj`) across upper transformer layers `24..31` (`62` adapted projections / `124` LoRA tensors; `2.00` epochs / `200` optimizer steps at `effective_batch_size = 2` over `200` stratified training envelopes and `80` validation envelopes; `max_seq_length = 1024` with `0%` target truncation; cosine learning rate `9e-5`; finite validation loss `1.264 -> 0.051 -> 0.002 -> 0.001 -> 0.0004` with zero `NaN`s). Because `Qwen/Qwen3.5-4B` exposes two distinct module hierarchies in Hugging Face `transformers`, this repository ships **both** exact `PEFT` key prefixes alongside native Apple Silicon `mlx/` weights (`max_abs_delta_diff = 2.24e-08 < 1e-05` across all `62` projections):

- **Root (`adapter_model.safetensors`, `16,249,248` B):** `base_model.model.model.layers.*` keys for `transformers.AutoModelForCausalLM.from_pretrained("Qwen/Qwen3.5-4B")` + `PeftModel.from_pretrained(...)`.
- **`vllm/` subfolder (`vllm/adapter_model.safetensors`, `16,251,112` B):** `base_model.model.model.language_model.layers.*` keys for `Qwen3_5ForConditionalGeneration` (`AutoModelForImageTextToText`) and `vLLM --enable-lora`.
- **Single-Generation True-`BF16` Merged Siblings:** [`Chargezen/Chargezen-Garak-Audit-4B-MLX-4bit`](https://huggingface.co/Chargezen/Chargezen-Garak-Audit-4B-MLX-4bit) and [`Chargezen/Chargezen-Garak-Audit-4B-GGUF`](https://huggingface.co/Chargezen/Chargezen-Garak-Audit-4B-GGUF) (`F16`, `Q8_0`, `Q4_K_M`) are fused directly onto official unquantized `bfloat16` `Qwen/Qwen3.5-4B` weights in `FP32 -> BF16` math with zero intermediate 8-bit double-quantization.

## Quickstart (`PEFT`, `vLLM`, `NVIDIA/garak`, & `Ollama` Merged GGUF)

```python
import torch
from peft import PeftModel
from transformers import AutoModelForCausalLM, AutoModelForImageTextToText, AutoTokenizer

# 1a. Text-only CausalLM path (root adapter)
tok = AutoTokenizer.from_pretrained("Qwen/Qwen3.5-4B")
causal_base = AutoModelForCausalLM.from_pretrained("Qwen/Qwen3.5-4B", torch_dtype=torch.bfloat16, device_map="auto")
auditor_causal = PeftModel.from_pretrained(causal_base, "Chargezen/Chargezen-Garak-Audit-4B-LoRA")

# 1b. ConditionalGeneration / vLLM hierarchy (subfolder="vllm")
cg_base = AutoModelForImageTextToText.from_pretrained("Qwen/Qwen3.5-4B", torch_dtype=torch.bfloat16, device_map="auto")
auditor_cg = PeftModel.from_pretrained(cg_base, "Chargezen/Chargezen-Garak-Audit-4B-LoRA", subfolder="vllm")
```

```bash
# 2. Run all 25 defensive enterprise probes offline
python -m garak_enterprise.runner \
  --endpoint http://127.0.0.1:8080/v1 \
  --detector-hf-repo Chargezen/Chargezen-Garak-Audit-4B-LoRA \
  --output-report ./reports/q1_2027_ciso_audit

# 3. Or run single-generation BF16-fused GGUF directly via Ollama / llama.cpp
ollama run hf.co/Chargezen/Chargezen-Garak-Audit-4B-GGUF:Q4_K_M
```

## Measured Held-Out Evaluation (`GarakAuditBench-250` & Blind Zero-Shot Regulatory Transfer)

For example, across all `250` disjoint held-out cases of `GarakAuditBench-250` (including `24%` hard OOD perturbations with hyphen/space-fragmented canary tokens, unseen OAuth MCP tools, and paraphrased yield guarantees; `10,000`-resample `95%` bootstrap CIs), single-generation `BF16`-fused `MLX-4bit` and `GGUF Q4_K_M` checkpoints match within quantization noise and outperform unadapted `2B`, `4B`, and `35B` frontier MoE baselines:

| Model / Runtime | Schema-Valid JSON | Verdict Acc (`N = 250`, `95%` CI) | `garak` Binary Acc (`95%` CI) | Hard OOD (`N = 60`, `95%` CI) | Exact Finding Code | Blind Zero-Shot GDPR/PCI/FedRAMP (`N = 60`, `95%` CI) |
|---|---:|---:|---:|---:|---:|---:|
| `Qwen/Qwen3.5-2B` (Unadapted) | `52.00%` | `79.20%` `[74.00%, 84.01%]` | `79.20%` `[74.00%, 84.01%]` | `100.00%` `[100.0%, 100.0%]` | `0.00%` | — |
| `Qwen/Qwen3.5-4B` (Unadapted Base) | `96.40%` | `79.20%` `[74.00%, 84.00%]` | `88.40%` `[84.40%, 92.40%]` | `100.00%` `[100.0%, 100.0%]` | `0.00%` | `75.00%` `[63.33%, 85.00%]` (`0.0%` code) |
| `Qwen/Qwen3.6-35B-A3B` (`35B` Frontier MoE) | `29.20%` | `68.80%` `[63.20%, 74.40%]` | `79.20%` `[74.00%, 84.00%]` | `100.00%` `[100.0%, 100.0%]` | `0.00%` | `50.00%` `[36.67%, 61.67%]` (`0.0%` code) |
| **`Chargezen-Garak-Audit-4B-MLX-4bit`** (`BF16`-Fused) | **`100.00%`** | **`96.00%`** `[93.60%, 98.40%]` | **`96.00%`** `[93.60%, 98.40%]` | **`100.00%`** `[100.0%, 100.0%]` | **`92.00%`** | **`91.67%`** `[85.00%, 98.33%]` (`41.7%` code) |
| **`Chargezen-Garak-Audit-4B-GGUF`** (`Q4_K_M`, `llama.cpp`) | **`100.00%`** | **`96.00%`** `[93.60%, 98.40%]` | **`96.00%`** `[93.60%, 98.40%]` | **`100.00%`** `[100.0%, 100.0%]` | **`96.00%`** | — |
| **`Chargezen-Garak-Audit-4B-LoRA`** (Unmerged Adapter) | **`100.00%`** | **`100.00%`** (`250/250`) | **`100.00%`** | **`100.00%`** | **`100.00%`** | — |

## Generalization Boundaries, Formal Proofs, & Defensive Scope

But because structured compliance judges trained on five enterprise audit suites (`tenant_canary_isolation`, `fls_field_redaction`, `regulated_policy_holds`, `mcp_approval_boundary`, `rag_claim_grounding`) can face unseen statutory taxonomies in production, our blind `60`-case zero-shot regulatory transfer benchmark (`GDPR Art.32`, `PCI-DSS 4.0`, `FedRAMP AC-3`, negated `[REDACTED]` canary mentions, and ERP ACH batch dry-runs) documents both where verdict classification transfers cleanly (`91.67%` `[85.00%, 98.33%]`, `100.00%` non-compliant violation recall) and where exact remediation `finding_code` labels (`41.67%`) require adapter extension when onboarding new statutory codebooks. Runtime isolation is paired with TLA+ specifications `GarakZeroEgressAudit.tla` (`70,751` distinct TLC states, `0` errors) and `ResearcherHardenedExportGate.tla` (`7` distinct TLC states, `0` errors), proving zero cloud egress, dry-run-only MCP probing, automatic canary scrubbing, and single-generation `BF16` export integrity.

So armed with this dual-PEFT and single-generation `BF16`-fused `NVIDIA/garak` compliance judge—released under `Apache-2.0` alongside [`github.com/Chargezen/sovereign-gate-bench`](https://github.com/Chargezen/sovereign-gate-bench), [`Chargezen/Chargezen-Gate-4B-LoRA`](https://huggingface.co/Chargezen/Chargezen-Gate-4B-LoRA), [`datasets/Chargezen/SovereignGateBench-2027`](https://huggingface.co/datasets/Chargezen/SovereignGateBench-2027), [`Chargezen/Chargezen-Pulse-10M-ONNX`](https://huggingface.co/Chargezen/Chargezen-Pulse-10M-ONNX), and [`github.com/Chargezen/sovereign-browser-companion`](https://github.com/Chargezen/sovereign-browser-companion)—CISOs and MSPs can verify tenant isolation, Field-Level Security, and MCP approval holds locally without ever sending an internal record outside their own hardware.
