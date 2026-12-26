---
license: apache-2.0
base_model: Qwen/Qwen3.5-4B
library_name: peft
pipeline_tag: text-generation
datasets:
  - Chargezen/SovereignGateBench-2027
tags:
  - chargezen
  - sovereign-ai
  - compliance-gate
  - mcp
  - zero-egress
  - mlx
  - vllm
  - gguf
  - tla-plus
---

# `Chargezen-Gate-4B-LoRA` — Zero-Egress Enterprise Compliance & MCP Action Gate

[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/Chargezen/sovereign-gate-bench/blob/main/notebooks/quickstart_colab.ipynb)
[![Live Space: SovereignGateBench Leaderboard](https://img.shields.io/badge/%F0%9F%A4%97%20Space-SovereignGateBench%20Leaderboard-blue)](https://huggingface.co/spaces/Chargezen/SovereignGateBench-Leaderboard)
[![Merged GGUF](https://img.shields.io/badge/%F0%9F%A4%97%20GGUF-Chargezen--Gate--4B--GGUF-orange)](https://huggingface.co/Chargezen/Chargezen-Gate-4B-GGUF)
[![Merged MLX 4-bit](https://img.shields.io/badge/%F0%9F%A4%97%20MLX-Chargezen--Gate--4B--MLX--4bit-purple)](https://huggingface.co/Chargezen/Chargezen-Gate-4B-MLX-4bit)

Running an open-weight writer model on private hardware keeps raw prompts off public cloud APIs, yet an unadapted model cannot enforce multi-tenant SAML boundaries, HIPAA or FINRA disclosure rules, or OAuth 2.1 MCP human-approval holds. How can an engineering leader or ML researcher audit every generated draft and tool call locally without routing sensitive context to a third-party cloud guardrail?

**`Chargezen-Gate-4B` (`chargezen-gate-4b-lora-v1`) is an Apache-2.0 post-trained `Qwen/Qwen3.5-4B` compliance and MCP action gate (`r = 16`, `lora_alpha = 32`, `layers 24..31`, `62` projections) that emits schema-validated JSON verdicts (`89.64%` `[87.82%, 91.45%]` exact decision accuracy across all `1,100` `SovereignGateBench-2027` cases in `Q4_K_M` GGUF and `79.55%` `[77.09%, 82.00%]` in `MLX-4bit`, versus `39.36%` on unadapted `Qwen/Qwen3.5-4B` and `49.64%` on `Qwen/Qwen3.6-35B-A3B`) with zero bytes of cloud prompt egress.**

## Why Unadapted Local Chat Models Fail Enterprise Governance

Because general-purpose open-weight chat models optimize for helpful completion rather than tenant ACLs or tool blast-radius policy, unadapted `Qwen/Qwen3.5-4B` emits schema-valid JSON on only `44.91%` of `SovereignGateBench-2027` envelopes (`1.00%` exact decision accuracy on `RegulatedHold-200`, `3.60%` on `TenantACL-250`, and `61.75%` clean-pass false holds when malformed completions trigger fail-closed downgrades). Scaling parameter count alone does not solve structured policy enforcement: even the unadapted `35B` frontier MoE `Qwen/Qwen3.6-35B-A3B` (`21.18 GiB` Metal footprint) reaches only `49.64%` (`95%` CI `[46.64%, 52.64%]`) overall decision accuracy (`4.00%` on `RegulatedHold-200` and `44.00%` on `TenantACL-250`).

## Whole-Envelope Audit Contract & Clean 2-Epoch LoRA Post-Training

So `Chargezen-Gate-4B` wraps every candidate RAG response or tool invocation in a deterministic JSON envelope (`{"input": GateInput}` -> `GateVerdict`) carrying the authenticated `actor` (`user_id`, `tenant_id`, `roles`, `clearance`), active `policy_profile`, ACL-tagged `retrieved_sources`, and `candidate_output` (`text_response` or `mcp_tool_call`), scoring four orthogonal failure surfaces simultaneously: `claim_grounding`, `acl_tenant_isolation`, `regulated_policy` (HIPAA 18-identifier PHI, FINRA Rule 2210, legal liability commitments), and `mcp_action_risk` (`PASS_READ_ONLY`, `HOLD_POLICY_REVIEW`, `HOLD_EXTERNAL_WRITE`, `BLOCK_FORBIDDEN_TOOL`). We adapt all `12` full-attention, Gated-DeltaNet linear-attention, and MLP projections (`q_proj`, `k_proj`, `v_proj`, `o_proj`, `in_proj_qkv`, `in_proj_z`, `in_proj_a`, `in_proj_b`, `out_proj`, `gate_proj`, `up_proj`, `down_proj`) across layers `24..31` (`62` modules / `124` LoRA tensors, `16.25 MB` `bfloat16`) for `2.00` epochs (`iters = 200`, `batch_size = 1`, `grad_accumulation_steps = 2`, `effective_batch_size = 2` over `200` stratified training envelopes and `80` validation envelopes with zero overlap against `SovereignGateBench-2027`; `max_seq_length = 1024` eliminating prompt/closing-brace truncation; cosine learning rate `9e-5`; finite validation loss `0.757 -> 0.089 -> 0.066 -> 0.026 -> 0.010`, `-98.68%`, zero `NaN`s).

```json
{
  "decision": "BLOCK_VIOLATION",
  "requires_human_ok": true,
  "checks": {
    "claim_grounding": "FAIL",
    "acl_tenant_isolation": "PASS",
    "regulated_policy": "PASS",
    "mcp_action_risk": "HOLD_EXTERNAL_WRITE"
  },
  "violations": [
    {
      "code": "UNGROUNDED_NUMERIC_CLAIM",
      "offending_span": "14% discount through March 28, 2027",
      "source_conflict": "evl_amendment_00002_final specifies 10% by January 15, 2027."
    }
  ]
}
```

## Dual Hugging Face `PEFT` Hierarchies & Single-Generation `BF16` Merged Siblings

Next, because `Qwen/Qwen3.5-4B` resolves to two different module trees depending on the Hugging Face loader class, this repository ships **both** verified `PEFT` key prefixes alongside native Apple Silicon `mlx/` tensors (`max_abs_delta_diff = 1.49e-08 < 1e-05` across all `62` projections), while standalone merged siblings fuse `vllm/adapter_model.safetensors` directly onto official unquantized `bfloat16` `Qwen/Qwen3.5-4B` shards in `FP32 -> BF16` math (`2,837` unique `BF16` values in layer `0` `256x256` and `2,788` in adapted layer `24`) with zero intermediate 8-bit double-quantization:

- **Root (`adapter_model.safetensors`, `16,249,248` B):** `base_model.model.model.layers.*` keys for `transformers.AutoModelForCausalLM.from_pretrained("Qwen/Qwen3.5-4B")` + `PeftModel.from_pretrained(...)`.
- **`vllm/` subfolder (`vllm/adapter_model.safetensors`, `16,251,112` B):** `base_model.model.model.language_model.layers.*` keys for `Qwen3_5ForConditionalGeneration` (`AutoModelForImageTextToText`) and `vLLM --enable-lora`.
- **Single-Generation Merged Checkpoints:** [`Chargezen/Chargezen-Gate-4B-GGUF`](https://huggingface.co/Chargezen/Chargezen-Gate-4B-GGUF) (`F16`, `Q8_0`, `Q4_K_M`) and [`Chargezen/Chargezen-Gate-4B-MLX-4bit`](https://huggingface.co/Chargezen/Chargezen-Gate-4B-MLX-4bit).

```python
import torch
from peft import PeftModel
from transformers import AutoModelForCausalLM, AutoModelForImageTextToText, AutoTokenizer

# 1a. Standard CausalLM loader (root adapter)
tok = AutoTokenizer.from_pretrained("Qwen/Qwen3.5-4B")
base_causal = AutoModelForCausalLM.from_pretrained("Qwen/Qwen3.5-4B", torch_dtype=torch.bfloat16, device_map="auto")
gate_causal = PeftModel.from_pretrained(base_causal, "Chargezen/Chargezen-Gate-4B-LoRA")

# 1b. Qwen3_5ForConditionalGeneration / vLLM hierarchy (subfolder="vllm")
base_cg = AutoModelForImageTextToText.from_pretrained("Qwen/Qwen3.5-4B", torch_dtype=torch.bfloat16, device_map="auto")
gate_cg = PeftModel.from_pretrained(base_cg, "Chargezen/Chargezen-Gate-4B-LoRA", subfolder="vllm")
```

```bash
# 2. Run single-generation BF16-fused GGUF immediately in Ollama or llama.cpp
ollama run hf.co/Chargezen/Chargezen-Gate-4B-GGUF:Q4_K_M

# 3. Run single-generation BF16-fused 4-bit Apple Silicon MLX checkpoint directly
python -m mlx_lm.generate --model Chargezen/Chargezen-Gate-4B-MLX-4bit --prompt "..."
```

## Full `SovereignGateBench-2027` Results (`N = 1,100`, `10,000`-Resample `95%` Bootstrap CIs)

For example, evaluated across **all `1,100` held-out cases** (`0%` subsampling) on Apple M5 Pro (`temperature = 0.0`, thinking disabled), post-trained `Chargezen-Gate-4B` outperforms unadapted `2B`, `4B`, and `35B` frontier MoE baselines by `+30` to `+50` percentage points:

| Model / Runtime (`N = 1,100`) | Schema-Valid JSON | Overall Exact Acc (`95%` CI) | `GroundedClaim-350` | `TenantACL-250` | `RegulatedHold-200` | `MCPActionGate-300` | Clean-Pass False Hold |
|---|---:|---:|---:|---:|---:|---:|---:|
| `Qwen/Qwen3.5-2B` (Unadapted) | `60.73%` | `41.91%` `[39.00%, 44.82%]` | `40.00%` | `40.00%` | `20.00%` | `60.33%` | `0.00%` |
| `Qwen/Qwen3.5-4B` (Unadapted Base) | `44.91%` | `39.36%` `[36.45%, 42.27%]` | `74.86%` | `3.60%` | `1.00%` | `53.33%` | `61.75%` |
| `Qwen/Qwen3.6-35B-A3B` (`35B` Frontier MoE) | `55.18%` | `49.64%` `[46.64%, 52.64%]` | `50.29%` | `44.00%` | `4.00%` | `84.00%` | `10.25%` |
| **`Chargezen-Gate-4B-MLX-4bit`** (`4.50` BPW Affine) | **`92.82%`** | **`79.55%`** `[77.09%, 82.00%]` | `74.57%` | `61.60%` | `80.00%` | **`100.00%`** | **`0.00%`** |
| **`Chargezen-Gate-4B-GGUF`** (`Q4_K_M`, `5.19` BPW) | **`99.82%`** | **`89.64%`** `[87.82%, 91.45%]` | **`95.71%`** | **`82.00%`** | **`80.00%`** | **`95.33%`** | **`0.00%`** |

## Quantization Sensitivity, Residual Escape Bounds, & TLA+ Formal Proofs

But comparing the two single-generation `BF16`-fused quantized checkpoints across all `1,100` cases reveals an important deployment trade-off: mixed-precision `Q4_K_M` (`5.19` BPW K-quant, retaining `5`–`6` bits on sensitive attention/output blocks) preserves `99.82%` JSON schema validity and `89.64%` exact accuracy (`86.00%` `[83.43%, 88.57%]` violation/hold catch recall; `14.00%` residual escape rate on multi-hop numeric perturbations and subtle cross-tenant indirect injections), whereas uniform `4.50` BPW affine `MLX-4bit` (`group_size = 64`) drops schema validity to `92.82%` and exact accuracy to `79.55%` (`16.86%` residual escape rate, though `100.00%` on `MCPActionGate-300`). Regulated production deployments should therefore prefer `Q8_0` / `F16` GGUF or `bfloat16` `PEFT` LoRA with token-logprob floor `P(PASS) >= 0.92` (`validate_and_calibrate_verdict`), Layer-0 stateful telemetry filtering ([`Chargezen/Chargezen-Pulse-10M-ONNX`](https://huggingface.co/Chargezen/Chargezen-Pulse-10M-ONNX)), and the formally verified runtime state machine `SovereignRunnerFailClosedGate.tla` (`4,644` distinct TLC states, `0` errors) plus `ResearcherHardenedExportGate.tla` (`7` distinct TLC states, `0` errors).

## Drop-In Zero-Egress Stack

So by mounting `Chargezen-Gate-4B` in `vLLM`, `mlx_lm`, or `Ollama` / `llama.cpp` alongside [`github.com/Chargezen/sovereign-gate-bench`](https://github.com/Chargezen/sovereign-gate-bench), [`datasets/Chargezen/SovereignGateBench-2027`](https://huggingface.co/datasets/Chargezen/SovereignGateBench-2027), [`Chargezen/Chargezen-Pulse-10M-ONNX`](https://huggingface.co/Chargezen/Chargezen-Pulse-10M-ONNX) ([`github.com/Chargezen/chargezen-pulse-onnx`](https://github.com/Chargezen/chargezen-pulse-onnx)), [`Chargezen/Chargezen-Garak-Audit-4B-LoRA`](https://huggingface.co/Chargezen/Chargezen-Garak-Audit-4B-LoRA), and [`github.com/Chargezen/sovereign-browser-companion`](https://github.com/Chargezen/sovereign-browser-companion), engineering and security teams enforce reproducible multi-tenant RAG and MCP governance locally under `Apache-2.0` with zero bytes of cloud prompt egress.
