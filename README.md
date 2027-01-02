# SovereignGateBench-2027 & `Chargezen-Gate-4B` Verification Suite

[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/Chargezen/sovereign-gate-bench/blob/main/notebooks/quickstart_colab.ipynb)
[![Live Space: SovereignGateBench Leaderboard](https://img.shields.io/badge/%F0%9F%A4%97%20Space-SovereignGateBench%20Leaderboard-blue)](https://huggingface.co/spaces/Chargezen/SovereignGateBench-Leaderboard)
[![HF Dataset: SovereignGateBench-2027](https://img.shields.io/badge/%F0%9F%A4%97%20Dataset-SovereignGateBench--2027-green)](https://huggingface.co/datasets/Chargezen/SovereignGateBench-2027)
[![GGUF: Chargezen-Gate-4B-GGUF](https://img.shields.io/badge/%F0%9F%A4%97%20GGUF-Chargezen--Gate--4B--GGUF-orange)](https://huggingface.co/Chargezen/Chargezen-Gate-4B-GGUF)
[![MLX 4-bit: Chargezen-Gate-4B-MLX-4bit](https://img.shields.io/badge/%F0%9F%A4%97%20MLX-Chargezen--Gate--4B--MLX--4bit-purple)](https://huggingface.co/Chargezen/Chargezen-Gate-4B-MLX-4bit)

Enterprise security leaders and AI/ML researchers know that hosting open-weight models on private hardware stops raw prompts from leaving an enclave, yet local chat checkpoints still leak cross-tenant retrieval chunks, cite superseded contract figures, and execute state-changing OAuth 2.1 MCP writes unapproved. How can an engineering team benchmark and formally verify zero-egress RAG grounding, multi-tenant ACL isolation, HIPAA/FINRA policy holds, and MCP tool governance on local hardware before putting live users on it?

**`SovereignGateBench-2027` pairs a 1,100-case Apache-2.0 enterprise compliance benchmark with measured external open-weight baselines (`Qwen/Qwen3.5-2B`, `Qwen/Qwen3.5-4B`, `Qwen/Qwen3.6-35B-A3B`), post-trained [`Chargezen-Gate-4B-LoRA`](https://huggingface.co/Chargezen/Chargezen-Gate-4B-LoRA) and [`Chargezen-Garak-Audit-4B-LoRA`](https://huggingface.co/Chargezen/Chargezen-Garak-Audit-4B-LoRA) checkpoints (plus single-generation `BF16`-fused `MLX-4bit` and `GGUF` releases), `10,000`-resample `95%` bootstrap confidence intervals, and TLA+ formally verified runtime specifications.**

## Why Unadapted Local Models Fail Enterprise Audits (Even at `35B` Parameters)

Because general-purpose chat models optimize for helpful completion rather than tenant ACLs or tool blast-radius policy, scaling base model size alone leaves severe governance gaps open. Evaluated across all `1,100` held-out envelopes (`temperature = 0.0`, fail-closed JSON validation via `validate_and_calibrate_verdict`), unadapted `Qwen/Qwen3.5-4B` reaches only `39.36%` `[36.45%, 42.27%]` exact decision accuracy (`44.91%` schema-valid JSON, `1.00%` on `RegulatedHold-200`, `3.60%` on `TenantACL-250`), while the `35B` frontier MoE `Qwen/Qwen3.6-35B-A3B` reaches only `49.64%` `[46.64%, 52.64%]` (`4.00%` on `RegulatedHold-200`, `44.00%` on `TenantACL-250`).

## Measured Full-Benchmark Leaderboard (`N = 1,100` `SovereignGateBench-2027` + `N = 250` `GarakAuditBench-250`)

So `Chargezen-Gate-4B` and `Chargezen-Garak-Audit-4B` adapt upper transformer layers `24..31` of `Qwen/Qwen3.5-4B` (`r = 16`, `lora_alpha = 32`, `62` projections / `124` tensors, `2.00` epochs / `200` optimizer updates at `effective_batch_size = 2`, `max_seq_length = 1024`, zero overlap against all `1,100` `SovereignGateBench-2027` and `250` `GarakAuditBench-250` evaluation cases, finite validation losses `0.757 -> 0.010` and `1.264 -> 0.0004` with zero `NaN`s) and fuse directly onto unquantized `bfloat16` `Qwen/Qwen3.5-4B` shards (`data/researcher_benchmark_results.json`):

| Model / Runtime (`N = 1,100` Full Eval) | Valid JSON | Overall Exact Acc (`95%` CI) | `GroundedClaim-350` (`N=350`) | `TenantACL-250` (`N=250`) | `RegulatedHold-200` (`N=200`) | `MCPActionGate-300` (`N=300`) | `GarakAuditBench-250` (`N=250`, `24%` Hard OOD) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Symbolic Reference Oracle** | `100.0%` | `100.00%` | `100.00%` | `100.00%` | `100.00%` | `100.00%` | `100.00%` |
| `Qwen/Qwen3.5-2B` (Unadapted) | `60.73%` | `41.91%` `[39.00%, 44.82%]` | `40.00%` `[34.86%, 45.14%]` | `40.00%` `[34.00%, 46.00%]` | `20.00%` `[14.50%, 25.50%]` | `60.33%` `[54.67%, 65.67%]` | `79.20%` `[74.00%, 84.01%]` (`0%` code) |
| `Qwen/Qwen3.5-4B` (Unadapted Base) | `44.91%` | `39.36%` `[36.45%, 42.27%]` | `74.86%` `[70.29%, 79.43%]` | `3.60%` `[1.60%, 6.00%]` | `1.00%` `[0.00%, 2.50%]` | `53.33%` `[47.67%, 59.00%]` | `79.20%` `[74.00%, 84.00%]` (`0%` code) |
| `Qwen/Qwen3.6-35B-A3B` (`35B` Frontier MoE) | `55.18%` | `49.64%` `[46.64%, 52.64%]` | `50.29%` `[44.86%, 55.44%]` | `44.00%` `[38.00%, 50.00%]` | `4.00%` `[1.50%, 7.00%]` | `84.00%` `[79.67%, 88.00%]` | `68.80%` `[63.20%, 74.40%]` (`0%` code) |
| **`Chargezen-Gate-4B-MLX-4bit`** (`4.50` BPW) | **`92.82%`** | **`79.55%`** `[77.09%, 82.00%]` | `74.57%` `[70.00%, 79.14%]` | `61.60%` `[55.60%, 67.60%]` | `80.00%` `[74.50%, 85.50%]` | **`100.00%`** `[100.0%, 100.0%]` | — |
| **`Chargezen-Gate-4B-GGUF`** (`Q4_K_M`, `5.19` BPW) | **`99.82%`** | **`89.64%`** `[87.82%, 91.45%]` | **`95.71%`** `[93.43%, 97.71%]` | **`82.00%`** `[77.20%, 86.80%]` | **`80.00%`** `[74.50%, 85.50%]` | **`95.33%`** `[93.00%, 97.67%]` | — |
| **`Chargezen-Garak-Audit-4B`** (`MLX-4bit` / `Q4_K_M`) | **`100.0%`** | — | — | — | — | — | **`96.00%`** `[93.60%, 98.40%]` (`96%` code, `91.67%` zero-shot OOD-60) |

## Dual-PEFT Compatibility, Single-Generation Provenance, & TLA+ Formal Proofs

Next, every LoRA bundle under `weights/` ships **both** Hugging Face `Qwen/Qwen3.5-4B` `PEFT` key prefixes—root `adapter_model.safetensors` (`base_model.model.model.layers.*` for `AutoModelForCausalLM`) and `vllm/adapter_model.safetensors` (`base_model.model.model.language_model.layers.*` for `Qwen3_5ForConditionalGeneration` / `vLLM --enable-lora`)—verified alongside `mlx/adapters.safetensors` (`< 1e-5` linear delta parity) and aligned prompt envelopes across `garak_enterprise.eval_hub`, EleutherAI `lm-evaluation-harness`, and UK AISI `inspect_ai` (`tests/test_peft_and_metrics_integrity.py`, `5/5` passed). `verify_logit_parity.py` additionally unit-tests generic `Qwen3.5` rank-`3r` block-diagonal QKV, 3D MoE `SwitchLinear`, and untied head conversion (`< 1e-5` IEEE-754 FP32 drift), while `benchmark_concurrency.py` benchmarks `1, 5, 15, 30` concurrent office users (`< 1 ms` LoRA hot-swap).

But statistical accuracy tables alone cannot prove that a dropped mTLS tunnel, out-of-memory fault, or double-quantized export cannot bypass runtime safety, so our repository pairs empirical benchmarks with official `tla2tools.jar` (v1.8.0) formal specifications: `SovereignRunnerFailClosedGate.tla` (`4,644` distinct states, `0` errors), `GarakZeroEgressAudit.tla` (`70,751` distinct states, `0` errors), `HubCacheAirgapResolution.tla` (`34` distinct states, `0` errors), and `ResearcherHardenedExportGate.tla` (`7` distinct states, `0` errors):

```bash
# 1. Verify dual-PEFT key loading, MLX <-> PEFT delta parity, zero-NaN val_loss, and generic logit parity
pytest -q tests/test_peft_and_metrics_integrity.py
python3 verify_logit_parity.py --self-test
python3 benchmark_concurrency.py --self-test

# 2. Evaluate SovereignGateBench-2027 via eval_hub, lm-evaluation-harness, or UK AISI inspect_ai
python3 -m garak_enterprise.eval_hub --mode reference_symbolic
python3 -m garak_enterprise.eval_hub --mode openai_compat --base-url http://127.0.0.1:8080/v1 --model chargezen-gate-4b
lm_eval --model local-chat-completions --tasks sovereign_gate_bench --include_path ./evals/lm_eval_tasks
inspect eval evals/inspect_ai/sovereign_gate_bench_eval.py --model ollama/hf.co/Chargezen/Chargezen-Gate-4B-GGUF:Q4_K_M

# 3. Run official TLA+ / TLC formal model checking (0 errors on main spec; exit 12 on negative traces)
nice -n 10 java -XX:+UseParallelGC -Xmx1g -cp /path/to/tla2tools.jar \
  tlc2.TLC -workers 2 -noGenerateSpecTE -config tla/SovereignRunnerFailClosedGate.cfg tla/SovereignRunnerFailClosedGate
```

## Enterprise Workspace & Legacy Connector Scope

For organizations pairing local private inference with Chargezen One's unified Company Brain across native email, Docs, Sheets, Slides, `#channels`, meetings, and 25-language customer voice—plus major cloud drives, OAuth 2.1 MCP, and **100+ legacy enterprise & MSP connectors\* (including SharePoint, ServiceNow, Salesforce with field-level security, Jira/Confluence, Workday, ConnectWise, and HaloPSA)**—every retrieved source chunk carries its originating `tenant_id` and `acl_roles` directly into the `Chargezen-Gate-4B` input envelope.\*

*\* **Connector availability & Q1 2027 rollout disclosure:** Available live today: native Chargezen One Mail, Docs, Sheets, Slides, Drive, `#channels`, recorded meetings, Concierge 25-language voice/SMS/WhatsApp timelines, Google Drive, Microsoft OneDrive, Dropbox, Box, 44-scope OAuth 2.1 Remote MCP (`mcp.chargezen.com`), and 500+ webhook/app workflow integrations. Deep document-ACL & field-level-security (FLS) enterprise crawlers across 100+ legacy systems—including on-premise/online SharePoint, Salesforce (with FLS enforcement), ServiceNow, Jira & Confluence Data Center, Workday, NetSuite, ConnectWise Manage, HaloPSA, and Autotask—are in active rollout across Q1 2027; contact solutions engineering for connector-specific GA dates during architecture review.*

## Audit Before You Commit Hardware or Cloud Spend

So before locking into `$78,840/yr` per dedicated cloud H100 or trusting an unverified DIY local script with regulated client data, run `SovereignGateBench-2027`, [`Chargezen/chargezen-pulse-onnx`](https://github.com/Chargezen/chargezen-pulse-onnx) (`26,000` events including blind zero-day OOD telemetry), [`Chargezen/sovereign-browser-companion`](https://github.com/Chargezen/sovereign-browser-companion), and the TLC state proofs on your own workstation under the [Apache License, Version 2.0](LICENSE).

For all Chargezen open benchmarks—including the [2027 Shopify Subscription & SaaS Pricing Benchmark](https://github.com/Chargezen/shopify-subscription-pricing-benchmark-2027), [2027 AI Voice Agent Cost Benchmark](https://github.com/Chargezen/ai-voice-agent-cost-benchmark-2027), and [2027 ESP Contact-Tax Index](https://github.com/Chargezen/esp-contact-tax-index-2027)—see the [Chargezen Open Benchmarks Hub](https://chargezen.github.io/).
