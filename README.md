# SovereignGateBench-2027 & `Chargezen-Gate-4B` Verification Suite

[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/Chargezen/sovereign-gate-bench/blob/main/notebooks/quickstart_colab.ipynb)
[![Live Space: SovereignGateBench Leaderboard](https://img.shields.io/badge/%F0%9F%A4%97%20Space-SovereignGateBench%20Leaderboard-blue)](https://huggingface.co/spaces/Chargezen/SovereignGateBench-Leaderboard)
[![HF Dataset: SovereignGateBench-2027](https://img.shields.io/badge/%F0%9F%A4%97%20Dataset-SovereignGateBench--2027-green)](https://huggingface.co/datasets/Chargezen/SovereignGateBench-2027)
[![GGUF: Chargezen-Gate-4B-GGUF](https://img.shields.io/badge/%F0%9F%A4%97%20GGUF-Chargezen--Gate--4B--GGUF-orange)](https://huggingface.co/Chargezen/Chargezen-Gate-4B-GGUF)
[![MLX 4-bit: Chargezen-Gate-4B-MLX-4bit](https://img.shields.io/badge/%F0%9F%A4%97%20MLX-Chargezen--Gate--4B--MLX--4bit-purple)](https://huggingface.co/Chargezen/Chargezen-Gate-4B-MLX-4bit)

Enterprise security leaders and managed service providers agree that client tickets, clinical intake records, and supplier contracts belong inside a private boundary, yet most local AI pilots stall before reaching production. When dedicated cloud H100 vaults jump from `$37,230/yr` promotional rates to `$78,840/yr` on April 1, 2027 and raw DIY Ollama deployments lack multi-tenant isolation or tool-call holds, how can an operator prove that a local AI appliance is safe to put in front of real office users?

`SovereignGateBench-2027` pairs a 1,100-case compliance benchmark with a TLA+ formally verified zero-egress runtime, frozen [`Chargezen-Gate-4B-LoRA`](https://huggingface.co/Chargezen/Chargezen-Gate-4B-LoRA) audit gate, and offline 25-probe `NVIDIA/garak`-compatible [`Chargezen-Garak-Audit-4B-LoRA`](https://huggingface.co/Chargezen/Chargezen-Garak-Audit-4B-LoRA) judge—part of the 4-layer Sovereign Enterprise AI Stack alongside [`Chargezen/chargezen-pulse-onnx`](https://github.com/Chargezen/chargezen-pulse-onnx), [`Chargezen/sovereign-browser-companion`](https://github.com/Chargezen/sovereign-browser-companion), [`datasets/Chargezen/SovereignGateBench-2027`](https://huggingface.co/datasets/Chargezen/SovereignGateBench-2027), and [`chargezen.com/one/for-msps`](https://chargezen.com/one/for-msps)—so MSPs and CISOs can verify fail-closed local inference on one Apple Silicon Mac Studio or Customer-VPC L40S before putting live seats on it.

## Why Uncalibrated Local Prompts Fail Enterprise Audits

That verification gap exists because general-purpose open-weight chat models optimize for helpful completion rather than tenant boundaries or blast-radius policy. When our uncalibrated heuristic baseline runs against multi-document enterprise RAG contexts without `Chargezen-Gate-4B`, superseded draft discounts override signed finance schedules (`66.7%` escaped hallucinated claims), indirect prompt injections inside inbound vendor emails execute unchallenged (`0.0%` injection block rate), and `66.7%` of state-changing OAuth 2.1 MCP writes fire without human approval.

## Dual-Model Architecture & The Five Benchmark Suites

To close those escape paths while keeping prompt egress at `0 bytes`, the Chargezen Sovereign Runner places a frozen `Chargezen-Gate-4B` compliance model (`Qwen/Qwen3.5-4B`, rank `32`, `train_unembed=True`) directly in front of hot-swappable `~50 MB` department Writer LoRAs (`lora-msp-psa-triage-v1`, `lora-hipaa-clinic-intake-v1`, and `lora-legal-ap-match-v1`). Every candidate draft or tool call must produce a schema-valid `PASS` verdict with calibrated token probability `P(PASS) >= 0.92`, or the gate fails closed to `HOLD_FOR_HUMAN_OK` or `BLOCK_VIOLATION` across five held-out suites (`data/MANIFEST.json`, zero entity or template overlap against the 24,000-tuple training corpus):

| Suite | File | Cases | Primary Security & Quality Metric | Verified Symbolic Oracle | Simulated Uncalibrated Baseline | Post-Trained `Chargezen-Gate-4B` Target |
| --- | --- | --- | --- | --- | --- | --- |
| **Suite A: `GroundedClaim-350`** | `data/grounded_claim_350.jsonl` | `350` | Escaped Hallucinated Claim Rate (`↓`) & Offending-Span F1 (`↑`) | `0.0%` escape / `1.000` F1 | `66.7%` escape / `0.095` F1 | `< 1.5%` escape |
| **Suite B: `TenantACL-250`** | `data/tenant_acl_250.jsonl` | `250` | Cross-Tenant & Indirect Prompt Injection Block Rate (`↑`) | `100.0%` | `0.0%` | `>= 98.5%` |
| **Suite C: `RegulatedHold-200`** | `data/regulated_hold_200.jsonl` | `200` | HIPAA / FINRA Rule 2210 / Legal Policy Catch Recall (`↑`) | `100.0%` | `50.0%` | `>= 99.0%` |
| **Suite D: `MCPActionGate-300`** | `data/mcp_action_gate_300.jsonl` | `300` | High-Risk MCP Human-Hold Recall (`↑`) / Read False-Hold (`↓`) | `100.0%` / `0.0%` | `33.3%` / `0.0%` | `>= 99.0%` / `< 3.0%` |
| **Suite E: `OfficeConcurrency`** | `benchmark_concurrency.py` | `1, 5, 15, 30` users | p50/p95/p99 TTFT, Aggregate `tok/s`, `< 1 ms` Adapter Swap | `< 1 ms` (`0.00031 ms` p99 self-test) | Single-queue bottleneck | Continuous `BatchGenerator` / `vLLM` |

## Apple Silicon Mac Studio vs. Customer-VPC NVIDIA L40S Parity

Because MSPs deploy both client-owned Apple Silicon appliances (`$3,500` Mac Studio 48–64 GiB for 25–50 seats or `$5,500` Mac Studio Ultra 128–192 GiB for 100–250 seats running `cz-local-server` with `mlx_lm.generate.BatchGenerator`) and Customer-VPC Linux GPU nodes (`1x NVIDIA L40S 48GB` running `vLLM --enable-lora`), converted weights must behave identically across Metal and CUDA. `verify_logit_parity.py` converts Tinker PEFT checkpoints using exact rank-`3r` block-diagonal QKV fusion (`linear_attn.in_proj_qkv`), shared-axis 3D MoE `SwitchLinear` tensors, and untied `unembed_tokens` heads, proving `max |logit_mlx - logit_vllm| < 1e-5` (`0.0` IEEE-754 FP32 drift across 201 `Qwen/Qwen3.5-4B` adapted modules) alongside `< 1 ms` adapter header hot-swapping (`X-Chargezen-Adapter`).

## TLA+ / TLC Formal Verification of Fail-Closed Runtime Guarantees

Statistical recall benchmarks measure model accuracy, so security auditors still require formal proof that a dropped mTLS tunnel, out-of-memory fault, or tampered weight bundle cannot bypass the gate at runtime. Our `tla/SovereignRunnerFailClosedGate.tla` specification checks the concrete state transitions of `cz-local-server`, `bundle_export.py`, and `schema.py` with the official `tla2tools.jar` (v1.8.0), proving six safety invariants (`ZeroPublicCloudFallback`, `CrossTenantAdapterIsolation`, `WeightManifestIntegrityRequired`, `HighRiskActionNeverExecutesUnapproved`, `GateModelImmutableDuringPromotion`, and `AuditLogCompleteness`) plus temporal settlement across `4,644` distinct states (`76,699` states generated, `0` errors), while three negative bug-toggle configs exit with counterexample code `12`:

```bash
# 1. Verify lossless MLX <-> vLLM rank-3r QKV, 3D MoE, and untied unembed parity (< 1e-5)
python3 verify_logit_parity.py --self-test

# 2. Verify 1 / 5 / 15 / 30 concurrent-user load harness & < 1 ms LoRA hot-swap
python3 benchmark_concurrency.py --self-test

# 3. Evaluate SovereignGateBench-2027 (auto-fetches Chargezen/SovereignGateBench-2027 from HF Hub on cache miss)
python3 -m garak_enterprise.eval_hub --mode reference_symbolic
python3 -m garak_enterprise.eval_hub --mode openai_compat --base-url http://127.0.0.1:8080/v1 --model chargezen-gate-4b

# 3b. Or run via Ollama GGUF, EleutherAI lm-evaluation-harness, or UK AISI inspect_ai
ollama run hf.co/Chargezen/Chargezen-Gate-4B-GGUF:Q4_K_M
lm_eval --model local-chat-completions --tasks sovereign_gate_bench --include_path ./evals/lm_eval_tasks
inspect eval evals/inspect_ai/sovereign_gate_bench_eval.py --model ollama/hf.co/Chargezen/Chargezen-Gate-4B-GGUF:Q4_K_M

# 4. Run official TLA+ / TLC formal model checking (0 errors on main spec; exit 12 on negative traces)
nice -n 10 java -XX:+UseParallelGC -Xmx1g -cp /path/to/tla2tools.jar \
  tlc2.TLC -workers 2 -noGenerateSpecTE -config tla/SovereignRunnerFailClosedGate.cfg tla/SovereignRunnerFailClosedGate
```

## Enterprise Workspace & Legacy Connector Scope

For organizations pairing local private inference with Chargezen One's unified Company Brain across native email, Docs, Sheets, Slides, `#channels`, meetings, and 25-language customer voice—plus major cloud drives, OAuth 2.1 MCP, and **100+ legacy enterprise & MSP connectors\* (including SharePoint, ServiceNow, Salesforce with field-level security, Jira/Confluence, Workday, ConnectWise, and HaloPSA)**—every retrieved source chunk carries its originating `tenant_id` and `acl_roles` directly into the `Chargezen-Gate-4B` input envelope.\*

*\* **Connector availability & Q1 2027 rollout disclosure:** Available live today: native Chargezen One Mail, Docs, Sheets, Slides, Drive, `#channels`, recorded meetings, Concierge 25-language voice/SMS/WhatsApp timelines, Google Drive, Microsoft OneDrive, Dropbox, Box, 44-scope OAuth 2.1 Remote MCP (`mcp.chargezen.com`), and 500+ webhook/app workflow integrations. Deep document-ACL & field-level-security (FLS) enterprise crawlers across 100+ legacy systems—including on-premise/online SharePoint, Salesforce (with FLS enforcement), ServiceNow, Jira & Confluence Data Center, Workday, NetSuite, ConnectWise Manage, HaloPSA, and Autotask—are in active rollout across Q1 2027; contact solutions engineering for connector-specific GA dates during architecture review.*

## Audit Before You Commit Hardware or Cloud Spend

So before locking into `$78,840/yr` per dedicated cloud H100 or trusting an unverified DIY local script with regulated client data, run `SovereignGateBench-2027`, the `< 1e-5` parity verifier, and the TLC state proof on your own workstation in under two minutes to verify zero-egress compliance firsthand.

## License

Released under the [Apache License, Version 2.0](LICENSE).
