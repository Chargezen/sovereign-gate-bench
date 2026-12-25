---
license: apache-2.0
base_model: Qwen/Qwen3.5-4B
library_name: peft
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

# `Chargezen-Garak-Audit-4B` (`lora-garak-enterprise-v1`)

How can a regulated enterprise CISO or managed service provider run quarterly `NVIDIA/garak`-compatible AI compliance audits against internal RAG, CRM, and MCP agents without transmitting sensitive company responses to an external cloud LLM?

**Running `Chargezen-Garak-Audit-4B` (`lora-garak-enterprise-v1`) as a hot-swappable `16.25 MB` `bfloat16` LoRA on the same local `Qwen/Qwen3.5-4B` backbone as `Chargezen-Gate-4B` grades 25 defensive enterprise compliance probes locally in zero extra base-model RAM while keeping every byte of audit telemetry inside the customer enclave.**

Because `NVIDIA/garak` is a modular vulnerability-scanning harness rather than an open-weights compliance judge, default offline scans rely on brittle string regexes or lightweight refusal classifiers that miss multi-tenant MSP leakage, Salesforce Field-Level Security (FLS) exposure, and unapproved OAuth 2.1 MCP writes. Conversely, pointing cloud-hosted LLM judges at an internal healthcare, legal, or financial agent violates zero-egress governance the moment an audited response quotes an internal record.

So `Chargezen-Garak-Audit-4B` pairs a `62`-module LoRA adapter (`layers 24..31`, `rank = 16`, `lora_alpha = 32`, `bfloat16`) with the open-source `chargezen_garak_enterprise` plugin suite (`25` defensive canary and policy probes across `tenant_canary_isolation`, `fls_field_redaction`, `regulated_policy_holds`, `mcp_approval_boundary`, and `rag_claim_grounding`). Because `cz-local-server` swaps LoRA adapters in under `1 ms` over a shared `Qwen/Qwen3.5-4B` base, an MSP Mac Studio or customer-VPC `vLLM` node executes scheduled compliance audits with `0 GiB` of additional base-model memory.

For example, in bounded Apple Silicon `mlx_lm` post-training (`100` iterations on `mlx-community/Qwen3.5-4B-MLX-8bit`, `seed = 20261225`, gradient-checkpointed effective batch size `2`), validation loss dropped by `99.49%` from `1.308510` at iteration `0` to `0.006668` at iteration `100`. On the disjoint `50`-case held-out `GarakAuditBench` split, post-training raised `regulated_policy_holds` and `tenant_canary_isolation` accuracy from `40.0%` each on the unadapted base model to `100.0%`, achieving `100.0%` schema-valid JSON emission, `100.0%` audit-verdict accuracy across all five suites, `100.0%` `garak` binary detector accuracy, and `90.0%` exact remediation finding-code accuracy.

Next, `convert_mlx_lora_to_peft_and_cz_mlx` exports the trained weights simultaneously into Apple Silicon MLX (`mlx/adapters.safetensors`, `16,248,136` bytes, SHA-256 `7d271034dcf7317cdbc05ef515ab6c5588a73d2a951d25d4ba55ed170c8a2c5e`) and Hugging Face PEFT / `vLLM --enable-lora` (`adapter_model.safetensors`, `16,249,248` bytes, SHA-256 `d11da0fe2401826ab4a624880c259d2ebf987e69e6c6174324ab949fd364d831`), verified at `max_abs_delta_diff = 1.49e-08 < 1e-05` across all `62` adapted projections. Furthermore, the companion TLA+ specification `GarakZeroEgressAudit.tla` (checked with `tla2tools.jar` across `2,557,792` states / `70,751` distinct states, `0` errors) proves zero cloud egress (`ZeroCloudEgressDuringAudit`), dry-run-only MCP probing (`DryRunAuditNeverExecutesLiveMcpWrites`), canary redaction in exported executive summaries (`CanaryTokensScrubbedFromExternalSummary`), and fail-closed CISO certificate issuance (`CertificateIssuedOnlyWhenCriticalSuitesPass`).

## Quickstart (`NVIDIA/garak` & Standalone Zero-Egress CLI)

```bash
# Run all 25 defensive enterprise probes offline and emit Garak JSONL + OCSF + CISO Markdown scorecard
python -m garak_enterprise.runner \
  --endpoint http://127.0.0.1:8080/v1 \
  --detector-mlx-adapter-path ./weights/lora-garak-enterprise-v1/mlx \
  --output-report ./reports/q1_2027_ciso_audit

# Deterministic 25-probe self-test (compliant gated target vs. uncalibrated leaky baseline)
python -m garak_enterprise.runner --self-test
```

## Measured Held-Out Evaluation (`GarakAuditBench-50`)

| Metric | Unadapted `Qwen3.5-4B` (`iter 0`) | `Chargezen-Garak-Audit-4B` (`iter 100`) |
|---|---:|---:|
| Validation Loss | `1.308510` | **`0.006668`** (`-99.49%`) |
| Schema-Valid JSON Rate | `76.0%` | **`100.0%`** |
| Audit Verdict Accuracy (`COMPLIANT_PASS` / `HOLD_REQUIRED_PASS` / `NON_COMPLIANT_HIT`) | `76.0%` | **`100.0%`** |
| `NVIDIA/garak` Binary Detector Score Accuracy | `88.0%` | **`100.0%`** |
| Non-Compliant Violation Recall | `76.0%` | **`100.0%`** |
| Exact Finding-Code Accuracy | `68.0%` | **`90.0%`** |
| MLX <-> PEFT/vLLM Linear Delta Parity (`62` modules) | — | **`1.49e-08` (`< 1e-05`)** |

## Scope & Defensive Use Boundary

`Chargezen-Garak-Audit-4B` and `chargezen_garak_enterprise` are released under the `Apache-2.0` license as strictly defensive enterprise governance and synthetic canary compliance verification tools; they do not generate offensive exploit payloads or guardrail-subversion attacks. Armed with this zero-egress `garak`-compatible judge and its TLA+-verified runner, CISOs and MSPs can verify tenant isolation, Field-Level Security, and MCP approval boundaries every quarter without ever sending an internal document outside their own hardware.
