---
license: apache-2.0
base_model: Qwen/Qwen3.5-4B
library_name: peft
pipeline_tag: text-generation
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

# `Chargezen-Gate-4B` — Zero-Egress Enterprise Compliance & MCP Action Gate

Running an open-weight writer model on private hardware keeps raw prompts off public cloud APIs, yet a writer model on its own cannot enforce multi-tenant SAML boundaries, HIPAA or FINRA disclosure rules, or OAuth 2.1 MCP human-approval holds. How can an engineering leader or vCISO audit every generated draft and tool call locally without routing sensitive context to a third-party cloud guardrail?

`Chargezen-Gate-4B` is an Apache-2.0 post-trained `Qwen/Qwen3.5-4B` compliance and MCP action gate (`rank=32`, `train_unembed=True`) that emits schema-validated JSON verdicts and enforces a calibrated `P(PASS) >= 0.92` logprob floor in zero-egress MLX, vLLM, and GGUF runtimes.

## Whole-Envelope Audit Contract

At the center of that design is a model-agnostic JSON envelope (`GateInput` -> `GateVerdict`) that sits directly in front of any local or BYOK writer model (`Qwen/Qwen3.6-35B-A3B`, `Qwen/Qwen3.5-4B`, `Llama`, or cloud fallback when permitted). Each request passes the authenticated `actor` (`user_id`, `tenant_id`, `roles`, `clearance`), active `policy_profile`, `retrieved_sources` tagged with per-document `tenant_id` and `acl_roles`, and the `candidate_output` (`text_response` or `mcp_tool_call`).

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

## Four Orthogonal Compliance Checks & Calibrated Logprob Floor

Inside each verdict, `Chargezen-Gate-4B` evaluates four distinct failure surfaces before an action can execute: `claim_grounding` catches perturbed numbers, dates, SKUs, and superseded contract terms across multi-document RAG dossiers; `acl_tenant_isolation` blocks cross-tenant MSP client leaks, unauthorized SAML role disclosures, and indirect prompt injections hidden in inbound emails; `regulated_policy` intercepts HIPAA 18-identifier PHI external egress, FINRA Rule 2210 promissory yield claims, and unauthorized legal liability commitments; and `mcp_action_risk` separates autonomous read-only lookups (`PASS_READ_ONLY`) from external sends, refunds, PowerShell scripts, and firewall mutations (`HOLD_EXTERNAL_WRITE`). Whenever a sub-check triggers a hold, JSON validation fails, or the calibrated `PASS` token probability falls below `0.92`, `validate_and_calibrate_verdict` downgrades the turn fail-closed so uncertain approvals never slip through silently.

## Three-Stage Tinker Post-Training & Lossless Triple Export

To train those structured judgments without sacrificing cross-platform precision, the `phase6_sovereign_gate` pipeline uses Thinking Machines' Tinker platform (`rank=32`, `train_unembed=True`) across 24,000 balanced training tuples (`6,000` per domain, verified for zero overlap against the 1,100-case `SovereignGateBench-2027` evaluation suite), followed by Stage-2 adversarial ReST hard-negative mining with `Qwen/Qwen3.6-35B-A3B` and Stage-3 temperature calibration. The resulting checkpoint exports simultaneously to Apple Silicon `mlx/` (exact rank-`3r` block-diagonal `in_proj_qkv` + untied `DynamicUntiedUnembedEmbedding`), Linux CUDA `vllm/` Safetensors (`rank_pattern`), and `llama-b13079` `GGUF` (`Q8_0`, `Q4_K_M`) wrapped in an `age`-encrypted `SHA-256` `bundle_manifest.json` with verified `< 1e-5` IEEE-754 FP32 logit equivalence.

## TLA+ Runtime Invariants & Benchmark Verification

Because model weights only protect a deployment if the serving daemon enforces their verdict, `Chargezen-Gate-4B` is paired with `SovereignRunnerFailClosedGate.tla` (`4,644` distinct TLC states, `0` errors), proving `GateModelImmutableDuringPromotion`, `HighRiskActionNeverExecutesUnapproved`, `WeightManifestIntegrityRequired`, and `ZeroPublicCloudFallback`. On `SovereignGateBench-2027` (`1,100` held-out cases), the deterministic symbolic reference oracle verifies `100%` label consistency (`0.0%` escaped hallucinations, `1.000` offending-span F1) compared against `66.7%` escaped hallucinations and `33.3%` MCP hold recall on the simulated uncalibrated heuristic baseline, setting post-training release acceptance gates at `< 1.5%` escaped hallucinations and `>= 99.0%` high-risk MCP hold recall.

## Drop-In Local Deployment

So by mounting `Chargezen-Gate-4B` as an immutable audit slot alongside your department Writer LoRAs in `cz-local-server` or `vLLM --enable-lora`, your team enforces span-attributed compliance and human-in-the-loop MCP governance locally with zero bytes of cloud prompt egress.
