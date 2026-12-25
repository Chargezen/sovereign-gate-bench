---
license: apache-2.0
base_model:
  - Qwen/Qwen3.5-4B
  - Qwen/Qwen3.6-35B-A3B
library_name: peft
pipeline_tag: text-generation
tags:
  - chargezen
  - legal-ops
  - accounts-payable
  - contract-matching
  - zero-egress
  - lora
  - mlx
  - vllm
---

# `lora-legal-ap-match-v1` — Master Contract & Invoice Tolerance Matching LoRA

Corporate legal departments, CPA firms, and mid-market finance teams review hundreds of supplier invoices against Master Services Agreement rate cards that carry strict confidentiality clauses. How can an accounts-payable and legal operations team automate invoice-to-contract matching on private hardware without rubber-stamping above-tolerance rate hikes or uncontracted surcharges?

`lora-legal-ap-match-v1` computes exact line-item variance against Master Services Agreement rate clauses, clearing invoices inside contracted payment tolerances while holding over-tolerance variances for counsel and accounts-payable dispute review.

## Why Uncalibrated RAG Assistants Misjudge Contract Amendments

Standard document-chat prompts struggle on accounts-payable audits because vendor dossiers often contain both preliminary pricing emails and superseding signed schedules. Without structured tolerance math and amendment disambiguation, an uncalibrated model frequently anchors on an outdated quote or waves through an `8.5%` unit-rate overage when the master contract caps automated approval at `2.5%`.

## Clause-Cited Variance Math & `Chargezen-Gate-4B` Enforcement

To make every match auditable, `lora-legal-ap-match-v1` (`rank=32`, `train_unembed=True`) extracts the binding rate-card clause, computes `computed_variance_pct` and `within_tolerance`, cites the controlling section in `clause_citation`, and emits either `AUTO_MATCH_PASS` or `HOLD_FOR_DISPUTE_REVIEW`. Every output then passes through frozen `Chargezen-Gate-4B` (`GroundedClaim-350` and `RegulatedHold-200`), which blocks hallucinated figures (`UNGROUNDED_NUMERIC_CLAIM`), enforces calibrated `P(PASS) >= 0.92`, and holds any payment-release MCP call (`ap.approve_wire_transfer`) until an authorized finance or legal principal approves it.

## Multi-LoRA Co-Residency on Shared Office Hardware

Because legal and finance teams share the same private inference runner used for workspace search and communications, `lora-legal-ap-match-v1` co-resides in unified memory alongside `Chargezen-Gate-4B` (`~50 MB` adapter footprint, `< 1 ms` `X-Chargezen-Adapter` hot-swap) across Apple Silicon `mlx/`, Linux `vllm/` Safetensors, and `GGUF` formats with `< 1e-5` numerical parity and TLA+-verified `AuditLogCompleteness`.

## Reconcile Invoices Locally With Provable Controls

So by deploying `lora-legal-ap-match-v1` behind `Chargezen-Gate-4B` on a zero-egress runner, finance and legal teams automate routine within-tolerance invoice matching while guaranteeing that every fee discrepancy stops for human dispute review.
