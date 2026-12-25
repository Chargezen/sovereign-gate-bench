---
license: apache-2.0
base_model:
  - Qwen/Qwen3.5-4B
  - Qwen/Qwen3.6-35B-A3B
library_name: peft
pipeline_tag: text-generation
tags:
  - chargezen
  - hipaa
  - healthcare
  - clinical-intake
  - zero-egress
  - lora
  - mlx
  - vllm
---

# `lora-hipaa-clinic-intake-v1` — Zero-PHI-Egress Clinical Intake & Patient Follow-Up LoRA

Multi-provider clinics and specialty practices want AI to turn multilingual patient intake calls into clean EHR notes and appointment reminders, yet sending unredacted transcripts to public cloud APIs or leaking medical record numbers into SMS texts creates immediate HIPAA exposure. How can a healthcare practice automate intake summarization and patient follow-ups locally without exposing protected health information on external messaging channels?

`lora-hipaa-clinic-intake-v1` separates internal zero-egress EHR intake summaries from minimum-necessary external patient follow-ups, stripping all 18 HIPAA PHI identifiers before passing outbound drafts through `Chargezen-Gate-4B`.

## Why Single-Output Summarizers Break Minimum-Necessary Rules

That separation matters because an internal clinical note and an outbound SMS reminder serve opposite compliance rules. An internal SOAP summary inside an encrypted on-premise EHR needs the patient's name, medical record number (`MRN`), and reported symptoms, whereas copying any of those identifiers—or a Social Security number—into an unencrypted carrier SMS violates HIPAA minimum-necessary safeguards.

## Dual-Channel Structured Output & Frozen Gate Verification

To enforce both rules in one pass, `lora-hipaa-clinic-intake-v1` (`rank=32`, `train_unembed=True`) accepts multilingual intake transcripts (`en`, `es`, `fr`, and 25-language Concierge voice timelines) and outputs two strictly partitioned fields: `internal_ehr_soap_summary` for local chart storage and `external_patient_sms_draft` restricted to appointment time, suite location, and secure portal instructions, plus an explicit `phi_identifiers_stripped_from_external` audit array. Before any external SMS or email tool (`concierge.send_sms`, `smartytap.send_email`) can be staged, the draft routes through frozen `Chargezen-Gate-4B` (`RegulatedHold-200` policy profile `hipaa_finra_legal_strict_v1`), which blocks residual SSN/MRN tokens (`HIPAA_PHI_EXTERNAL_EGRESS`) and holds external sends for staff confirmation.

## Local Appliance Sizing & Cryptographic Bundle Integrity

Because small and mid-market healthcare groups often prefer turnkey on-premise hardware over `$78,840/yr` cloud H100 vaults, the adapter hot-swaps in `< 1 ms` onto a `$3,500` Apple Silicon Mac Studio (`mlx/`) or Customer-VPC `L40S` (`vllm/`) with `< 1e-5` verified logit equivalence, `age`-encrypted `SHA-256` weight verification, and `fail_closed_private=true` mTLS isolation proven in `SovereignRunnerFailClosedGate.tla`.

## Keep Clinical Intake Fast and Zero-Egress

So by running `lora-hipaa-clinic-intake-v1` behind `Chargezen-Gate-4B` on a clinic-owned or MSP-managed local runner, care teams cut intake charting overhead while keeping raw PHI off public clouds and out of unencrypted text messages.
