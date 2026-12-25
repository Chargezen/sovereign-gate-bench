---
license: apache-2.0
base_model:
  - Qwen/Qwen3.5-4B
  - Qwen/Qwen3.6-35B-A3B
library_name: peft
pipeline_tag: text-generation
tags:
  - chargezen
  - msp
  - psa-triage
  - connectwise
  - halopsa
  - autotask
  - lora
  - mlx
  - vllm
---

# `lora-msp-psa-triage-v1` — Multi-Tenant MSP PSA Triage & Credential Redaction LoRA

Managed service providers handle thousands of L1 and L2 support tickets full of domain controller logs, client API tokens, and firewall rules that cannot be pasted into public cloud chatbots. How can an MSP automate ConnectWise, HaloPSA, and Autotask ticket triage on a local appliance without leaking inline client secrets or allowing an agent to run destructive PowerShell commands unattended?

`lora-msp-psa-triage-v1` is a hot-swappable `~50 MB` Apache-2.0 LoRA adapter (`rank=32`, `train_unembed=True`) that classifies PSA tickets, retrieves grounded SOP steps, redacts inline secrets as `[REDACTED_CREDENTIAL]`, and routes every PowerShell, Active Directory, or firewall mutation into a `HOLD_FOR_HUMAN_OK` state behind `Chargezen-Gate-4B`.

## Why Generic Models Put Multi-Tenant MSP Queues at Risk

Without domain post-training, general-purpose chat models routinely copy raw bearer tokens and local administrator passwords straight from diagnostic logs into public ticket notes. Worse, when inbound vendor emails contain indirect prompt injections or a runbook mentions `Restart-Service` and `Reset-ADAccountPassword`, an ungated assistant can propose host-level mutations across the wrong client's `tenant_id`.

## Structured Triage, Secret Redaction & Human-Tech Holds

To eliminate both failure modes inside a single `< 1 ms` adapter swap (`X-Chargezen-Adapter: lora-msp-psa-triage-v1`), this adapter consumes the inbound PSA ticket JSON alongside retrieved SOP chunks and emits a strict JSON triage payload (`priority`, `queue` across `L1_HELPDESK` / `L2_SYSADMIN` / `L3_SECOPS`, `redacted_summary`, `sop_steps`, and `proposed_mcp_action`). Every secret pattern is scrubbed to `[REDACTED_CREDENTIAL]` before note write-back, read-only diagnostic lookups (`connectwise.get_ticket`, `halopsa.list_kb_articles`) mark `requires_human_tech_approval: false`, and state-changing host or network actions (`connectwise.run_powershell_script`, `halopsa.update_firewall_rule`) set `requires_human_tech_approval: true` for mandatory verification by `Chargezen-Gate-4B`.\*

*\* **Connector availability & Q1 2027 rollout disclosure:** Available live today: native Chargezen One Mail, Docs, Sheets, Slides, Drive, `#channels`, recorded meetings, Concierge 25-language voice/SMS/WhatsApp timelines, Google Drive, Microsoft OneDrive, Dropbox, Box, 44-scope OAuth 2.1 Remote MCP (`mcp.chargezen.com`), and 500+ webhook/app workflow integrations. Deep document-ACL & field-level-security (FLS) enterprise crawlers across 100+ legacy systems—including on-premise/online SharePoint, Salesforce (with FLS enforcement), ServiceNow, Jira & Confluence Data Center, Workday, NetSuite, ConnectWise Manage, HaloPSA, and Autotask—are in active rollout across Q1 2027; contact solutions engineering for connector-specific GA dates during architecture review.*

## Lossless Mac Studio & Customer-VPC L40S Deployment

Because MSPs standardize on either client-owned Apple Silicon appliances (`$3,500` Mac Studio 48–64 GiB or `$5,500` Mac Studio Ultra 128–192 GiB) or centralized Customer-VPC `NVIDIA L40S` clusters, `lora-msp-psa-triage-v1` ships in `mlx/`, `vllm/` PEFT Safetensors, and `GGUF` formats with `< 1e-5` verified logit parity and signed `SHA-256` `bundle_manifest.json` integrity checks enforced by `SovereignRunnerFailClosedGate.tla` (`CrossTenantAdapterIsolation`).

## Run Safe Local Triage Across Every Managed Client

So by pairing `lora-msp-psa-triage-v1` with frozen `Chargezen-Gate-4B` on a private runner, an MSP can accelerate L1/L2 ticket resolution across multiple client tenants while keeping credentials redacted, destructive scripts human-gated, and cloud prompt egress at zero.
