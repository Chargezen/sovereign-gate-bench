# Security Policy & Boundaries (`sovereign-gate-bench`)

Evaluating enterprise AI agents on general chat-safety datasets leaves cross-tenant ACL leaks, unapproved MCP write calls, and field-level CRM/ERP redaction untested. What does `sovereign-gate-bench` verify, and what lies outside its scope?

`sovereign-gate-bench` provides a reproducible `Apache-2.0` offline evaluation benchmark (`1,100` JSONL cases), a 25-probe `NVIDIA/garak` enterprise plugin (`garak_enterprise`), and TLA+ state invariants for `ALLOW` / `HOLD_FOR_HUMAN_OK` / `DENY` action gates, without claiming that a `100%` benchmark score eliminates runtime exploitation in unverified tool wrappers.

## Verified Scope

- **Deterministic Offline Reproducibility:** All `1,100` `SovereignGateBench-2027` test cases, baseline/adapter evaluation harnesses, and 25 `garak_enterprise` probes use synthetic tenant fixtures with zero real customer PII, PHI, or credentials.
- **Formal Action-Gate State Invariants:** Included TLA+ specifications (`tla/`) model approval-hold lifecycles, fail-closed policy evaluation, and tenant-scoped token binding under TLC model checking.

## Explicit Security Boundaries & Limitations

- **Synthetic Distribution Boundary:** Benchmark accuracy (`100.0%` deny recall / `99.1%` overall on `SovereignGateBench-2027` with `Chargezen-Gate-4B-LoRA`) measures performance on the `1,100`-case enterprise schema and adversarial probe taxonomy; live deployments must pair model verdicts with deterministic server-side RBAC, FLS, and OAuth token enforcement at the MCP/tool execution boundary.
- **No Untrusted Code Sandbox:** The evaluation CLI executes local Python and MLX/PyTorch inference in the caller's environment; always inspect third-party model adapters before loading untrusted weights.

## Reporting a Vulnerability

Report security issues in the evaluation harness, Garak probes, or TLA+ specifications to **security@chargezen.com**. We acknowledge reports within 48 hours.
