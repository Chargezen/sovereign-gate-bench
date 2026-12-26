# Launch Posts: Hugging Face Community Blog, `r/LocalLLaMA`, & `r/cybersecurity`

All three posts pass the 9-point *Basic Shapes of Writing* Fit Test (`Question -> Proposition -> Shape -> Order -> Support -> Links -> First sentences -> Resolution -> Evidence`) and reference only verified live `Apache-2.0` assets.

---

## 1. Hugging Face Community Article (`huggingface.co/new-blog`)

**Title:** Zero-Egress Enterprise AI Governance: Open-Sourcing `Qwen3.5-4B` Compliance & `NVIDIA/garak` Audit Gates (`GGUF`, `MLX-4bit`, `PEFT`) + a `< 3 ms` `10M` Dual-ONNX CPU MCP Scanner

Running an open-weight writer model on local hardware keeps raw prompts off third-party cloud APIs, yet an unguarded local model still leaks cross-tenant RAG documents, cites superseded contract numbers, and fires state-changing OAuth 2.1 MCP writes without human approval. How can security and ML engineers enforce multi-tenant ACL boundaries, Shadow-AI paste DLP, and `NVIDIA/garak` compliance audits locally without sending a single byte of sensitive context to a cloud guardrail?

**Today we are open-sourcing the Chargezen Sovereign Enterprise AI Security Stack under `Apache-2.0`—combining a `10.04M`-parameter `< 3 ms` CPU dual-ONNX telemetry classifier (`Chargezen-Pulse-10M-ONNX`), post-trained `Qwen/Qwen3.5-4B` runtime compliance and `garak` audit checkpoints in `GGUF`, `MLX-4bit`, and `PEFT` formats, two held-out benchmarks (`SovereignGateBench-2027` and `AgentSOCBench-2027`), and five TLA+ formal specifications.**

Because multi-step reconnaissance and slow-drip MCP exfiltration look benign when scored one packet at a time, Layer 0 (`Chargezen/Chargezen-Pulse-10M-ONNX`) splits CPU inference into a quantized dilated-Conv1D + Transformer event encoder (`12.84 MB` INT8) and a `2,048`-byte recurrent entity state step (`512` FP32 floats per `(tenant_id, entity_id)`). Across the `4,000` held-out test events of `Chargezen/AgentSOCBench-2027` (`22,000` PII-redacted events total), that recurrent state raises mid-chain slow-drip recall from `0.00%` (stateless) to `100.00%` at `2.27 ms` median single-thread CPU latency with `0 / 800` false auto-blocks on high-rate benign automation bursts.

So once wire-level telemetry clears Layer 0, `Chargezen-Gate-4B` (`LoRA`, `Chargezen-Gate-4B-GGUF`, and `Chargezen-Gate-4B-MLX-4bit`) evaluates the complete RAG and tool-call envelope (`actor`, ACL-tagged `retrieved_sources`, and `candidate_output`) across four orthogonal checks: `claim_grounding`, `acl_tenant_isolation`, `regulated_policy` (HIPAA 18-identifier PHI, FINRA Rule 2210), and `mcp_action_risk`. Whenever a sub-check flags an external write or calibrated `PASS` probability drops below `0.92`, the TLA+-verified runtime (`4,644` distinct TLC states, `0` errors) downgrades fail-closed to `HOLD_FOR_HUMAN_OK` or `BLOCK_VIOLATION`.

Next, to let CISOs and managed service providers certify those controls quarterly without cloud judge egress, `Chargezen-Garak-Audit-4B` (`LoRA`, `GGUF`, and `MLX-4bit`) grades 25 defensive `NVIDIA/garak`-compatible canary, Field-Level Security, and dry-run MCP boundary probes locally. On the held-out `GarakAuditBench-50` split, bounded post-training cut validation loss by `99.49%` (`1.308510 -> 0.006668`) and lifted audit-verdict accuracy from `76.0%` on unadapted `Qwen/Qwen3.5-4B` to `100.0%` (`100.0%` `garak` binary detector accuracy, `70,751` distinct TLC states proving zero cloud egress and automatic canary redaction).

For example, you can test the entire stack in under two minutes right from `Ollama`, `mlx_lm`, `EleutherAI/lm-evaluation-harness`, `inspect_ai`, or our two live `cpu-basic` Spaces:

```bash
# 1. Run merged Q4_K_M GGUF gates directly via Ollama
ollama run hf.co/Chargezen/Chargezen-Gate-4B-GGUF:Q4_K_M
ollama run hf.co/Chargezen/Chargezen-Garak-Audit-4B-GGUF:Q4_K_M

# 2. Score MCP / WAF / IAM / RMM telemetry in < 3 ms on CPU (zero PyTorch required)
pip install "git+https://github.com/Chargezen/chargezen-pulse-onnx.git"
python -c 'from chargezen_pulse import PulseSidecarEngine; e = PulseSidecarEngine.from_pretrained(); print(e.onnx_dir)'
```

- **Live Scanner Space:** `https://huggingface.co/spaces/Chargezen/Sovereign-Paste-DLP-and-MCP-Scanner`
- **Leaderboard & 1,100-Case Explorer Space:** `https://huggingface.co/spaces/Chargezen/SovereignGateBench-Leaderboard`
- **Full Collection (`Apache-2.0`):** `https://huggingface.co/Chargezen`

Pull the `GGUF`, `MLX-4bit`, `PEFT`, or `ONNX` weights into your own loopback enclave and benchmark your local models against `SovereignGateBench-2027` and `AgentSOCBench-2027` today with zero bytes of cloud prompt egress.

---

## 2. `r/LocalLLaMA` Release Post

**Title:** `[Release] Apache-2.0 Qwen3.5-4B Compliance & NVIDIA/garak Audit Gates (GGUF Q4_K_M/Q8_0/F16 + MLX-4bit + PEFT) + 10M Dual-ONNX <3ms CPU MCP Telemetry Classifier`

Most local LLM discussions stop once `llama-server`, `Ollama`, or `mlx_lm` is serving tokens privately—until a team connects multi-tenant RAG documents and OAuth MCP write tools and discovers that general chat models happily cite superseded draft discounts or fire external tool calls unapproved. How do you put a deterministic, zero-egress compliance gate and quarterly `garak` auditor in front of a local writer model without adding a second 30B model or calling a cloud guardrail API?

We just released our full zero-egress governance stack under **`Apache-2.0`**—including pre-merged `GGUF` (`Q4_K_M`, `Q8_0`, `F16`), Apple Silicon `MLX-4bit` (`~2.56 GB` peak memory at `98.6 tok/s` on M5 Pro), `PEFT` LoRAs on `Qwen/Qwen3.5-4B`, a `10.04M`-parameter INT8 CPU ONNX streaming classifier, and `1,100` + `22,000` held-out benchmark cases.

Because `Qwen3.5-4B` combines Gated DeltaNet linear attention with full attention layers, a compact `4.2B` gate (`Chargezen-Gate-4B`) and `16.25 MB` hot-swappable `NVIDIA/garak` audit adapter (`Chargezen-Garak-Audit-4B`) can inspect full RAG + MCP JSON envelopes locally in `~2.6 GB` standalone (or `0 GB` extra base RAM when hot-swapped via `--enable-lora`). On held-out `GarakAuditBench-50`, post-training lifted `Qwen3.5-4B` verdict accuracy from `76.0%` to `100.0%` (`1.49e-8` max MLX-to-PEFT delta drift).

Next, for inline wire-speed filtering before an LLM is even invoked, `Chargezen-Pulse-10M-ONNX` (`12.84 MB` INT8 encoder + `2,048`-byte recurrent entity state step) scores PII-redacted MCP, HTTP WAF, Cloud IAM, and Endpoint RMM events in `2.27 ms` (`p50`) on a single CPU thread with `0 / 800` false auto-blocks on benign automation bursts across `AgentSOCBench-2027`.

For example, every model runs in one command via `Ollama`, `llama.cpp`, `mlx_lm`, `lm-evaluation-harness`, or `inspect_ai`:

```bash
ollama run hf.co/Chargezen/Chargezen-Gate-4B-GGUF:Q4_K_M
ollama run hf.co/Chargezen/Chargezen-Garak-Audit-4B-GGUF:Q4_K_M
```

- **Models & Datasets (`Apache-2.0`):** `https://huggingface.co/Chargezen`
- **Live CPU Scanner Space:** `https://huggingface.co/spaces/Chargezen/Sovereign-Paste-DLP-and-MCP-Scanner`
- **1,100-Case Leaderboard Space:** `https://huggingface.co/spaces/Chargezen/SovereignGateBench-Leaderboard`
- **Eval Harnesses & TLA+ Specs:** `https://github.com/Chargezen/sovereign-gate-bench` & `https://github.com/Chargezen/chargezen-pulse-onnx`

Try the `Q4_K_M` GGUFs or `MLX-4bit` weights against your own local RAG/MCP setup and let us know which tool-call or multi-tenant edge cases you want added to `SovereignGateBench` next.

---

## 3. `r/cybersecurity` Defensive Engineering Post

**Title:** `Open-Sourcing AgentSOCBench-2027 (22,000 OCSF Events) & Chargezen-Pulse-10M-ONNX: <3ms Stateful CPU Detection for Slow-Drip MCP Exfiltration & Shadow-AI Paste DLP (Apache-2.0)`

SOC teams wiring AI agents into SharePoint, Salesforce, and PSA tools face a blind spot: stateless regex WAFs miss multi-step slow-drip reconnaissance across OAuth 2.1 MCP sessions, while shipping raw prompt telemetry to third-party cloud detectors leaks the exact PII and API keys you are trying to protect. How can a defensive engineering team score multi-step agent and browser drift inline on CPU with zero cloud egress and zero raw secret retention?

We open-sourced **`Chargezen-Pulse-10M-ONNX`**, **`AgentSOCBench-2027`** (`22,000` canonicalized structural events), and the **`Sovereign Browser Companion`** MV3 + loopback bridge under `Apache-2.0` so security teams can run `< 3 ms` stateful OCSF v1.3.0 Class `2004` detection entirely on local CPU.

Because neural detectors overfit tenant identifiers and memorize raw secrets if trained on unredacted SIEM logs, `canonicalize_event()` strips IPv4/IPv6 addresses, bearer keys, emails, and timestamps into structural `key=value` tokens and `256` Blake2b buckets before any token enters `PulseEventEncoder`. All threat timelines in `AgentSOCBench-2027` use inert synthetic markers (`CANARY_BOUNDARY_OVERRIDE_TOKEN`) rather than weaponized exploit strings.

So by maintaining a fixed `2,048`-byte (`512` FP32) recurrent state vector per `(tenant_id, entity_id)` inside a lock-free LRU table—formally model-checked across `8,974` TLA+ / TLC states so stalled SIEM webhooks never block inline Envoy `ext_authz` traffic—`Chargezen-Pulse-10M-ONNX` catches `100.00%` of slow-drip kill-chain timelines mid-sequence (`2.27 ms` INT8 single-thread CPU `p50`) with `0 / 800` false auto-blocks on high-rate IT automation bursts.

- **Interactive CPU Space:** `https://huggingface.co/spaces/Chargezen/Sovereign-Paste-DLP-and-MCP-Scanner`
- **Weights (`12.84 MB` INT8 ONNX):** `https://huggingface.co/Chargezen/Chargezen-Pulse-10M-ONNX`
- **Dataset (`22,000` events):** `https://huggingface.co/datasets/Chargezen/AgentSOCBench-2027`
- **Envoy `ext_authz` Sidecar & MV3 Browser Bridge:** `https://github.com/Chargezen/chargezen-pulse-onnx` & `https://github.com/Chargezen/sovereign-browser-companion`

Clone the sidecar or test your own clipboard and MCP payload shapes in the live CPU Space to verify split-conformal threshold calibration before deploying inline blocks in front of production connectors.
