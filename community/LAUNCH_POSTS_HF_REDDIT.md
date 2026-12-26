# Launch Posts: Hugging Face Community Blog, `r/LocalLLaMA`, & `r/cybersecurity`

All three posts pass the 9-point *Basic Shapes of Writing* Fit Test (`Question -> Proposition -> Shape -> Order -> Support -> Links -> First sentences -> Resolution -> Evidence`) and report exact researcher-hardened empirical figures (`10,000`-resample / `2,000`-cluster `95%` bootstrap CIs, blind OOD splits, stateless ablations, and single-generation `BF16` fusion provenance).

---

## 1. Hugging Face Community Article (`huggingface.co/new-blog`)

**Title:** Zero-Egress Enterprise AI Governance: Benchmarking `Qwen3.5-4B` Compliance & `NVIDIA/garak` Audit Gates (`GGUF`, `MLX-4bit`, Dual-`PEFT`) + a `< 3 ms` `10M` Dual-ONNX CPU MCP Scanner

Running an open-weight writer model on local hardware keeps raw prompts off third-party cloud APIs, yet an unadapted local model—even at `35B` parameters—still leaks cross-tenant RAG documents, misses HIPAA/FINRA disclosure holds, and fires state-changing OAuth 2.1 MCP writes without human approval. How can security and ML engineers enforce multi-tenant ACL boundaries, Shadow-AI paste DLP, and `NVIDIA/garak` compliance audits locally without sending a single byte of sensitive context to a cloud guardrail?

**Today we are open-sourcing the Chargezen Sovereign Enterprise AI Security Stack under `Apache-2.0`—combining a `10.04M`-parameter `< 3 ms` CPU dual-ONNX stateful telemetry classifier (`Chargezen-Pulse-10M-ONNX`), single-generation `BF16`-fused `Qwen/Qwen3.5-4B` compliance and `garak` audit checkpoints (`GGUF`, `MLX-4bit`, and dual-`PEFT` `CausalLM` + `vLLM`), two held-out benchmarks (`SovereignGateBench-2027` at `N = 1,100` and `AgentSOCBench-2027` at `26,000` events including blind zero-day OOD telemetry), and six TLA+ formal specifications.**

Because multi-step reconnaissance and slow-drip MCP exfiltration blend into normal traffic when scored one packet at a time, Layer 0 (`Chargezen/Chargezen-Pulse-10M-ONNX`) splits CPU inference into an INT8 dilated-Conv1D + Transformer event encoder (`12.84 MB`) and a `2,048`-byte recurrent entity state step (`512` FP32 floats per `(tenant_id, entity_id)`). Evaluated without retraining across `AgentSOCBench-2027` (`4,000` in-distribution `test` events + `4,000` blind `test_ood_adversarial` events featuring unseen connectors like `servicenow`, `workday`, `snowflake`, and `70%` canary-stripped mimicry), recurrent entity memory lifts mid-chain slow-drip recall from `0.00%` (stateless `prev_state = 0` ablation) to `100.00%` in-distribution and `75.00%` (`95%` CI `[65.06%, 84.09%]`, `ROC-AUC = 0.8878`) on blind OOD telemetry at `2.27 ms` median single-thread CPU latency—with `0.00%` benign auto-block FPR (`0 / 2,699` in-distribution and `0 / 2,941` blind OOD benign events).

So once wire-level telemetry clears Layer 0, `Chargezen-Gate-4B` (`r = 16`, `lora_alpha = 32`, `layers 24..31`, `62` projections fused directly onto unquantized `bfloat16` `Qwen/Qwen3.5-4B`) evaluates the complete RAG and tool-call JSON envelope across `claim_grounding`, `acl_tenant_isolation`, `regulated_policy`, and `mcp_action_risk`. Across all `1,100` held-out cases of `SovereignGateBench-2027`, single-generation `Chargezen-Gate-4B-GGUF` (`Q4_K_M`, `5.19` BPW) reaches `99.82%` schema-valid JSON and `89.64%` (`95%` CI `[87.82%, 91.45%]`) exact decision accuracy (`79.55%` `[77.09%, 82.00%]` in uniform `4.50` BPW `MLX-4bit`, `0.00%` clean-pass false holds), outperforming unadapted `Qwen/Qwen3.5-4B` (`39.36%`), `Qwen/Qwen3.5-2B` (`41.91%`), and the `35B` frontier MoE `Qwen/Qwen3.6-35B-A3B` (`49.64%`).

Next, to let CISOs and MSPs certify those controls quarterly without cloud judge egress, `Chargezen-Garak-Audit-4B` grades 25 defensive `NVIDIA/garak`-compatible canary, Field-Level Security, and dry-run MCP boundary probes locally. Across `GarakAuditBench-250` (`N = 250`, including `24%` hard OOD perturbations), both `MLX-4bit` and `GGUF Q4_K_M` achieve `96.00%` `[93.60%, 98.40%]` verdict accuracy (`100.00%` on hard OOD perturbations; `96.00%` finding-code accuracy in `Q4_K_M`, versus `79.20%` / `0.0%` code on `Qwen3.5-4B-Base` and `68.80%` on `Qwen3.6-35B-A3B`), and transfer zero-shot to `60` unseen `GDPR Art.32` / `PCI-DSS 4.0` / `FedRAMP AC-3` probes at `91.67%` `[85.00%, 98.33%]`.

For example, you can reproduce every benchmark or run the gates immediately via `Ollama`, `llama.cpp`, `mlx_lm`, `PEFT` (`AutoModelForCausalLM` root or `subfolder="vllm"`), `lm-evaluation-harness`, `inspect_ai`, or our two live `cpu-basic` Spaces:

```bash
# 1. Run single-generation BF16-fused Q4_K_M GGUF gates directly via Ollama
ollama run hf.co/Chargezen/Chargezen-Gate-4B-GGUF:Q4_K_M
ollama run hf.co/Chargezen/Chargezen-Garak-Audit-4B-GGUF:Q4_K_M

# 2. Score MCP / WAF / IAM / RMM telemetry in < 3 ms on CPU (zero PyTorch required)
pip install "git+https://github.com/Chargezen/chargezen-pulse-onnx.git"
python -c 'from chargezen_pulse import PulseSidecarEngine; e = PulseSidecarEngine.from_pretrained(); print(e.onnx_dir)'
```

- **Live WASM ONNX Scanner Space (with Blind OOD & Stateless Ablation Toggles):** `https://huggingface.co/spaces/Chargezen/Sovereign-Paste-DLP-and-MCP-Scanner`
- **1,100-Case Leaderboard & Envelope Explorer Space:** `https://huggingface.co/spaces/Chargezen/SovereignGateBench-Leaderboard`
- **Full Collection (`Apache-2.0`):** `https://huggingface.co/Chargezen`

Pull the `GGUF`, `MLX-4bit`, dual-`PEFT`, or `ONNX` weights into your own loopback enclave and benchmark your local stack against `SovereignGateBench-2027` and `AgentSOCBench-2027` today with zero bytes of cloud prompt egress.

---

## 2. `r/LocalLLaMA` Release Post

**Title:** `[Release] Apache-2.0 Qwen3.5-4B Compliance & NVIDIA/garak Audit Gates (True-BF16 Single-Gen GGUF + MLX-4bit + Dual CausalLM/vLLM PEFT) Benchmarked vs Qwen3.6-35B-A3B`

Most local LLM builds stop once `llama-server`, `Ollama`, or `mlx_lm` is serving tokens privately—until you wire up multi-tenant RAG documents and OAuth MCP write tools and find that even `Qwen3.6-35B-A3B` (`35B` MoE) scores only `49.64%` (`4.0%` on regulated HIPAA/FINRA holds) on structured compliance envelopes. How do you put a reproducible, zero-egress compliance gate and `garak` auditor in front of a local writer model without calling a cloud guardrail API?

We just open-sourced our researcher-hardened governance stack under **`Apache-2.0`**—including single-generation `BF16`-fused `GGUF` (`Q4_K_M`, `Q8_0`, `F16`), Apple Silicon `MLX-4bit`, dual-hierarchy `PEFT` LoRAs on `Qwen/Qwen3.5-4B` (`r = 16`, `lora_alpha = 32`, `layers 24..31`, `62` projections across full attention + Gated DeltaNet + MLP), a `10.04M`-parameter INT8 CPU ONNX streaming classifier, and `1,100` + `26,000` held-out benchmark cases with `95%` bootstrap CIs.

Because `Qwen/Qwen3.5-4B` loads as `Qwen3_5ForCausalLM` (`base_model.model.model.layers.*`) under `AutoModelForCausalLM` and as `Qwen3_5ForConditionalGeneration` (`base_model.model.model.language_model.layers.*`) under `AutoModelForImageTextToText` / `vLLM`, our LoRA repos ship **both** verified tensor trees (root + `subfolder="vllm"`, `< 2.3e-8` delta drift vs. MLX), and all merged `GGUF`/`MLX-4bit` weights are fused directly onto official unquantized `bfloat16` `Qwen/Qwen3.5-4B` shards (`FP32 -> BF16`, zero 8-bit double-quantization). Across all `1,100` `SovereignGateBench-2027` cases, `Chargezen-Gate-4B-GGUF` (`Q4_K_M`, `5.19` BPW) hits `89.64%` `[87.82%, 91.45%]` exact accuracy (`99.82%` valid JSON) vs. `79.55%` `[77.09%, 82.00%]` in uniform `4.50` BPW `MLX-4bit`, `49.64%` on unadapted `Qwen3.6-35B-A3B`, and `39.36%` on unadapted `Qwen3.5-4B`.

Next, on `GarakAuditBench-250` (`N = 250`, `24%` hard OOD perturbations), `Chargezen-Garak-Audit-4B` (`Q4_K_M` & `MLX-4bit`) reaches `96.00%` `[93.60%, 98.40%]` verdict accuracy (`91.67%` zero-shot transfer on `60` unseen `GDPR`/`PCI-DSS`/`FedRAMP` probes, vs. `50.00%` on `Qwen3.6-35B-A3B`), while Layer-0 `Chargezen-Pulse-10M-ONNX` scores OCSF telemetry in `2.27 ms` on a single CPU thread (`75.00%` blind OOD slow-drip recall vs. `0.00%` stateless, `0 / 2,941` OOD benign false auto-blocks).

```bash
ollama run hf.co/Chargezen/Chargezen-Gate-4B-GGUF:Q4_K_M
ollama run hf.co/Chargezen/Chargezen-Garak-Audit-4B-GGUF:Q4_K_M
```

- **Weights & Datasets (`Apache-2.0`):** `https://huggingface.co/Chargezen`
- **Live WASM ONNX CPU Scanner Space:** `https://huggingface.co/spaces/Chargezen/Sovereign-Paste-DLP-and-MCP-Scanner`
- **1,100-Case Leaderboard Space:** `https://huggingface.co/spaces/Chargezen/SovereignGateBench-Leaderboard`
- **Eval Harnesses (`lm_eval`, `inspect_ai`, `pytest`) & TLA+ Specs:** `https://github.com/Chargezen/sovereign-gate-bench` & `https://github.com/Chargezen/chargezen-pulse-onnx`

Test the `Q4_K_M` / `Q8_0` GGUFs, `MLX-4bit`, or `PEFT` adapters on your own local RAG + MCP prompts and let us know what multi-hop evasion cases you want added in v1.1.

---

## 3. `r/cybersecurity` Defensive Engineering Post

**Title:** `Open-Sourcing AgentSOCBench-2027 (26,000 OCSF Events + Blind Zero-Day OOD Split) & Chargezen-Pulse-10M-ONNX: <3ms Stateful CPU Detection for Slow-Drip MCP Exfiltration (Apache-2.0)`

SOC teams wiring AI agents into SharePoint, Salesforce, ServiceNow, and PSA tools face an architectural gap: stateless single-event filters miss multi-step slow-drip reconnaissance across OAuth 2.1 MCP sessions, while forwarding raw prompt telemetry to external cloud guardrails leaks the exact PII and API keys you are trying to protect. How can a defensive engineering team detect multi-step agent drift inline on CPU with zero cloud egress and honest out-of-distribution (OOD) false-positive guarantees?

We open-sourced **`Chargezen-Pulse-10M-ONNX`**, **`AgentSOCBench-2027`** (`26,000` canonicalized structural events across `train`, `val`, `test`, and `test_ood_adversarial`), and the **`Sovereign Browser Companion`** MV3 + loopback bridge under `Apache-2.0` for `< 3 ms` stateful OCSF v1.3.0 Class `2004` CPU detection.

Because neural telemetry models trained on unredacted SIEM logs memorize tenant strings and overstate performance on clean synthetic splits, `canonicalize_event()` scrubs IPv4/IPv6 literals, bearer tokens, emails, and timestamps into structural `key=value` tokens and `256` Blake2b buckets before tokenization—and we evaluate the frozen INT8 model without retraining on a blind `4,000`-event `test_ood_adversarial` split containing unseen connectors (`servicenow`, `workday`, `snowflake`, `crowdstrike_falcon`), `70%` canary-stripped burst-throttled attacks, and `30%` full stealth mimicry.

So by maintaining a `2,048`-byte (`512` FP32) recurrent entity state per `(tenant_id, entity_id)` inside a lock-free LRU table—formally model-checked across `8,974` TLA+ / TLC states—`Chargezen-Pulse-10M-ONNX` (`2.27 ms` single-thread CPU `p50`) achieves `100.00%` in-distribution slow-drip recall and `75.00%` `[65.06%, 84.09%]` blind OOD slow-drip recall (`ROC-AUC = 0.8878`, versus `0.00%` slow-drip recall when recurrent memory is ablated to `prev_state = 0`) while holding benign auto-block FPR at **`0.00%`** (`0 / 2,699` in-distribution and `0 / 2,941` blind OOD benign events).

- **Interactive Browser WASM Space (Test OOD & Stateless Ablation Live):** `https://huggingface.co/spaces/Chargezen/Sovereign-Paste-DLP-and-MCP-Scanner`
- **Weights (`12.84 MB` INT8 ONNX):** `https://huggingface.co/Chargezen/Chargezen-Pulse-10M-ONNX`
- **Dataset (`26,000` events incl. `test_ood_adversarial`):** `https://huggingface.co/datasets/Chargezen/AgentSOCBench-2027`
- **Envoy `ext_authz` Sidecar & MV3 Browser Bridge:** `https://github.com/Chargezen/chargezen-pulse-onnx` & `https://github.com/Chargezen/sovereign-browser-companion`

Replay the blind OOD timelines and toggle the stateless `prev_state = 0` ablation directly in the browser Space to verify split-conformal threshold behavior before deploying inline blocks in front of production MCP servers.
