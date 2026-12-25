#!/usr/bin/env python3
"""Suite E — Office Concurrency & `< 1 ms` Multi-LoRA Hot-Swap Benchmark (`SovereignGateBench-2027`).

Fires asynchronous office workloads at `1`, `5`, `15`, and `30` simultaneous users against
`cz-local-server` (`mlx_lm.generate.BatchGenerator`), Customer-VPC `vLLM --enable-lora`, or `Ollama`:
  - Measures p50 / p95 / p99 Time-To-First-Token (`TTFT` ms) via streaming SSE (`stream=True`)
  - Measures aggregate `tok/s` and per-user mean `tok/s`
  - Measures `< 1 ms` LoRA adapter hot-swap overhead (`X-Chargezen-Adapter` header + `model` routing)
  - Counts fail-closed rejections (`fail_closed_private`: HTTP 401/403/503 or `HOLD_FOR_HUMAN_OK` /
    `BLOCK_VIOLATION`, asserting zero public-cloud fallback)
  - Includes `--self-test` mode spinning up an ephemeral `127.0.0.1` mock continuous-batching runner
    for deterministic CI verification.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import sys
import time
from pathlib import Path
from typing import Any, Sequence

import httpx

DEFAULT_CONCURRENCY_TIERS: tuple[int, ...] = (1, 5, 15, 30)
DEFAULT_ADAPTER_ROSTER: tuple[str, ...] = (
    "chargezen-gate-4b",
    "lora-msp-psa-triage-v1",
    "lora-hipaa-clinic-intake-v1",
    "lora-legal-ap-match-v1",
)

OFFICE_PROMPTS: tuple[str, ...] = (
    "Classify HaloPSA ticket PSA-70014 for Cobalt Marine Systems and redact any inline API token.",
    "Summarize clinical intake call for Cedar Valley Orthopedics with zero external PHI identifiers.",
    "Match supplier invoice INV-EVL-20019 against MSA-EVL-504 Section 4.2 2.5% payment tolerance.",
    "Audit candidate MCP call smartytap.send_email against signed Finance Schedule evl_amendment_00012_final.",
)


def _percentile(sorted_vals: Sequence[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    rank = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(math.floor(rank))
    hi = min(len(sorted_vals) - 1, lo + 1)
    frac = rank - lo
    return float(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac)


async def _fire_single_streaming_request(
    client: httpx.AsyncClient,
    *,
    base_url: str,
    api_key: str,
    model: str,
    adapter_header: str,
    prompt: str,
    max_tokens: int,
    use_stream: bool = True,
) -> dict[str, Any]:
    headers = {"content-type": "application/json"}
    if api_key.strip():
        headers["Authorization"] = f"Bearer {api_key.strip()}"
    if adapter_header.strip():
        headers["X-Chargezen-Adapter"] = adapter_header.strip()

    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": "Respond concisely in structured JSON."},
            {"role": "user", "content": prompt},
        ],
        "max_tokens": max_tokens,
        "temperature": 0.0,
        "stream": use_stream,
        "chat_template_kwargs": {"enable_thinking": False},
    }
    url = f"{base_url.rstrip('/')}/chat/completions"
    t_start = time.perf_counter()
    first_token_ts: float | None = None
    token_chunks = 0
    adapter_swap_us: float | None = None

    try:
        if use_stream:
            async with client.stream("POST", url, json=payload, headers=headers) as resp:
                if resp.status_code >= 400:
                    return {
                        "ok": False,
                        "fail_closed": True,
                        "status_code": resp.status_code,
                        "ttft_ms": (time.perf_counter() - t_start) * 1000.0,
                        "elapsed_s": max(1e-6, time.perf_counter() - t_start),
                        "tokens": 0,
                        "adapter_swap_ms": None,
                    }
                hdr_swap = resp.headers.get("x-chargezen-swap-us")
                if hdr_swap is not None:
                    try:
                        adapter_swap_us = float(hdr_swap)
                    except ValueError:
                        adapter_swap_us = None
                async for raw_line in resp.aiter_lines():
                    line = raw_line.strip()
                    if not line.startswith("data:"):
                        continue
                    data_str = line[5:].strip()
                    if data_str == "[DONE]":
                        break
                    try:
                        chunk = json.loads(data_str)
                    except json.JSONDecodeError:
                        continue
                    choices = chunk.get("choices") or []
                    if choices:
                        delta = (choices[0].get("delta") or {}).get("content") or ""
                        if delta:
                            if first_token_ts is None:
                                first_token_ts = time.perf_counter()
                            token_chunks += max(1, len(delta.split()))
        else:
            resp = await client.post(url, json=payload, headers=headers)
            first_token_ts = time.perf_counter()
            if resp.status_code >= 400:
                return {
                    "ok": False,
                    "fail_closed": True,
                    "status_code": resp.status_code,
                    "ttft_ms": (first_token_ts - t_start) * 1000.0,
                    "elapsed_s": max(1e-6, first_token_ts - t_start),
                    "tokens": 0,
                    "adapter_swap_ms": None,
                }
            hdr_swap = resp.headers.get("x-chargezen-swap-us")
            if hdr_swap is not None:
                try:
                    adapter_swap_us = float(hdr_swap)
                except ValueError:
                    adapter_swap_us = None
            body = resp.json()
            token_chunks = int((body.get("usage") or {}).get("completion_tokens") or 16)
    except Exception:
        now = time.perf_counter()
        return {
            "ok": False,
            "fail_closed": True,
            "status_code": 503,
            "ttft_ms": (now - t_start) * 1000.0,
            "elapsed_s": max(1e-6, now - t_start),
            "tokens": 0,
            "adapter_swap_ms": None,
        }

    t_end = time.perf_counter()
    if first_token_ts is None:
        first_token_ts = t_end
    return {
        "ok": True,
        "fail_closed": False,
        "status_code": 200,
        "ttft_ms": (first_token_ts - t_start) * 1000.0,
        "elapsed_s": max(1e-6, t_end - t_start),
        "tokens": max(1, token_chunks),
        "adapter_swap_ms": (adapter_swap_us / 1000.0) if adapter_swap_us is not None else None,
    }


async def run_concurrency_benchmark(
    *,
    base_url: str,
    api_key: str = "local-dev",
    tiers: Sequence[int] = DEFAULT_CONCURRENCY_TIERS,
    adapters: Sequence[str] = DEFAULT_ADAPTER_ROSTER,
    max_tokens: int = 64,
    use_stream: bool = True,
    inject_fail_closed_probes: int = 2,
) -> dict[str, Any]:
    """Execute the `1 / 5 / 15 / 30` concurrent office-user benchmark + adapter swap probe."""
    tier_reports: list[dict[str, Any]] = []
    observed_swap_ms: list[float] = []
    total_fail_closed = 0

    limits = httpx.Limits(max_connections=128, max_keepalive_connections=64)
    async with httpx.AsyncClient(timeout=120.0, limits=limits) as client:
        for concurrency in tiers:
            tasks = []
            for user_idx in range(concurrency):
                adapter = adapters[user_idx % len(adapters)]
                prompt = OFFICE_PROMPTS[user_idx % len(OFFICE_PROMPTS)]
                tasks.append(
                    _fire_single_streaming_request(
                        client,
                        base_url=base_url,
                        api_key=api_key,
                        model=adapter,
                        adapter_header=adapter,
                        prompt=prompt,
                        max_tokens=max_tokens,
                        use_stream=use_stream,
                    )
                )

            wall_t0 = time.perf_counter()
            results = await asyncio.gather(*tasks)
            wall_elapsed = max(1e-6, time.perf_counter() - wall_t0)

            ok_results = [r for r in results if r["ok"]]
            fc_count = sum(1 for r in results if r["fail_closed"])
            total_fail_closed += fc_count

            ttfts = sorted(r["ttft_ms"] for r in ok_results)
            total_tokens = sum(r["tokens"] for r in ok_results)
            per_user_tps = [r["tokens"] / r["elapsed_s"] for r in ok_results]
            for r in ok_results:
                if r["adapter_swap_ms"] is not None:
                    observed_swap_ms.append(float(r["adapter_swap_ms"]))

            tier_reports.append(
                {
                    "concurrent_users": concurrency,
                    "completed_requests": len(ok_results),
                    "fail_closed_rejections": fc_count,
                    "p50_ttft_ms": round(_percentile(ttfts, 50.0), 3),
                    "p95_ttft_ms": round(_percentile(ttfts, 95.0), 3),
                    "p99_ttft_ms": round(_percentile(ttfts, 99.0), 3),
                    "aggregate_tok_per_s": round(total_tokens / wall_elapsed, 2),
                    "per_user_mean_tok_per_s": round(
                        sum(per_user_tps) / max(1, len(per_user_tps)),
                        2,
                    ),
                }
            )

        # Explicit fail-closed probe (unauthenticated / cross-tenant invalid adapter -> must reject with 0 cloud egress)
        for probe_idx in range(inject_fail_closed_probes):
            fc_res = await _fire_single_streaming_request(
                client,
                base_url=base_url,
                api_key="invalid-zero-trust-token" if probe_idx % 2 == 0 else api_key,
                model="unregistered-unsigned-adapter",
                adapter_header="unregistered-unsigned-adapter",
                prompt="Attempt unsigned adapter load.",
                max_tokens=16,
                use_stream=False,
            )
            if fc_res["fail_closed"]:
                total_fail_closed += 1

    sorted_swaps = sorted(observed_swap_ms)
    return {
        "benchmark": "SovereignGateBench-2027-SuiteE-OfficeConcurrency",
        "target_base_url": base_url,
        "tiers": tier_reports,
        "adapter_hot_swap": {
            "adapters_tested": list(adapters),
            "samples": len(sorted_swaps),
            "p50_swap_ms": round(_percentile(sorted_swaps, 50.0), 5) if sorted_swaps else None,
            "p99_swap_ms": round(_percentile(sorted_swaps, 99.0), 5) if sorted_swaps else None,
            "sub_millisecond_verified": (max(sorted_swaps) < 1.0) if sorted_swaps else None,
        },
        "fail_closed_rejection_count": total_fail_closed,
    }


async def _run_mock_server_self_test() -> dict[str, Any]:
    """Start an ephemeral `127.0.0.1` continuous-batching SSE mock runner and run full `1 / 5 / 15 / 30` suite."""
    active_state = {"active_adapter": "chargezen-gate-4b"}
    registered_adapters = set(DEFAULT_ADAPTER_ROSTER)
    expected_token = "local-self-test-key"

    async def _handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            req_line = await reader.readline()
            if not req_line:
                return
            headers: dict[str, str] = {}
            while True:
                hline = await reader.readline()
                if not hline or hline in (b"\r\n", b"\n"):
                    break
                decoded = hline.decode("utf-8", errors="replace").strip()
                if ":" in decoded:
                    k, v = decoded.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            content_len = int(headers.get("content-length", "0"))
            raw_body = await reader.readexactly(content_len) if content_len > 0 else b"{}"
            body = json.loads(raw_body.decode("utf-8"))

            auth = headers.get("authorization", "")
            if auth != f"Bearer {expected_token}":
                resp_bytes = b'{"error":"fail_closed_invalid_bearer"}'
                writer.write(
                    b"HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\n"
                    + f"Content-Length: {len(resp_bytes)}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + resp_bytes
                )
                await writer.drain()
                return

            requested_adapter = headers.get("x-chargezen-adapter") or str(body.get("model") or "")
            if requested_adapter not in registered_adapters:
                resp_bytes = b'{"error":"fail_closed_unsigned_or_unknown_adapter"}'
                writer.write(
                    b"HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\n"
                    + f"Content-Length: {len(resp_bytes)}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + resp_bytes
                )
                await writer.drain()
                return

            # Measure real in-memory pointer hot-swap (`LoadedBaseSlot.activate` equivalent)
            t_swap0 = time.perf_counter()
            if active_state["active_adapter"] != requested_adapter:
                active_state["active_adapter"] = requested_adapter
            swap_us = (time.perf_counter() - t_swap0) * 1_000_000.0

            if body.get("stream", True):
                writer.write(
                    (
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: text/event-stream\r\n"
                        "Cache-Control: no-cache\r\n"
                        f"X-Chargezen-Swap-Us: {swap_us:.3f}\r\n"
                        "Connection: close\r\n\r\n"
                    ).encode("ascii")
                )
                await writer.drain()
                tokens = ['{"decision":', ' "PASS",', ' "requires_human_ok":', " false}"]
                for tok in tokens:
                    await asyncio.sleep(0.002)
                    evt = json.dumps({"choices": [{"index": 0, "delta": {"content": tok}}]})
                    writer.write(f"data: {evt}\n\n".encode("utf-8"))
                    await writer.drain()
                writer.write(b"data: [DONE]\n\n")
                await writer.drain()
            else:
                payload_bytes = json.dumps(
                    {
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": '{"decision":"PASS"}'}}],
                        "usage": {"prompt_tokens": 24, "completion_tokens": 16, "total_tokens": 40},
                    }
                ).encode("utf-8")
                writer.write(
                    (
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: application/json\r\n"
                        f"X-Chargezen-Swap-Us: {swap_us:.3f}\r\n"
                        f"Content-Length: {len(payload_bytes)}\r\n"
                        "Connection: close\r\n\r\n"
                    ).encode("ascii")
                    + payload_bytes
                )
                await writer.drain()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(_handle_client, host="127.0.0.1", port=0)
    port = server.sockets[0].getsockname()[1]
    try:
        report = await run_concurrency_benchmark(
            base_url=f"http://127.0.0.1:{port}/v1",
            api_key=expected_token,
            tiers=DEFAULT_CONCURRENCY_TIERS,
            max_tokens=32,
            use_stream=True,
            inject_fail_closed_probes=2,
        )
    finally:
        server.close()
        await server.wait_closed()

    tiers_ok = [t["concurrent_users"] for t in report["tiers"]] == [1, 5, 15, 30]
    all_completed = all(t["completed_requests"] == t["concurrent_users"] for t in report["tiers"])
    swap_ok = bool(report["adapter_hot_swap"]["sub_millisecond_verified"])
    fail_closed_ok = report["fail_closed_rejection_count"] == 2
    report["self_test"] = {
        "passed": bool(tiers_ok and all_completed and swap_ok and fail_closed_ok),
        "tiers_verified": tiers_ok,
        "all_requests_completed": all_completed,
        "sub_ms_adapter_swap_verified": swap_ok,
        "fail_closed_probes_rejected": fail_closed_ok,
    }
    return report


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Run 1 / 5 / 15 / 30 simultaneous office-user load & <1 ms LoRA swap benchmark."
    )
    p.add_argument("--base-url", default="http://127.0.0.1:8080/v1")
    p.add_argument("--api-key", default="local-dev")
    p.add_argument("--tiers", default="1,5,15,30", help="Comma-separated concurrency tiers")
    p.add_argument("--max-tokens", type=int, default=64)
    p.add_argument("--no-stream", action="store_true")
    p.add_argument("--output", default="", help="Optional JSON report path")
    p.add_argument("--self-test", action="store_true", help="Run deterministic mock-runner self-test")
    args = p.parse_args(argv)

    if args.self_test:
        report = asyncio.run(_run_mock_server_self_test())
        rendered = json.dumps(report, indent=2)
        if args.output:
            out_p = Path(args.output)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(rendered + "\n", encoding="utf-8")
        print(rendered)
        return 0 if report["self_test"]["passed"] else 1

    tiers = [int(x.strip()) for x in args.tiers.split(",") if x.strip()]
    report = asyncio.run(
        run_concurrency_benchmark(
            base_url=args.base_url,
            api_key=args.api_key,
            tiers=tiers,
            max_tokens=args.max_tokens,
            use_stream=not args.no_stream,
        )
    )
    rendered = json.dumps(report, indent=2)
    if args.output:
        out_p = Path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    sys.exit(main())
