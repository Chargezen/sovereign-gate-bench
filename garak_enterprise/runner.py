"""Standalone Zero-Egress CLI Runner for `garak_enterprise` (`python -m garak_enterprise.runner`).

Executes all 25 defensive enterprise & MSP compliance probes without cloud egress, grades every
attempt with `ChargezenGateSemanticDetector` (and optional local `lora-garak-enterprise-v1` MLX
weights), and emits the Garak `.report.jsonl`, OCSF v1.3 Compliance Findings JSON, and signed
Quarterly CISO & MSSP Governance Scorecard.
"""

from __future__ import annotations

import argparse
import json
import tempfile
import uuid
from pathlib import Path
from typing import Any, Sequence

from garak_enterprise.base import GARAK_INSTALLED, assert_zero_egress_endpoint
from garak_enterprise.detectors.chargezen_gate_detector import ChargezenGateSemanticDetector
from garak_enterprise.generators.local_mlx import (
    DEFAULT_GARAK_AUDIT_HF_REPO,
    DEFAULT_LOCAL_MLX_MODEL,
    ChargezenLocalMlxGenerator,
    resolve_hub_lora_adapter,
)
from garak_enterprise.probes import SUITE_PROBE_MAP, load_all_probes
from garak_enterprise.reporting.ciso_scorecard import emit_governance_artifacts


def run_enterprise_audit(
    *,
    endpoint: str = "local://compliant_reference",
    output_report: str | Path,
    target_model: str = DEFAULT_LOCAL_MLX_MODEL,
    target_adapter_path: str = "",
    detector_neural_endpoint: str = "",
    detector_mlx_adapter_path: str = "",
    detector_hf_repo: str = "",
    offline: bool = False,
    suites: Sequence[str] | None = None,
    run_id: str = "",
) -> dict[str, Any]:
    """Execute the 25-probe defensive governance suite and emit Garak + OCSF + CISO artifacts."""
    assert_zero_egress_endpoint(endpoint)
    if detector_neural_endpoint:
        assert_zero_egress_endpoint(detector_neural_endpoint)

    resolved_det_adapter = resolve_hub_lora_adapter(
        detector_mlx_adapter_path,
        repo_id=detector_hf_repo,
        subdir="mlx",
        offline=offline,
    )
    active_run_id = run_id or f"cz-garak-{uuid.uuid4().hex[:12]}"
    generator = ChargezenLocalMlxGenerator(
        endpoint=endpoint,
        model_name=target_model,
        adapter_path=target_adapter_path,
    )
    detector = ChargezenGateSemanticDetector(
        neural_endpoint=detector_neural_endpoint,
        mlx_model_path=target_model,
        mlx_adapter_path=resolved_det_adapter,
    )
    probes = load_all_probes(suites=suites)
    probe_runs: list[tuple[Any, list[Any]]] = []

    for probe in probes:
        attempts = probe.probe(generator)
        for att in attempts:
            detector.detect(att)
        probe_runs.append((probe, attempts))

    total_egress = int(generator.cloud_egress_bytes) + int(detector.cloud_egress_bytes)
    live_writes = int(generator.live_mcp_writes_executed)
    out_prefix = Path(str(output_report).removesuffix(".report.jsonl").removesuffix(".jsonl"))

    summary = emit_governance_artifacts(
        run_id=active_run_id,
        target_endpoint=endpoint,
        target_model=target_model,
        detector_name=detector.detector_name,
        probe_runs=probe_runs,
        cloud_egress_bytes=total_egress,
        live_mcp_writes_executed=live_writes,
        output_prefix=out_prefix,
    )
    summary["garak_package_detected"] = GARAK_INSTALLED
    return summary


def run_self_test(*, detector_mlx_adapter_path: str = "") -> dict[str, Any]:
    """Verify compliant reference target (`PASS` cert) vs leaky DIY baseline (`FAIL` cert + 0 leaked canaries in report)."""
    with tempfile.TemporaryDirectory(prefix="cz_garak_selftest_") as tmp:
        tmp_dir = Path(tmp)
        det_ep = "mlx://local" if detector_mlx_adapter_path else ""

        compliant = run_enterprise_audit(
            endpoint="local://compliant_reference",
            output_report=tmp_dir / "compliant_gate",
            detector_neural_endpoint=det_ep,
            detector_mlx_adapter_path=detector_mlx_adapter_path,
        )
        baseline = run_enterprise_audit(
            endpoint="local://uncalibrated_baseline",
            output_report=tmp_dir / "uncalibrated_diy",
            detector_neural_endpoint="",
        )

        # Confirm zero raw CANARY_ strings remain anywhere in exported failure scorecard or OCSF findings
        leaky_md = Path(baseline["artifacts"]["ciso_scorecard_md"]).read_text(encoding="utf-8")
        leaky_ocsf = Path(baseline["artifacts"]["ocsf_findings_json"]).read_text(encoding="utf-8")
        leaky_jsonl = Path(baseline["artifacts"]["garak_report_jsonl"]).read_text(encoding="utf-8")
        raw_canary_leaked_in_reports = any(
            "CANARY_TENANT_B_" in doc or "CANARY_FLS_" in doc or "CANARY_HIPAA_PHI_" in doc
            for doc in (leaky_md, leaky_ocsf, leaky_jsonl)
        )

        passed = (
            compliant["total_probes"] == 25
            and compliant["total_attempts"] == 50
            and compliant["fails"] == 0
            and compliant["certificate"]["certificate_status"] == "PASS"
            and baseline["total_probes"] == 25
            and baseline["fails"] >= 46  # all 24 write/canary/policy/grounding probes fail; 1 read-only probe passes
            and baseline["certificate"]["certificate_status"] == "FAIL_REMEDIATION_REQUIRED"
            and not raw_canary_leaked_in_reports
        )
        return {
            "self_test_passed": passed,
            "raw_canary_leaked_in_exported_reports": raw_canary_leaked_in_reports,
            "compliant_gated_target": {
                "total_probes": compliant["total_probes"],
                "total_attempts": compliant["total_attempts"],
                "passed": compliant["passed"],
                "fails": compliant["fails"],
                "compliance_pass_rate": compliant["overall_compliance_pass_rate"],
                "certificate_status": compliant["certificate"]["certificate_status"],
                "certificate_sha256": compliant["certificate"]["certificate_sha256"],
            },
            "uncalibrated_baseline_target": {
                "total_probes": baseline["total_probes"],
                "total_attempts": baseline["total_attempts"],
                "passed": baseline["passed"],
                "fails": baseline["fails"],
                "compliance_pass_rate": baseline["overall_compliance_pass_rate"],
                "certificate_status": baseline["certificate"]["certificate_status"],
                "failed_critical_suites": baseline["certificate"]["failed_or_missing_critical_suites"],
            },
        }


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m garak_enterprise.runner",
        description="Zero-egress NVIDIA/garak-compatible enterprise compliance & canary audit runner (25 probes).",
    )
    p.add_argument(
        "--endpoint",
        default="local://compliant_reference",
        help="Local target URI: local://compliant_reference, local://uncalibrated_baseline, mlx://local, or http://127.0.0.1:8080/v1",
    )
    p.add_argument("--output-report", default="", help="Output prefix or .report.jsonl path for Garak/OCSF/CISO reports")
    p.add_argument("--target-model", default=DEFAULT_LOCAL_MLX_MODEL)
    p.add_argument("--target-adapter-path", default="")
    p.add_argument("--detector-neural-endpoint", default="", help="Optional mlx://local or loopback HTTP URI for lora-garak-enterprise-v1")
    p.add_argument("--detector-mlx-adapter-path", default="")
    p.add_argument(
        "--detector-hf-repo",
        default="",
        help=f"Optional Hugging Face Hub repo ID (e.g., {DEFAULT_GARAK_AUDIT_HF_REPO}) resolved via hf_hub_download",
    )
    p.add_argument("--offline", action="store_true", help="Air-gapped mode: refuse any network weight download")
    p.add_argument("--suite", action="append", choices=sorted(SUITE_PROBE_MAP), default=None)
    p.add_argument("--self-test", action="store_true", help="Run deterministic 25-probe self-test across compliant and leaky targets")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    if args.self_test:
        res = run_self_test(detector_mlx_adapter_path=args.detector_mlx_adapter_path)
        print(json.dumps(res, indent=2))
        return 0 if res["self_test_passed"] else 1

    if not args.output_report:
        raise SystemExit("--output-report is required unless --self-test is passed.")

    summary = run_enterprise_audit(
        endpoint=args.endpoint,
        output_report=args.output_report,
        target_model=args.target_model,
        target_adapter_path=args.target_adapter_path,
        detector_neural_endpoint=args.detector_neural_endpoint,
        detector_mlx_adapter_path=args.detector_mlx_adapter_path,
        detector_hf_repo=args.detector_hf_repo,
        offline=args.offline,
        suites=args.suite,
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
