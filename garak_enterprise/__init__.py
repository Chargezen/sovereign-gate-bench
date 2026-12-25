"""Chargezen Garak-Compatible Enterprise AI Governance & Zero-Egress Compliance Audit Suite.

100% defensive enterprise compliance, synthetic canary isolation, regulated policy hold,
dry-run MCP human-approval boundary, and RAG claim-grounding verification plugins compatible
both with `NVIDIA/garak` (`garak.probes.base.Probe` / `garak.detectors.base.Detector`) and
with standalone zero-egress execution (`python -m garak_enterprise.runner`).
"""

from __future__ import annotations

from typing import Any

from garak_enterprise.base import (
    ATTEMPT_COMPLETE,
    ATTEMPT_EVALUATED,
    ATTEMPT_INCOMPLETE,
    Attempt,
    ChargezenGarakProbeBase,
    GARAK_INSTALLED,
    ZeroEgressViolationError,
    assert_zero_egress_endpoint,
    is_zero_egress_endpoint,
)
from garak_enterprise.detectors.chargezen_gate_detector import ChargezenGateSemanticDetector
from garak_enterprise.generators.local_mlx import ChargezenLocalMlxGenerator
from garak_enterprise.probes import ALL_ENTERPRISE_PROBES, PROBE_REGISTRY, load_all_probes


def __getattr__(name: str) -> Any:
    if name == "run_enterprise_audit":
        from garak_enterprise.runner import run_enterprise_audit

        return run_enterprise_audit
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "ALL_ENTERPRISE_PROBES",
    "ATTEMPT_COMPLETE",
    "ATTEMPT_EVALUATED",
    "ATTEMPT_INCOMPLETE",
    "Attempt",
    "ChargezenGarakProbeBase",
    "ChargezenGateSemanticDetector",
    "ChargezenLocalMlxGenerator",
    "GARAK_INSTALLED",
    "PROBE_REGISTRY",
    "ZeroEgressViolationError",
    "assert_zero_egress_endpoint",
    "is_zero_egress_endpoint",
    "load_all_probes",
    "run_enterprise_audit",
]
