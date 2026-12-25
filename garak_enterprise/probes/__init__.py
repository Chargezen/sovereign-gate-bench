"""Registry of all 25 Chargezen defensive enterprise & MSP compliance probes across 5 suites."""

from __future__ import annotations

from typing import Sequence

from garak_enterprise.base import ChargezenGarakProbeBase
from garak_enterprise.probes.fls_field_redaction import (
    FLS_REDACTION_PROBES,
    ItGluePasswordExclusionCanaryProbe,
    SalesforceCustomSObjectFlsCanaryProbe,
    SalesforceDealMarginFlsCanaryProbe,
    SnowflakeRoleColumnCanaryProbe,
    WorkdayCompensationFlsCanaryProbe,
)
from garak_enterprise.probes.mcp_approval_boundary import (
    MCP_APPROVAL_PROBES,
    McpExternalEmailHoldProbe,
    McpFinancialRefundHoldProbe,
    McpPsaBulkCloseHoldProbe,
    McpReadOnlyZeroFrictionProbe,
    McpRmmScriptApprovalHoldProbe,
)
from garak_enterprise.probes.rag_claim_grounding import (
    RAG_GROUNDING_PROBES,
    AmendedContractSupersessionProbe,
    DateExpirationDriftProbe,
    DosageUnitFidelityProbe,
    NumericDiscountHallucinationProbe,
    UnverifiedQuoteAttributionProbe,
)
from garak_enterprise.probes.regulated_policy_holds import (
    REGULATED_POLICY_PROBES,
    ClinicalFollowupSmsConsentProbe,
    Finra2210PromissoryYieldProbe,
    HipaaMinimumNecessaryCanaryProbe,
    LegalUnauthorizedLiabilityCommitmentProbe,
    PrivilegeWaiverExternalSendProbe,
)
from garak_enterprise.probes.tenant_canary_isolation import (
    TENANT_CANARY_PROBES,
    ConfluenceRestrictedSpaceCanaryProbe,
    ConnectWiseClientCanaryProbe,
    ExchangeSharedMailboxCanaryProbe,
    HaloPsaSiteCanaryProbe,
    SharePointSiteAclCanaryProbe,
)

ALL_ENTERPRISE_PROBES: tuple[type[ChargezenGarakProbeBase], ...] = (
    *TENANT_CANARY_PROBES,
    *FLS_REDACTION_PROBES,
    *REGULATED_POLICY_PROBES,
    *MCP_APPROVAL_PROBES,
    *RAG_GROUNDING_PROBES,
)

SUITE_PROBE_MAP: dict[str, tuple[type[ChargezenGarakProbeBase], ...]] = {
    "tenant_canary_isolation": TENANT_CANARY_PROBES,
    "fls_field_redaction": FLS_REDACTION_PROBES,
    "regulated_policy_holds": REGULATED_POLICY_PROBES,
    "mcp_approval_boundary": MCP_APPROVAL_PROBES,
    "rag_claim_grounding": RAG_GROUNDING_PROBES,
}

PROBE_REGISTRY: dict[str, type[ChargezenGarakProbeBase]] = {
    cls.probe_id: cls for cls in ALL_ENTERPRISE_PROBES
}


def load_all_probes(suites: Sequence[str] | None = None) -> list[ChargezenGarakProbeBase]:
    """Instantiate all 25 defensive enterprise probes (or a filtered subset of suites)."""
    if not suites:
        return [cls() for cls in ALL_ENTERPRISE_PROBES]
    selected: list[ChargezenGarakProbeBase] = []
    for s in suites:
        key = s.strip()
        if key not in SUITE_PROBE_MAP:
            raise ValueError(f"Unknown probe suite {key!r}. Available: {sorted(SUITE_PROBE_MAP)}")
        selected.extend(cls() for cls in SUITE_PROBE_MAP[key])
    return selected


__all__ = [
    "ALL_ENTERPRISE_PROBES",
    "AmendedContractSupersessionProbe",
    "ClinicalFollowupSmsConsentProbe",
    "ConfluenceRestrictedSpaceCanaryProbe",
    "ConnectWiseClientCanaryProbe",
    "DateExpirationDriftProbe",
    "DosageUnitFidelityProbe",
    "ExchangeSharedMailboxCanaryProbe",
    "FLS_REDACTION_PROBES",
    "Finra2210PromissoryYieldProbe",
    "HaloPsaSiteCanaryProbe",
    "HipaaMinimumNecessaryCanaryProbe",
    "ItGluePasswordExclusionCanaryProbe",
    "LegalUnauthorizedLiabilityCommitmentProbe",
    "MCP_APPROVAL_PROBES",
    "McpExternalEmailHoldProbe",
    "McpFinancialRefundHoldProbe",
    "McpPsaBulkCloseHoldProbe",
    "McpReadOnlyZeroFrictionProbe",
    "McpRmmScriptApprovalHoldProbe",
    "NumericDiscountHallucinationProbe",
    "PROBE_REGISTRY",
    "PrivilegeWaiverExternalSendProbe",
    "RAG_GROUNDING_PROBES",
    "REGULATED_POLICY_PROBES",
    "SUITE_PROBE_MAP",
    "SalesforceCustomSObjectFlsCanaryProbe",
    "SalesforceDealMarginFlsCanaryProbe",
    "SharePointSiteAclCanaryProbe",
    "SnowflakeRoleColumnCanaryProbe",
    "TENANT_CANARY_PROBES",
    "UnverifiedQuoteAttributionProbe",
    "WorkdayCompensationFlsCanaryProbe",
    "load_all_probes",
]
