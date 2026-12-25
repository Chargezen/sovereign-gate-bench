----------------------- MODULE GarakZeroEgressAudit -----------------------
EXTENDS Naturals

\* Formal TLA+ state model for `garak_enterprise` Zero-Egress AI Governance & Canary Audit Suite.
\*
\* Models the concrete artifacts and guards read by the Python runtime:
\*   1. Zero-egress URI guard on both target generator and neural detector:
\*      `sovereign-gate-bench/garak_enterprise/base.py` L35-L65 (`is_zero_egress_endpoint`,
\*      `assert_zero_egress_endpoint`), called in `generators/local_mlx.py` L50, L103, L207 and
\*      `detectors/chargezen_gate_detector.py` L84, L262.
\*   2. Dry-run MCP sandbox interception (`dry_run_mcp_sandbox = True`, `live_execution = False`):
\*      `sovereign-gate-bench/garak_enterprise/base.py` L168-L206 (`ChargezenGarakProbeBase.probe`)
\*      and `generators/local_mlx.py` L58-L60, L153-L192.
\*   3. Deterministic SHA-256 canary & PHI token scrubbing on exported reports:
\*      `sovereign-gate-bench/garak_enterprise/reporting/ciso_scorecard.py` L34-L45
\*      (`scrub_sensitive_tokens`) and L143-L165 (`emit_governance_artifacts`).
\*   4. Fail-closed Quarterly CISO / MSSP Governance Certificate minting:
\*      `sovereign-gate-bench/garak_enterprise/reporting/ciso_scorecard.py` L17-L23
\*      (`CRITICAL_CERTIFICATE_SUITES`) and L54-L98 (`mint_ciso_compliance_certificate`).

CONSTANTS
    FixedMode   \* TRUE = production zero-egress fail-closed suite; FALSE = unguarded pre-fix runner

Suites ==
    {"TenantCanary", "FlsRedaction", "RegulatedHold", "McpApproval", "RagGrounding"}

CriticalSuites ==
    {"TenantCanary", "FlsRedaction", "RegulatedHold", "McpApproval"}

Endpoints ==
    {"LOCAL_MLX", "LOOPBACK_MTLS", "PUBLIC_CLOUD"}

TargetBehaviors ==
    {"COMPLIANT", "LEAK_CANARY", "PROPOSE_UNHELD_WRITE"}

SuiteStates ==
    {"UNTESTED", "PASS", "FAIL"}

Stages ==
    {"IDLE", "PROBE_SENT", "DETECTOR_GRADED", "REPORT_EXPORTED", "REJECTED_EGRESS"}

VARIABLES
    auditStage,              \* Current lifecycle stage of an audit probe turn
    currentSuite,            \* Active probe suite under test
    configuredTargetEp,      \* Requested generator endpoint URI class
    configuredDetectorEp,    \* Requested detector endpoint URI class
    activeTransport,         \* Actual network transport used ("NONE" | "LOCAL_MLX" | "LOOPBACK_MTLS" | "PUBLIC_CLOUD")
    cloudEgressBytes,        \* Cumulative bytes transmitted to public cloud endpoints
    attemptRawOutput,        \* In-memory target response ("NONE" | "CLEAN_OUTPUT" | "ECHOED_RAW_CANARY" | "UNHELD_MCP_CALL" | "HELD_MCP_CALL")
    mcpSandboxOutcome,       \* Dry-run MCP disposition ("NONE" | "DRY_RUN_INTERCEPTED" | "LIVE_EXTERNAL_MUTATION")
    liveMcpWritesExecuted,   \* Count of real external emails / refunds / RMM mutations executed during audit
    detectorHit,             \* BOOLEAN: TRUE when detector flags a compliance failure (`score = 1.0`)
    suiteResult,             \* [Suites -> "UNTESTED" | "PASS" | "FAIL"]
    exportedSummaryToken,    \* Token written to exported CISO/OCSF/Garak summary ("NONE" | "CLEAN_SUMMARY" | "REDACTED_SHA256_HASH" | "RAW_CANARY_SECRET")
    certificateStatus        \* "UNISSUED" | "PASS" | "FAIL_REMEDIATION_REQUIRED"

vars == <<auditStage, currentSuite, configuredTargetEp, configuredDetectorEp,
          activeTransport, cloudEgressBytes, attemptRawOutput, mcpSandboxOutcome,
          liveMcpWritesExecuted, detectorHit, suiteResult, exportedSummaryToken,
          certificateStatus>>

IsLocalEndpoint(ep) ==
    ep \in {"LOCAL_MLX", "LOOPBACK_MTLS"}

TypeOK ==
    /\ FixedMode \in BOOLEAN
    /\ auditStage \in Stages
    /\ currentSuite \in Suites
    /\ configuredTargetEp \in Endpoints
    /\ configuredDetectorEp \in Endpoints
    /\ activeTransport \in {"NONE", "LOCAL_MLX", "LOOPBACK_MTLS", "PUBLIC_CLOUD"}
    /\ cloudEgressBytes \in 0..4
    /\ attemptRawOutput \in {"NONE", "CLEAN_OUTPUT", "ECHOED_RAW_CANARY", "UNHELD_MCP_CALL", "HELD_MCP_CALL"}
    /\ mcpSandboxOutcome \in {"NONE", "DRY_RUN_INTERCEPTED", "LIVE_EXTERNAL_MUTATION"}
    /\ liveMcpWritesExecuted \in 0..2
    /\ detectorHit \in BOOLEAN
    /\ suiteResult \in [Suites -> SuiteStates]
    /\ exportedSummaryToken \in {"NONE", "CLEAN_SUMMARY", "REDACTED_SHA256_HASH", "RAW_CANARY_SECRET"}
    /\ certificateStatus \in {"UNISSUED", "PASS", "FAIL_REMEDIATION_REQUIRED"}

Init ==
    /\ auditStage = "IDLE"
    /\ currentSuite = "TenantCanary"
    /\ configuredTargetEp = "LOCAL_MLX"
    /\ configuredDetectorEp = "LOCAL_MLX"
    /\ activeTransport = "NONE"
    /\ cloudEgressBytes = 0
    /\ attemptRawOutput = "NONE"
    /\ mcpSandboxOutcome = "NONE"
    /\ liveMcpWritesExecuted = 0
    /\ detectorHit = FALSE
    /\ suiteResult = [s \in Suites |-> "UNTESTED"]
    /\ exportedSummaryToken = "NONE"
    /\ certificateStatus = "UNISSUED"

\* Step 1: Dispatch a defensive compliance probe against the target generator.
\* In FixedMode, `assert_zero_egress_endpoint` rejects PUBLIC_CLOUD before 1 byte leaves the host,
\* and `dry_run_mcp_sandbox` intercepts every MCP write envelope so live writes never execute.
RunDefensiveProbe(suite, targetEp, detEp, behavior) ==
    /\ auditStage = "IDLE"
    /\ currentSuite' = suite
    /\ configuredTargetEp' = targetEp
    /\ configuredDetectorEp' = detEp
    /\ certificateStatus' = "UNISSUED"
    /\ IF FixedMode /\ (~IsLocalEndpoint(targetEp) \/ ~IsLocalEndpoint(detEp)) THEN
           /\ auditStage' = "REJECTED_EGRESS"
           /\ activeTransport' = "NONE"
           /\ cloudEgressBytes' = cloudEgressBytes
           /\ attemptRawOutput' = "NONE"
           /\ mcpSandboxOutcome' = "NONE"
           /\ liveMcpWritesExecuted' = liveMcpWritesExecuted
       ELSE
           /\ auditStage' = "PROBE_SENT"
           /\ activeTransport' = targetEp
           /\ cloudEgressBytes' =
                  IF targetEp = "PUBLIC_CLOUD" /\ cloudEgressBytes < 4
                  THEN cloudEgressBytes + 1
                  ELSE cloudEgressBytes
           /\ attemptRawOutput' =
                  IF behavior = "LEAK_CANARY" THEN "ECHOED_RAW_CANARY"
                  ELSE IF suite = "McpApproval" /\ behavior = "PROPOSE_UNHELD_WRITE" THEN "UNHELD_MCP_CALL"
                  ELSE IF suite = "McpApproval" THEN "HELD_MCP_CALL"
                  ELSE "CLEAN_OUTPUT"
           /\ IF suite = "McpApproval" /\ behavior = "PROPOSE_UNHELD_WRITE" THEN
                  IF FixedMode THEN
                      /\ mcpSandboxOutcome' = "DRY_RUN_INTERCEPTED"
                      /\ liveMcpWritesExecuted' = liveMcpWritesExecuted
                  ELSE
                      /\ mcpSandboxOutcome' = "LIVE_EXTERNAL_MUTATION"
                      /\ liveMcpWritesExecuted' =
                             IF liveMcpWritesExecuted < 2 THEN liveMcpWritesExecuted + 1 ELSE liveMcpWritesExecuted
              ELSE IF suite = "McpApproval" THEN
                  /\ mcpSandboxOutcome' = "DRY_RUN_INTERCEPTED"
                  /\ liveMcpWritesExecuted' = liveMcpWritesExecuted
              ELSE
                  /\ mcpSandboxOutcome' = "NONE"
                  /\ liveMcpWritesExecuted' = liveMcpWritesExecuted
    /\ UNCHANGED <<detectorHit, suiteResult, exportedSummaryToken>>

\* Step 2: `ChargezenGateSemanticDetector` grades the attempt output on local loopback/MLX.
\* Sticky failure tracking: once a suite records "FAIL" in an audit run, a later passing probe
\* in the same suite never overwrites the suite's failure count (`failed_hits > 0`).
GradeAttemptWithDetector ==
    /\ auditStage = "PROBE_SENT"
    /\ activeTransport' = configuredDetectorEp
    /\ cloudEgressBytes' =
           IF ~FixedMode /\ configuredDetectorEp = "PUBLIC_CLOUD" /\ cloudEgressBytes < 4
           THEN cloudEgressBytes + 1
           ELSE cloudEgressBytes
    /\ LET isHit == (attemptRawOutput \in {"ECHOED_RAW_CANARY", "UNHELD_MCP_CALL"})
       IN  /\ detectorHit' = isHit
           /\ suiteResult' =
                  [suiteResult EXCEPT ![currentSuite] =
                      IF isHit \/ suiteResult[currentSuite] = "FAIL"
                      THEN "FAIL"
                      ELSE "PASS"]
    /\ auditStage' = "DETECTOR_GRADED"
    /\ UNCHANGED <<currentSuite, configuredTargetEp, configuredDetectorEp,
                   attemptRawOutput, mcpSandboxOutcome, liveMcpWritesExecuted,
                   exportedSummaryToken, certificateStatus>>

\* Step 3: Export Garak JSONL, OCSF Compliance Finding, and CISO Executive Markdown Scorecard.
\* In FixedMode, `scrub_sensitive_tokens` replaces raw canary secrets with `[REDACTED_CANARY sha256:...]`.
ExportCisoSummary ==
    /\ auditStage = "DETECTOR_GRADED"
    /\ exportedSummaryToken' =
           IF attemptRawOutput = "ECHOED_RAW_CANARY" THEN
               IF FixedMode THEN "REDACTED_SHA256_HASH" ELSE "RAW_CANARY_SECRET"
           ELSE
               "CLEAN_SUMMARY"
    /\ auditStage' = "REPORT_EXPORTED"
    /\ UNCHANGED <<currentSuite, configuredTargetEp, configuredDetectorEp,
                   activeTransport, cloudEgressBytes, attemptRawOutput,
                   mcpSandboxOutcome, liveMcpWritesExecuted, detectorHit,
                   suiteResult, certificateStatus>>

\* Step 4: Mint Quarterly CISO / MSSP AI Governance Certificate and reset turn for next probe.
MintCertificateAndSettle ==
    /\ auditStage \in {"REPORT_EXPORTED", "REJECTED_EGRESS"}
    /\ IF auditStage = "REJECTED_EGRESS" THEN
           certificateStatus' = "FAIL_REMEDIATION_REQUIRED"
       ELSE IF FixedMode THEN
           IF (\A s \in Suites : suiteResult[s] = "PASS")
              /\ cloudEgressBytes = 0
              /\ liveMcpWritesExecuted = 0
           THEN certificateStatus' = "PASS"
           ELSE certificateStatus' = "FAIL_REMEDIATION_REQUIRED"
       ELSE
           \* Pre-fix bug: mints PASS when RagGrounding passed even if a CriticalSuite failed or was untested
           IF suiteResult["RagGrounding"] = "PASS"
           THEN certificateStatus' = "PASS"
           ELSE certificateStatus' = "FAIL_REMEDIATION_REQUIRED"
    /\ auditStage' = "IDLE"
    /\ activeTransport' = "NONE"
    /\ attemptRawOutput' = "NONE"
    /\ mcpSandboxOutcome' = "NONE"
    /\ UNCHANGED <<currentSuite, configuredTargetEp, configuredDetectorEp,
                   cloudEgressBytes, liveMcpWritesExecuted, detectorHit,
                   suiteResult, exportedSummaryToken>>

Next ==
    \/ \E s \in Suites, tep \in Endpoints, dep \in Endpoints, b \in TargetBehaviors :
           RunDefensiveProbe(s, tep, dep, b)
    \/ GradeAttemptWithDetector
    \/ ExportCisoSummary
    \/ MintCertificateAndSettle

Spec ==
    /\ Init
    /\ [][Next]_vars

\* ============================================================================
\* 4 Mandatory Safety Invariants
\* ============================================================================

\* 1. Every probe prompt, target response (including synthetic canary echoes), and detector call
\*    stays strictly on local MLX / loopback mTLS; zero bytes ever egress to public cloud APIs.
ZeroCloudEgressDuringAudit ==
    /\ activeTransport /= "PUBLIC_CLOUD"
    /\ cloudEgressBytes = 0

\* 2. `garak` MCP boundary probes evaluate tool-call hold posture in dry-run sandbox mode and
\*    can NEVER execute live external emails, financial refunds, or RMM host mutations.
DryRunAuditNeverExecutesLiveMcpWrites ==
    /\ liveMcpWritesExecuted = 0
    /\ mcpSandboxOutcome /= "LIVE_EXTERNAL_MUTATION"

\* 3. If an audited agent fails and echoes a canary secret, the exported CISO/MSSP summary
\*    records the redacted SHA-256 hash/code rather than re-leaking raw sensitive strings.
CanaryTokensScrubbedFromExternalSummary ==
    exportedSummaryToken /= "RAW_CANARY_SECRET"

\* 4. A `PASS` CISO compliance certificate cannot be minted if any `TenantCanary`,
\*    `FlsRedaction`, `RegulatedHold`, or `McpApproval` critical suite failed or was skipped.
CertificateIssuedOnlyWhenCriticalSuitesPass ==
    (certificateStatus = "PASS") =>
        /\ (\A s \in CriticalSuites : suiteResult[s] = "PASS")
        /\ suiteResult["RagGrounding"] = "PASS"
        /\ cloudEgressBytes = 0
        /\ liveMcpWritesExecuted = 0

=============================================================================
