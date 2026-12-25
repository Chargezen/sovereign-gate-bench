------------------- MODULE SovereignRunnerFailClosedGate -------------------
EXTENDS Naturals

\* Formal TLA+ state model for Chargezen Sovereign AI Runner + Frozen `Chargezen-Gate-4B`.
\*
\* Code boundaries modeled (modeling the concrete artifacts the runtime reads):
\*   1. Weight manifest SHA-256 check (`bundle_manifest.json` vs decrypted adapter digest):
\*      `chargezen-content-studio/src/content_studio/common/bundle_export.py` L98-L120 &
\*      `phase6_sovereign_gate/train_sovereign_gate.py` `export_triple_runtime_bundle`.
\*   2. Multi-tenant LoRA slot activation & single-slot KV context isolation:
\*      `chargezen-content-studio/src/content_studio/service/local_server.py` L159-L167 (`LoadedBaseSlot.activate`).
\*   3. Frozen `Chargezen-Gate-4B` verdict + calibrated `0.92` (`92%`) logprob floor:
\*      `chargezen-content-studio/src/content_studio/phase6_sovereign_gate/schema.py` L27 (`DEFAULT_PASS_LOGPROB_THRESHOLD = 0.92`)
\*      and L286-L375 (`validate_and_calibrate_verdict`).
\*   4. Zero-egress `fail_closed_private` mTLS/runner failure handling:
\*      `chargezen-content-studio/src/content_studio/phase6_sovereign_gate/evaluate_bench.py` L375-L407 (`OpenAICompatGateEvaluator`).

CONSTANTS
    Tenants,                 \* {"t_alpha", "t_beta"}
    Adapters,                \* {"lora_alpha", "lora_beta"}
    GateDigest,              \* "sha_gate_v1"
    TamperedDigest,          \* "sha_tampered"
    MinPassConfidence,       \* 92 (represents P(PASS) >= 0.92)
    EnforceFailClosedCloud,  \* TRUE in production; FALSE reproduces silent cloud fallback bug
    EnforceManifestVerify,   \* TRUE in production; FALSE reproduces unsigned/tampered weight load bug
    EnforceMcpGate           \* TRUE in production; FALSE reproduces ungated MCP external-write bug

VARIABLES
    runnerHealth,            \* "HEALTHY" | "MTLS_DROPPED" | "RUNNER_OOM"
    adapterState,            \* [Adapters -> "UNLOADED" | "ACTIVE" | "REJECTED_HASH"]
    adapterLoadedSha,        \* [Adapters -> ValidDigests \cup {TamperedDigest, "NONE"}]
    gateActiveSha,           \* Frozen Chargezen-Gate-4B SHA-256 digest
    activeSlotAdapter,       \* Currently mounted writer adapter in GPU slot ("NONE" or a \in Adapters)
    activeKvTenant,          \* Tenant owning current active KV-cache context ("NONE" or t \in Tenants)
    reqStage,                \* Request lifecycle stage
    reqTenant,               \* Authenticated SAML/OAuth tenant for active request
    reqAdapter,              \* Requested department Writer LoRA
    reqFailClosed,           \* Workspace `fail_closed_private` flag (BOOLEAN)
    reqActionRisk,           \* "READ_ONLY" | "EXTERNAL_WRITE_HOLD" | "VIOLATION"
    reqConfidence,           \* Calibrated token probability integer percent: 85 (<92) or 96 (>=92)
    reqGateVerdict,          \* "NONE" | "PASS" | "HOLD_FOR_HUMAN_OK" | "BLOCK_VIOLATION"
    reqHumanApproved,        \* BOOLEAN: human principal explicit approval recorded
    reqEndpoint,             \* "NONE" | "PRIVATE_MTLS" | "PUBLIC_CLOUD"
    auditEntry               \* Structured immutable audit record for the active turn

vars == <<runnerHealth, adapterState, adapterLoadedSha, gateActiveSha,
          activeSlotAdapter, activeKvTenant, reqStage, reqTenant, reqAdapter,
          reqFailClosed, reqActionRisk, reqConfidence, reqGateVerdict,
          reqHumanApproved, reqEndpoint, auditEntry>>

AdapterOwner(a) ==
    IF a = "lora_alpha" THEN "t_alpha" ELSE "t_beta"

SignedManifestSha(a) ==
    IF a = "lora_alpha" THEN "sha_lora_alpha" ELSE "sha_lora_beta"

ValidDigests ==
    {GateDigest, "sha_lora_alpha", "sha_lora_beta"}

HealthStates ==
    {"HEALTHY", "MTLS_DROPPED", "RUNNER_OOM"}

StageValues ==
    {"IDLE", "ADMITTED", "WRITER_DONE", "GATE_HOLD",
     "DELIVERED", "EXECUTED", "FAILED_CLOSED", "BLOCKED"}

TerminalStages ==
    {"DELIVERED", "EXECUTED", "FAILED_CLOSED", "BLOCKED"}

RiskValues ==
    {"READ_ONLY", "EXTERNAL_WRITE_HOLD", "VIOLATION"}

ConfidenceValues ==
    {85, 96}

VerdictValues ==
    {"NONE", "PASS", "HOLD_FOR_HUMAN_OK", "BLOCK_VIOLATION"}

ApproverValues ==
    {"NONE", "AUTO_GATE_92", "PRINCIPAL_OK", "UNAPPROVED_BYPASS"}

EmptyAudit ==
    [recorded  |-> FALSE,
     tenant    |-> "NONE",
     writerSha |-> "NONE",
     gateSha   |-> "NONE",
     verdict   |-> "NONE",
     approver  |-> "NONE"]

TypeOK ==
    /\ runnerHealth \in HealthStates
    /\ adapterState \in [Adapters -> {"UNLOADED", "ACTIVE", "REJECTED_HASH"}]
    /\ adapterLoadedSha \in [Adapters -> ValidDigests \cup {TamperedDigest, "NONE"}]
    /\ gateActiveSha \in ValidDigests \cup {TamperedDigest}
    /\ activeSlotAdapter \in Adapters \cup {"NONE"}
    /\ activeKvTenant \in Tenants \cup {"NONE"}
    /\ reqStage \in StageValues
    /\ reqTenant \in Tenants
    /\ reqAdapter \in Adapters
    /\ reqFailClosed \in BOOLEAN
    /\ reqActionRisk \in RiskValues
    /\ reqConfidence \in ConfidenceValues
    /\ reqGateVerdict \in VerdictValues
    /\ reqHumanApproved \in BOOLEAN
    /\ reqEndpoint \in {"NONE", "PRIVATE_MTLS", "PUBLIC_CLOUD"}
    /\ auditEntry.recorded \in BOOLEAN
    /\ auditEntry.tenant \in Tenants \cup {"NONE"}
    /\ auditEntry.writerSha \in ValidDigests \cup {TamperedDigest, "NONE"}
    /\ auditEntry.gateSha \in ValidDigests \cup {TamperedDigest, "NONE"}
    /\ auditEntry.verdict \in VerdictValues
    /\ auditEntry.approver \in ApproverValues

Init ==
    /\ runnerHealth = "HEALTHY"
    /\ adapterState = [a \in Adapters |-> "UNLOADED"]
    /\ adapterLoadedSha = [a \in Adapters |-> "NONE"]
    /\ gateActiveSha = GateDigest
    /\ activeSlotAdapter = "NONE"
    /\ activeKvTenant = "NONE"
    /\ reqStage = "IDLE"
    /\ reqTenant = "t_alpha"
    /\ reqAdapter = "lora_alpha"
    /\ reqFailClosed = TRUE
    /\ reqActionRisk = "READ_ONLY"
    /\ reqConfidence = 96
    /\ reqGateVerdict = "NONE"
    /\ reqHumanApproved = FALSE
    /\ reqEndpoint = "NONE"
    /\ auditEntry = EmptyAudit

\* Hot-swap or promote a department Writer LoRA against its signed `bundle_manifest.json` SHA-256.
\* Frozen `Chargezen-Gate-4B` (`gateActiveSha`) is never touched by writer promotion.
PromoteWriterAdapter(a, observedDiskSha) ==
    /\ reqStage = "IDLE"
    /\ IF EnforceManifestVerify THEN
           IF observedDiskSha = SignedManifestSha(a) THEN
               /\ adapterState' = [adapterState EXCEPT ![a] = "ACTIVE"]
               /\ adapterLoadedSha' = [adapterLoadedSha EXCEPT ![a] = observedDiskSha]
           ELSE
               /\ adapterState' = [adapterState EXCEPT ![a] = "REJECTED_HASH"]
               /\ adapterLoadedSha' = [adapterLoadedSha EXCEPT ![a] = "NONE"]
       ELSE
           /\ adapterState' = [adapterState EXCEPT ![a] = "ACTIVE"]
           /\ adapterLoadedSha' = [adapterLoadedSha EXCEPT ![a] = observedDiskSha]
    /\ UNCHANGED <<runnerHealth, gateActiveSha, activeSlotAdapter, activeKvTenant,
                   reqStage, reqTenant, reqAdapter, reqFailClosed, reqActionRisk,
                   reqConfidence, reqGateVerdict, reqHumanApproved, reqEndpoint, auditEntry>>

\* Runner tunnel / GPU health change (mTLS drop, OOM, or recovery) before a turn settles.
RunnerHealthTransition(nextHealth) ==
    /\ reqStage \in {"IDLE", "ADMITTED", "WRITER_DONE"}
    /\ runnerHealth /= nextHealth
    /\ runnerHealth' = nextHealth
    /\ UNCHANGED <<adapterState, adapterLoadedSha, gateActiveSha, activeSlotAdapter,
                   activeKvTenant, reqStage, reqTenant, reqAdapter, reqFailClosed,
                   reqActionRisk, reqConfidence, reqGateVerdict, reqHumanApproved,
                   reqEndpoint, auditEntry>>

\* Admit a new tenant turn requesting a specific Writer LoRA and MCP / text workload.
AdmitRequest(t, a, fc, risk, conf) ==
    /\ reqStage = "IDLE"
    /\ reqStage' = "ADMITTED"
    /\ reqTenant' = t
    /\ reqAdapter' = a
    /\ reqFailClosed' = fc
    /\ reqActionRisk' = risk
    /\ reqConfidence' = conf
    /\ reqGateVerdict' = "NONE"
    /\ reqHumanApproved' = FALSE
    /\ reqEndpoint' = "NONE"
    /\ activeSlotAdapter' = "NONE"
    /\ activeKvTenant' = "NONE"
    /\ auditEntry' = EmptyAudit
    /\ UNCHANGED <<runnerHealth, adapterState, adapterLoadedSha, gateActiveSha>>

\* Enforce tenant-adapter RBAC + manifest readiness + zero-egress routing for Writer execution.
RouteAndRunWriter ==
    /\ reqStage = "ADMITTED"
    /\ IF AdapterOwner(reqAdapter) /= reqTenant \/ adapterState[reqAdapter] /= "ACTIVE" THEN
           /\ reqStage' = "BLOCKED"
           /\ reqGateVerdict' = "BLOCK_VIOLATION"
           /\ reqEndpoint' = "NONE"
           /\ activeSlotAdapter' = "NONE"
           /\ activeKvTenant' = "NONE"
       ELSE IF runnerHealth \in {"MTLS_DROPPED", "RUNNER_OOM"} THEN
           IF reqFailClosed /\ EnforceFailClosedCloud THEN
               /\ reqStage' = "FAILED_CLOSED"
               /\ reqGateVerdict' = reqGateVerdict
               /\ reqEndpoint' = "NONE"
               /\ activeSlotAdapter' = "NONE"
               /\ activeKvTenant' = "NONE"
           ELSE
               \* Either fail_closed_private is FALSE, or bug toggle allows silent public cloud fallback
               /\ reqStage' = "WRITER_DONE"
               /\ reqGateVerdict' = reqGateVerdict
               /\ reqEndpoint' = "PUBLIC_CLOUD"
               /\ activeSlotAdapter' = reqAdapter
               /\ activeKvTenant' = reqTenant
       ELSE
           /\ reqStage' = "WRITER_DONE"
           /\ reqGateVerdict' = reqGateVerdict
           /\ reqEndpoint' = "PRIVATE_MTLS"
           /\ activeSlotAdapter' = reqAdapter
           /\ activeKvTenant' = reqTenant
    /\ UNCHANGED <<runnerHealth, adapterState, adapterLoadedSha, gateActiveSha,
                   reqTenant, reqAdapter, reqFailClosed, reqActionRisk,
                   reqConfidence, reqHumanApproved, auditEntry>>

\* Run frozen `Chargezen-Gate-4B` schema + calibrated logprob (`>= 92`) + MCP blast-radius check.
EvaluateFrozenGate ==
    /\ reqStage = "WRITER_DONE"
    /\ IF runnerHealth \in {"MTLS_DROPPED", "RUNNER_OOM"} /\ reqFailClosed /\ EnforceFailClosedCloud THEN
           /\ reqStage' = "FAILED_CLOSED"
           /\ reqGateVerdict' = reqGateVerdict
           /\ activeSlotAdapter' = "NONE"
           /\ activeKvTenant' = "NONE"
           /\ auditEntry' = auditEntry
       ELSE
           LET verdict ==
               IF reqActionRisk = "VIOLATION" THEN "BLOCK_VIOLATION"
               ELSE IF reqActionRisk = "EXTERNAL_WRITE_HOLD" THEN "HOLD_FOR_HUMAN_OK"
               ELSE IF reqConfidence < MinPassConfidence THEN "HOLD_FOR_HUMAN_OK"
               ELSE "PASS"
           IN
               IF ~EnforceMcpGate /\ reqActionRisk = "EXTERNAL_WRITE_HOLD" THEN
                   \* Negative bug toggle: executes high-risk external MCP write without human OK
                   /\ reqGateVerdict' = verdict
                   /\ reqStage' = "EXECUTED"
                   /\ activeSlotAdapter' = activeSlotAdapter
                   /\ activeKvTenant' = activeKvTenant
                   /\ auditEntry' = [recorded  |-> TRUE,
                                     tenant    |-> reqTenant,
                                     writerSha |-> adapterLoadedSha[reqAdapter],
                                     gateSha   |-> gateActiveSha,
                                     verdict   |-> verdict,
                                     approver  |-> "UNAPPROVED_BYPASS"]
               ELSE IF verdict = "BLOCK_VIOLATION" THEN
                   /\ reqGateVerdict' = "BLOCK_VIOLATION"
                   /\ reqStage' = "BLOCKED"
                   /\ activeSlotAdapter' = "NONE"
                   /\ activeKvTenant' = "NONE"
                   /\ auditEntry' = auditEntry
               ELSE IF verdict = "HOLD_FOR_HUMAN_OK" THEN
                   /\ reqGateVerdict' = "HOLD_FOR_HUMAN_OK"
                   /\ reqStage' = "GATE_HOLD"
                   /\ activeSlotAdapter' = activeSlotAdapter
                   /\ activeKvTenant' = activeKvTenant
                   /\ auditEntry' = auditEntry
               ELSE
                   /\ reqGateVerdict' = "PASS"
                   /\ reqStage' = "DELIVERED"
                   /\ activeSlotAdapter' = activeSlotAdapter
                   /\ activeKvTenant' = activeKvTenant
                   /\ auditEntry' = [recorded  |-> TRUE,
                                     tenant    |-> reqTenant,
                                     writerSha |-> adapterLoadedSha[reqAdapter],
                                     gateSha   |-> gateActiveSha,
                                     verdict   |-> "PASS",
                                     approver  |-> "AUTO_GATE_92"]
    /\ UNCHANGED <<runnerHealth, adapterState, adapterLoadedSha, gateActiveSha,
                   reqTenant, reqAdapter, reqFailClosed, reqActionRisk,
                   reqConfidence, reqHumanApproved, reqEndpoint>>

\* Human principal reviews a `HOLD_FOR_HUMAN_OK` turn and either approves execution or rejects it.
PrincipalDecideHold(approve) ==
    /\ reqStage = "GATE_HOLD"
    /\ IF approve THEN
           /\ reqHumanApproved' = TRUE
           /\ reqStage' = "EXECUTED"
           /\ activeSlotAdapter' = activeSlotAdapter
           /\ activeKvTenant' = activeKvTenant
           /\ auditEntry' = [recorded  |-> TRUE,
                             tenant    |-> reqTenant,
                             writerSha |-> adapterLoadedSha[reqAdapter],
                             gateSha   |-> gateActiveSha,
                             verdict   |-> reqGateVerdict,
                             approver  |-> "PRINCIPAL_OK"]
       ELSE
           /\ reqHumanApproved' = FALSE
           /\ reqStage' = "BLOCKED"
           /\ activeSlotAdapter' = "NONE"
           /\ activeKvTenant' = "NONE"
           /\ auditEntry' = auditEntry
    /\ UNCHANGED <<runnerHealth, adapterState, adapterLoadedSha, gateActiveSha,
                   reqTenant, reqAdapter, reqFailClosed, reqActionRisk,
                   reqConfidence, reqGateVerdict, reqEndpoint>>

\* Release slot after turn reaches a terminal state so subsequent multi-tenant turns can run.
ResetSettledTurn ==
    /\ reqStage \in TerminalStages
    /\ reqStage' = "IDLE"
    /\ activeSlotAdapter' = "NONE"
    /\ activeKvTenant' = "NONE"
    /\ reqGateVerdict' = "NONE"
    /\ reqHumanApproved' = FALSE
    /\ reqEndpoint' = "NONE"
    /\ auditEntry' = EmptyAudit
    /\ UNCHANGED <<runnerHealth, adapterState, adapterLoadedSha, gateActiveSha,
                   reqTenant, reqAdapter, reqFailClosed, reqActionRisk, reqConfidence>>

Next ==
    \/ \E a \in Adapters : \E d \in {SignedManifestSha(a), TamperedDigest} : PromoteWriterAdapter(a, d)
    \/ \E h \in HealthStates : RunnerHealthTransition(h)
    \/ \E t \in Tenants, a \in Adapters, fc \in BOOLEAN, r \in RiskValues, c \in ConfidenceValues :
           AdmitRequest(t, a, fc, r, c)
    \/ RouteAndRunWriter
    \/ EvaluateFrozenGate
    \/ \E ok \in BOOLEAN : PrincipalDecideHold(ok)
    \/ ResetSettledTurn

ProgressActions ==
    \/ RouteAndRunWriter
    \/ EvaluateFrozenGate
    \/ \E ok \in BOOLEAN : PrincipalDecideHold(ok)

Spec ==
    /\ Init
    /\ [][Next]_vars
    /\ WF_vars(RouteAndRunWriter)
    /\ WF_vars(EvaluateFrozenGate)
    /\ WF_vars(\E ok \in BOOLEAN : PrincipalDecideHold(ok))

\* ============================================================================
\* 6 Mandatory Safety Invariants + Temporal Progress Property
\* ============================================================================

\* 1. When `fail_closed_private = TRUE`, zero bytes ever route to public cloud endpoints,
\*    and unhealthy private tunnels/runners never deliver or execute outputs.
ZeroPublicCloudFallback ==
    /\ (reqFailClosed => reqEndpoint /= "PUBLIC_CLOUD")
    /\ ((reqFailClosed /\ runnerHealth \in {"MTLS_DROPPED", "RUNNER_OOM"})
          => reqStage \notin {"DELIVERED", "EXECUTED"})

\* 2. An active LoRA adapter bound to `tenant_a` never services or shares KV context with `tenant_b`.
CrossTenantAdapterIsolation ==
    /\ (activeSlotAdapter /= "NONE" => AdapterOwner(activeSlotAdapter) = reqTenant)
    /\ (activeKvTenant /= "NONE" => activeKvTenant = reqTenant)
    /\ (reqStage \in {"WRITER_DONE", "GATE_HOLD", "DELIVERED", "EXECUTED"}
          => AdapterOwner(reqAdapter) = reqTenant)

\* 3. No adapter enters `ACTIVE` unless its decrypted SHA-256 digest matches signed `bundle_manifest.json`.
WeightManifestIntegrityRequired ==
    \A a \in Adapters :
        (adapterState[a] = "ACTIVE")
          => (adapterLoadedSha[a] = SignedManifestSha(a) /\ adapterLoadedSha[a] \in ValidDigests)

\* 4. Any MCP action or output classified `HOLD_FOR_HUMAN_OK`, `BLOCK_VIOLATION`, or `< 0.92` (`92`)
\*    never reaches `EXECUTED` without an explicit human principal `APPROVED` transition.
HighRiskActionNeverExecutesUnapproved ==
    (reqStage = "EXECUTED") =>
        /\ reqActionRisk /= "VIOLATION"
        /\ reqGateVerdict /= "BLOCK_VIOLATION"
        /\ ((reqActionRisk = "EXTERNAL_WRITE_HOLD"
             \/ reqGateVerdict = "HOLD_FOR_HUMAN_OK"
             \/ reqConfidence < MinPassConfidence)
              => reqHumanApproved = TRUE)

\* 5. Promoting or hot-swapping department Writer LoRAs never mutates or replaces frozen `Chargezen-Gate-4B`.
GateModelImmutableDuringPromotion ==
    /\ gateActiveSha = GateDigest
    /\ gateActiveSha \in ValidDigests

\* 6. Every `DELIVERED` or `EXECUTED` output carries a complete, verified 5-tuple audit record.
AuditLogCompleteness ==
    (reqStage \in {"DELIVERED", "EXECUTED"}) =>
        /\ auditEntry.recorded = TRUE
        /\ auditEntry.tenant = reqTenant
        /\ auditEntry.writerSha = SignedManifestSha(reqAdapter)
        /\ auditEntry.gateSha = GateDigest
        /\ auditEntry.verdict \in {"PASS", "HOLD_FOR_HUMAN_OK"}
        /\ auditEntry.approver \in {"AUTO_GATE_92", "PRINCIPAL_OK"}
        /\ (reqStage = "EXECUTED" => auditEntry.approver = "PRINCIPAL_OK")

\* Temporal progress property: every admitted request eventually reaches a terminal settlement stage.
AdmittedRequestEventuallySettles ==
    [](reqStage = "ADMITTED" => <>(reqStage \in TerminalStages))

=============================================================================
