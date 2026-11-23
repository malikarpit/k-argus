//! # kargus-pep
//! Zone 3E Target Policy Enforcement Point & Admission Gate.
//! Conforms to ADR-0004, ADR-0005, ADR-0007, ADR-0020, and Grand Safety Composition Lemma 7.2-A.

pub mod admission;
// The divergent prototype gate remains in the repository only as historical
// source; it is deliberately not compiled or exported.  All callers use the
// canonical `admission::evaluate_admission` predicate.
pub mod audit;
pub mod challenge;
pub mod dry_run;
pub mod replay;

// Phase ENG-10: Bounded Local Enforcement via eBPF LSM & Actuators
pub mod actuator;
pub mod conflict;
pub mod dedup;
pub mod exhaustion;
pub mod feedback;
pub mod oracle;
pub mod partition;
pub mod pipeline;
pub mod recheck;
pub mod saga;
pub mod timing;
pub mod transaction;

pub use admission::{
    evaluate_admission, verify_epoch_freshness, AdmissionContext, AdmissionError,
    MAX_LEASE_DURATION_NS,
};
pub use audit::{
    compute_audit_record_hash, verify_audit_log_file, verify_audit_log_file_strict,
    AuditLogVerificationReport, AuditLogger, AuditVerificationError, AUDIT_HEAD_MAGIC,
    AUDIT_WAL_MAGIC,
};
pub use challenge::{ChallengeStore, PendingChallenges, TrackedChallenge, DEFAULT_MAX_CHALLENGES};
pub use dry_run::{DryRunDecisionTrace, DryRunTracer};
pub use replay::{
    BoundedBloomFilter, DurablePepReplayStore, PepReplayTracker, SlidingBitmaskReplayTracker,
    TargetReplayManager, TwoTierReplayStore, MAX_FORWARD_WINDOW,
};

pub use actuator::{
    default_protected_ipv4_subnets, default_protected_ipv6_subnets, plan_reconciliation_diff,
    refuse_resurrect_expired_lease, ActuatorError, BackendRecoveryOutcome, BpfLsmActuator,
    CallerZone, CgroupFreezeError,
    CgroupFreezePoller, CgroupFreezeWatchdog, CgroupFreezerActuator, CgroupRecoverySupervisor,
    CgroupWatchdogHandle, ContainmentLeaseRecord, ControllerOwnership, CorrectiveDriftProposal,
    DeclaredSecurityPosture, DenialMechanismScope, DurableContainmentJournal,
    DurableNetworkLeaseJournal, IpNetworkScope, IpPrefix, IpPrefixV6, KargusLpmKey, KargusLpmKeyV6,
    KargusXdpActionVal, LeaseState, NetworkContainmentLeaseRecord, NetworkRecoverySupervisor,
    ObservedSecurityState, PepReconciliationActuator, PidfdActuator, PrivilegedObservationBoundary,
    ReconciliationAction, ReconciliationAuthContext, ReconciliationControllerRegistry,
    ReconciliationHysteresisTracker, ReconciliationStatus, ThawOutcome, ThreatReason, XdpAction,
    XdpActuator, XdpAttachmentMode, XdpError, XdpTransactionReceipt, DEFAULT_BPF_LSM_LINK_PIN_PATH,
    DEFAULT_BPF_LSM_MAP_PIN_PATH, DEFAULT_MAX_XDP_RULES, DEFAULT_XDP_LINK_PIN_PATH,
    DEFAULT_XDP_LPM_MAP_PIN_PATH, KARGUS_DENY_EXEC, KARGUS_DENY_FILE, KARGUS_DENY_SOCKET,
};

pub use conflict::{ConflictDomainLockTable, ERR_CONFLICT_CONCURRENT, ERR_FENCE_SUPERSEDED};
pub use dedup::{DedupCheckResult, DeduplicationStore, ExecutionReceipt};
pub use exhaustion::{
    AuditRetentionGuard, BackpressureController, BackpressureRejection, HysteresisState,
    LifecycleManager, LifecyclePhase, ResourceExhaustionState, ResourcePressureLevel,
    TelemetryDecision, TelemetryGapPolicy, WatermarkHysteresis,
};
pub use feedback::{
    AuthenticatedReceiptEvent, ConflictingObservationRecord, FeedbackError, PmuActivityAssessment,
    ReassessmentAction, ReassessmentFeedbackProcessor, ReassessmentTriggerReason, TriTierStatus,
};
pub use kargus_auth::presenter;
pub use kargus_auth::presenter::{build_execution_request, present_capability_to_pep, sign_dpop};
pub use oracle::{ObservationOracle, OracleObservation};
pub use partition::{
    ActionImpactTier, MergedHistorySummary, ParaconsistentObservation, PartitionPolicyGuard,
    PartitionTopologyState, ReconnectDwellSuppressed, MIN_STABILITY_DWELL_NS,
};
pub use pipeline::{
    AdmittedCgroupMutation, AdmittedXdpMutation, PipelineExecutionResult, TargetPepPipeline,
};
pub use recheck::{RecheckResult, StateRechecker};
pub use saga::{RollbackSagaCoordinator, SagaOutcome};
pub use timing::PepTimingAdapter;
pub use transaction::{
    AuthorizedFallbackValidator, FallbackVetoError, PreCommitInspector,
    TransactionalExecutionState, TransactionalFeedbackReceipt, TransactionalLogRecord,
    TransactionalWalJournal,
};
