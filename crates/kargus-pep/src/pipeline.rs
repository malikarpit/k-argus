// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # pipeline.rs
//! Unified Target Policy Enforcement Point Execution Pipeline.
//! Implements the 9-stage containment datapath from Capability Ingestion to Sealed Audit Logging.
//! Conforms to ADR-0015, ADR-0017, ADR-0020, ADR-0024, and Invariants P5.6, P5.7.

use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::time::{Duration, Instant};

use kargus_common::enforcement::{ActionContract, ContainmentInstruction};
use kargus_common::{
    conflict_domain_key, parse_cgroup_id, parse_uuid_to_bytes, ActionAuditRecord,
    CapabilityEnvelope, CapabilityToken, ConfirmationLevel, ContainmentActionType,
    ExecutionOutcome,
};

use crate::actuator::bpf::{KARGUS_DENY_EXEC, KARGUS_DENY_FILE, KARGUS_DENY_SOCKET};
use crate::actuator::xdp::{IpPrefix, XdpActuator};
use crate::actuator::{BpfLsmActuator, CgroupFreezerActuator};
use crate::admission::{evaluate_admission, AdmissionContext, MAX_LEASE_DURATION_NS};
use crate::audit::AuditLogger;
use crate::conflict::ConflictDomainLockTable;
use crate::dedup::{DedupCheckResult, DeduplicationStore, ExecutionReceipt};
use crate::oracle::{ObservationOracle, OracleObservation};
use crate::recheck::{RecheckResult, StateRechecker};
use crate::replay::PepReplayTracker;
use crate::transaction::{
    AuthorizedFallbackValidator, PreCommitInspector, TransactionalExecutionState,
    TransactionalFeedbackReceipt,
};

/// Results emitted by the complete containment pipeline execution.
#[derive(Debug)]
pub struct PipelineExecutionResult {
    pub outcome: ExecutionOutcome,
    pub confirmation_level: ConfirmationLevel,
    pub audit_record: ActionAuditRecord,
    pub latency_ns: u64,
    pub transactional_state: TransactionalExecutionState,
    pub feedback_receipt: Option<TransactionalFeedbackReceipt>,
}

impl PipelineExecutionResult {
    pub fn failed(
        outcome: ExecutionOutcome,
        confirmation_level: ConfirmationLevel,
        audit_record: ActionAuditRecord,
        latency_ns: u64,
    ) -> Self {
        Self {
            outcome,
            confirmation_level,
            audit_record,
            latency_ns,
            transactional_state: TransactionalExecutionState::Failed,
            feedback_receipt: None,
        }
    }
}

struct AuditIdentity {
    audit_id: String,
    capability_id: String,
    proposal_id: String,
}

struct ConflictDomain {
    label: String,
    key: [u8; 32],
}

impl ConflictDomain {
    fn from_token(token: &CapabilityToken) -> Result<Self, ExecutionOutcome> {
        let target = token
            .target_process
            .as_ref()
            .ok_or(ExecutionOutcome::RejectedTargetMismatch)?;
        let boot = parse_uuid_to_bytes(&target.host_boot_uuid)
            .ok_or(ExecutionOutcome::RejectedTargetMismatch)?;
        let cgroup =
            parse_cgroup_id(&target.cgroup_uuid).ok_or(ExecutionOutcome::RejectedTargetMismatch)?;
        let resource = &token.target_resource;
        let label = if resource.is_empty() {
            format!("domain:{cgroup}")
        } else {
            format!("domain:xdp:{resource}")
        };
        Ok(Self {
            label,
            key: conflict_domain_key(&boot, cgroup, resource),
        })
    }

    fn reserve(
        &self,
        token: &CapabilityToken,
        audit_fence: u64,
        locks: &ConflictDomainLockTable,
        replay: &impl PepReplayTracker,
    ) -> Result<(), ExecutionOutcome> {
        let fence = token.conflict_domain_fence;
        if replay
            .conflict_domain_watermark(&self.key)
            .is_some_and(|previous| fence <= previous)
        {
            return Err(ExecutionOutcome::RejectedFenceSuperseded);
        }
        if fence == 0 {
            // Previously issued tokens retain their original checks until this
            // domain has accepted a durable fence. They cannot cross it.
            return locks
                .try_acquire(&self.label, audit_fence)
                .map_err(|_| ExecutionOutcome::RejectedStalePolicyEpoch);
        }
        if !replay.durable_backend_ready() || !replay.target_capacity_available(&self.key) {
            return Err(ExecutionOutcome::RejectedActuatorUnavailable);
        }
        locks
            .reserve_durable_domain(&self.label)
            .map_err(|_| ExecutionOutcome::RejectedFenceSuperseded)
    }
}

/// Opaque, action-scoped authorization for one pinned cgroup freezer write.
/// It closes the delay between durable admission and the actual control-file
/// write without granting the cgroup actuator ambient authority.
pub struct AdmittedCgroupMutation {
    target_cgroup_id: u64,
    frozen: bool,
    not_after_monotonic_ns: u64,
    lease_expiry_boottime_ns: u64,
    target_pid: u32,
}

impl AdmittedCgroupMutation {
    #[cfg(any(test, feature = "test-support"))]
    pub fn new_test_receipt(
        target_cgroup_id: u64,
        frozen: bool,
        target_pid: u32,
        duration: Duration,
    ) -> Self {
        let now_mono = kargus_common::try_monotonic_now_ns().unwrap_or(1_000_000_000);
        let now_boot = kargus_common::try_boottime_now_ns().unwrap_or(1_000_000_000);
        let dur_ns = duration.as_nanos() as u64;
        Self {
            target_cgroup_id,
            frozen,
            not_after_monotonic_ns: now_mono.saturating_add(dur_ns),
            lease_expiry_boottime_ns: now_boot.saturating_add(dur_ns),
            target_pid,
        }
    }

    fn from_admitted_token(
        token: &CapabilityToken,
        target_cgroup_id: u64,
        ctx: &AdmissionContext,
    ) -> Option<Self> {
        let frozen = match token.action_type() {
            ContainmentActionType::ActionTypeCgroupFreeze => true,
            ContainmentActionType::ActionTypeCgroupThaw => false,
            _ => return None,
        };
        let validity = token.validity.as_ref()?;
        if target_cgroup_id == 0
            || ctx.current_time_ns == 0
            || ctx.current_wall_time_unix_ns == 0
            || ctx.current_wall_time_unix_ns < validity.not_before_ns
            || ctx.current_wall_time_unix_ns >= validity.not_after_ns
            || validity.not_after_ns < validity.not_before_ns
            || validity.not_after_ns.saturating_sub(validity.not_before_ns) > MAX_LEASE_DURATION_NS
        {
            return None;
        }
        let remaining_lease_ns = validity
            .not_after_ns
            .checked_sub(ctx.current_wall_time_unix_ns)?;
        let not_after_monotonic_ns = ctx.current_time_ns.checked_add(remaining_lease_ns)?;
        let lease_expiry_boottime_ns = kargus_common::try_boottime_now_ns()
            .ok()?
            .checked_add(remaining_lease_ns)?;
        if kargus_common::try_monotonic_now_ns().ok()? >= not_after_monotonic_ns
            || kargus_common::try_boottime_now_ns().ok()? >= lease_expiry_boottime_ns
        {
            return None;
        }
        let target_pid = token
            .target_process
            .as_ref()
            .map(|p| p.host_pid)
            .unwrap_or(0);
        Some(Self {
            target_cgroup_id,
            frozen,
            not_after_monotonic_ns,
            lease_expiry_boottime_ns,
            target_pid,
        })
    }

    #[allow(dead_code)]
    pub(crate) fn target_pid(&self) -> u32 {
        self.target_pid
    }

    pub(crate) fn permits(&self, target_cgroup_id: u64, frozen: bool) -> bool {
        target_cgroup_id == self.target_cgroup_id
            && frozen == self.frozen
            && kargus_common::try_monotonic_now_ns()
                .map(|now| now < self.not_after_monotonic_ns)
                .unwrap_or(false)
            && kargus_common::try_boottime_now_ns()
                .map(|now| now < self.lease_expiry_boottime_ns)
                .unwrap_or(false)
    }
}

/// Unforgeable, short-lived proof that the canonical admission gate accepted
/// this exact BPF action and target. Fields stay private to this module; the
/// actuator can only inspect the bound mutation and live lease.
pub(crate) struct AdmittedBpfMutation {
    target_cgroup_id: u64,
    allowed_flags: u32,
    remove: bool,
    not_after_monotonic_ns: u64,
    lease_expiry_boottime_ns: u64,
}

impl AdmittedBpfMutation {
    fn from_admitted_token(
        token: &CapabilityToken,
        target_cgroup_id: u64,
        ctx: &AdmissionContext,
    ) -> Option<Self> {
        let (allowed_flags, remove) = match token.action_type() {
            ContainmentActionType::ActionTypeNetworkIsolate if token.target_resource.is_empty() => {
                (KARGUS_DENY_SOCKET, false)
            }
            ContainmentActionType::ActionTypeNetworkRelease if token.target_resource.is_empty() => {
                (KARGUS_DENY_SOCKET, true)
            }
            ContainmentActionType::ActionTypeCgroupFreeze => {
                // Tier E2 escalation fallback under ADR-0024 & SEC-PRIV-02
                (KARGUS_DENY_SOCKET, false)
            }
            ContainmentActionType::ActionTypeCgroupThaw => {
                // Finding 6 (P1): Only authorize BPF socket denial clearance if
                // socket restriction was part of the specific lease/fallback or an authorized release
                let socket_restriction_authorized = token.fallback_action
                    == ContainmentActionType::ActionTypeNetworkIsolate as i32
                    || token.authorized_undo_action
                        == ContainmentActionType::ActionTypeNetworkRelease as i32
                    || token.target_resource == "network_release"
                    || token.target_resource == "bpf_socket";
                if socket_restriction_authorized {
                    (KARGUS_DENY_SOCKET, true)
                } else {
                    return None;
                }
            }
            ContainmentActionType::ActionTypeBpfLsmBlock => (
                KARGUS_DENY_EXEC | KARGUS_DENY_SOCKET | KARGUS_DENY_FILE,
                false,
            ),
            ContainmentActionType::ActionTypeBpfLsmRelease => (
                KARGUS_DENY_EXEC | KARGUS_DENY_SOCKET | KARGUS_DENY_FILE,
                true,
            ),
            // Other action types do not authorize a BPF map write. In
            // particular, SAFE_HOLD is not an alias for a socket-deny bit.
            _ => return None,
        };
        let validity = token.validity.as_ref()?;
        if target_cgroup_id == 0
            || ctx.current_time_ns == 0
            || ctx.current_wall_time_unix_ns == 0
            || ctx.current_wall_time_unix_ns < validity.not_before_ns
            || ctx.current_wall_time_unix_ns >= validity.not_after_ns
            || validity.not_after_ns.saturating_sub(validity.not_before_ns) > MAX_LEASE_DURATION_NS
        {
            return None;
        }
        let remaining_lease_ns = validity
            .not_after_ns
            .checked_sub(ctx.current_wall_time_unix_ns)?;
        let not_after_monotonic_ns = ctx.current_time_ns.checked_add(remaining_lease_ns)?;
        let now_boottime_ns = kargus_common::try_boottime_now_ns().ok()?;
        let lease_expiry_boottime_ns = now_boottime_ns.checked_add(remaining_lease_ns)?;
        if kargus_common::try_monotonic_now_ns().ok()? >= not_after_monotonic_ns
            || kargus_common::try_boottime_now_ns().ok()? >= lease_expiry_boottime_ns
        {
            return None;
        }
        Some(Self {
            target_cgroup_id,
            allowed_flags,
            remove,
            not_after_monotonic_ns,
            lease_expiry_boottime_ns,
        })
    }

    pub(crate) fn permits(&self, target_cgroup_id: u64, flags: u32, remove: bool) -> bool {
        if target_cgroup_id != self.target_cgroup_id
            || flags != self.allowed_flags
            || remove != self.remove
        {
            return false;
        }
        kargus_common::try_monotonic_now_ns()
            .map(|now_ns| now_ns < self.not_after_monotonic_ns)
            .unwrap_or(false)
            && kargus_common::try_boottime_now_ns()
                .map(|now_ns| now_ns < self.lease_expiry_boottime_ns)
                .unwrap_or(false)
    }

    pub(crate) fn lease_expiry_boottime_ns(&self) -> u64 {
        self.lease_expiry_boottime_ns
    }
}

/// Opaque receipt binding a successful PEP decision to one exact XDP prefix
/// and its suspend-aware kernel lease deadline.
pub struct AdmittedXdpMutation {
    prefix: IpPrefix,
    #[cfg(target_os = "linux")]
    lease_expiry_monotonic_ns: u64,
    #[cfg(target_os = "linux")]
    lease_expiry_boottime_ns: u64,
    #[cfg(target_os = "linux")]
    block: bool,
}

impl AdmittedXdpMutation {
    #[cfg(any(test, feature = "test-support"))]
    #[allow(unused_variables)]
    pub fn new_test_receipt(prefix: IpPrefix, block: bool, duration: Duration) -> Self {
        let now_mono = kargus_common::try_monotonic_now_ns().unwrap_or(1_000_000_000);
        let now_boot = kargus_common::try_boottime_now_ns().unwrap_or(1_000_000_000);
        let dur_ns = duration.as_nanos() as u64;
        Self {
            prefix,
            #[cfg(target_os = "linux")]
            lease_expiry_monotonic_ns: now_mono.saturating_add(dur_ns),
            #[cfg(target_os = "linux")]
            lease_expiry_boottime_ns: now_boot.saturating_add(dur_ns),
            #[cfg(target_os = "linux")]
            block,
        }
    }

    pub(crate) fn from_admitted_token(
        token: &CapabilityToken,
        ctx: &AdmissionContext,
    ) -> Option<Self> {
        match token.action_type() {
            ContainmentActionType::ActionTypeNetworkIsolate
            | ContainmentActionType::ActionTypeNetworkRelease
            | ContainmentActionType::ActionTypeCgroupFreeze
                if !token.target_resource.is_empty() => {}
            _ => return None,
        }
        if ctx.current_time_ns == 0 || ctx.current_wall_time_unix_ns == 0 {
            return None;
        }
        let prefix = IpPrefix::parse(&token.target_resource).ok()?;
        if format!("{}/{}", prefix.addr, prefix.prefixlen) != token.target_resource {
            return None;
        }
        let validity = token.validity.as_ref()?;
        if ctx.current_wall_time_unix_ns < validity.not_before_ns
            || validity.not_after_ns <= ctx.current_wall_time_unix_ns
            || validity.not_after_ns < validity.not_before_ns
            || validity.not_after_ns.saturating_sub(validity.not_before_ns) > MAX_LEASE_DURATION_NS
        {
            return None;
        }
        let remaining_lease_ns = validity
            .not_after_ns
            .checked_sub(ctx.current_wall_time_unix_ns)?;
        let lease_expiry_monotonic_ns = ctx.current_time_ns.checked_add(remaining_lease_ns)?;
        let lease_expiry_boottime_ns = kargus_common::try_boottime_now_ns()
            .ok()?
            .checked_add(remaining_lease_ns)?;
        if kargus_common::try_monotonic_now_ns().ok()? >= lease_expiry_monotonic_ns
            || kargus_common::try_boottime_now_ns().ok()? >= lease_expiry_boottime_ns
        {
            return None;
        }
        Some(Self {
            prefix,
            #[cfg(target_os = "linux")]
            lease_expiry_monotonic_ns,
            #[cfg(target_os = "linux")]
            lease_expiry_boottime_ns,
            #[cfg(target_os = "linux")]
            block: token.action_type() != ContainmentActionType::ActionTypeNetworkRelease,
        })
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn permits(&self, prefix: &IpPrefix) -> bool {
        self.prefix == *prefix
            && kargus_common::try_monotonic_now_ns()
                .map(|now| now < self.lease_expiry_monotonic_ns)
                .unwrap_or(false)
            && kargus_common::try_boottime_now_ns()
                .map(|now| now < self.lease_expiry_boottime_ns)
                .unwrap_or(false)
    }

    pub(crate) fn prefix(&self) -> &IpPrefix {
        &self.prefix
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn lease_expiry_ns(&self) -> u64 {
        self.lease_expiry_boottime_ns
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn is_block(&self) -> bool {
        self.block
    }
}

/// Target PEP Orchestrator binding all security substrates into an atomic execution pipeline.
pub struct TargetPepPipeline<'a> {
    pub conflict_table: &'a ConflictDomainLockTable,
    pub dedup_store: &'a DeduplicationStore,
    pub audit_logger: &'a mut AuditLogger,
    pub bpf_actuator: &'a BpfLsmActuator,
    pub xdp_actuator: Option<&'a XdpActuator>,
}

impl<'a> TargetPepPipeline<'a> {
    pub fn new(
        conflict_table: &'a ConflictDomainLockTable,
        dedup_store: &'a DeduplicationStore,
        audit_logger: &'a mut AuditLogger,
        bpf_actuator: &'a BpfLsmActuator,
    ) -> Self {
        Self {
            conflict_table,
            dedup_store,
            audit_logger,
            bpf_actuator,
            xdp_actuator: None,
        }
    }

    /// Enables the separately scoped XDP datapath. Network capabilities with
    /// no `target_resource` retain cgroup-scoped LSM isolation; an exact CIDR
    /// scope is routed only to the verified XDP backend.
    pub fn with_xdp_actuator(mut self, xdp_actuator: &'a XdpActuator) -> Self {
        self.xdp_actuator = Some(xdp_actuator);
        self
    }

    /// Authenticates and records a refusal for a capability whose action is
    /// outside a shared-map owner's actuator allowlist. This path deliberately
    /// runs only the canonical read-only admission preflight: it never reserves
    /// a conflict domain, commits replay state, or reaches an actuator. Callers
    /// must leave target challenges unconsumed and pass a context without a
    /// pending challenge so challenge-bearing requests fail closed as well.
    #[expect(
        clippy::too_many_arguments,
        reason = "Preserve explicit admission inputs for the owner-only validation path"
    )]
    pub fn refuse_unsupported_owner_action<R: PepReplayTracker>(
        &mut self,
        audit_id: String,
        proposal_id: String,
        envelope: &CapabilityEnvelope,
        token: &CapabilityToken,
        proof_of_possession_sig: Option<&[u8]>,
        presenter_pubkey: Option<&[u8; 32]>,
        replay_tracker: &mut R,
        admission_ctx: &AdmissionContext,
    ) -> PipelineExecutionResult {
        let started = Instant::now();
        let mut validation_ctx = admission_ctx.clone();
        validation_ctx.dry_run_mode = true;
        validation_ctx.pending_challenge_nonce = None;
        validation_ctx.challenge_issued_boottime_ns = None;
        validation_ctx.challenge_ttl_ms = None;

        let preflight_outcome = evaluate_admission(
            envelope,
            token,
            proof_of_possession_sig,
            presenter_pubkey,
            replay_tracker,
            &validation_ctx,
        );
        let outcome = if preflight_outcome == ExecutionOutcome::DryRunAdmitted {
            ExecutionOutcome::RejectedActuatorUnavailable
        } else {
            preflight_outcome
        };
        let latency_ns = started.elapsed().as_nanos() as u64;
        let fencing_token = if token.conflict_domain_fence == 0 {
            token
                .epochs
                .as_ref()
                .map_or(1, |epochs| epochs.policy_epoch)
        } else {
            token.conflict_domain_fence
        };
        let (outcome, confirmation_level, audit_record) = self.record_audit(
            AuditIdentity {
                audit_id,
                capability_id: token.capability_id.clone(),
                proposal_id,
            },
            outcome,
            admission_ctx.current_time_ns,
            latency_ns,
            ConfirmationLevel::Unspecified,
            fencing_token,
        );
        PipelineExecutionResult::failed(outcome, confirmation_level, audit_record, latency_ns)
    }

    /// Generates a fresh 16-byte target challenge nonce bound to the target's current CLOCK_BOOTTIME.
    /// Conforms to FIX-039, FIX-042, and REQ-TIME-002.
    pub fn issue_challenge(
        ttl_ms: u32,
    ) -> Result<kargus_common::clock::TargetChallenge, std::io::Error> {
        let mut nonce = [0u8; 16];
        let mut f = std::fs::File::open("/dev/urandom")?;
        use std::io::Read;
        f.read_exact(&mut nonce)?;
        let now_boot = kargus_common::try_boottime_now_ns()?;
        Ok(kargus_common::clock::TargetChallenge::new(
            nonce, now_boot, ttl_ms,
        ))
    }

    fn record_audit(
        &mut self,
        identity: AuditIdentity,
        outcome: ExecutionOutcome,
        admission_time_ns: u64,
        latency_ns: u64,
        confirmation_level: ConfirmationLevel,
        fencing_token: u64,
    ) -> (ExecutionOutcome, ConfirmationLevel, ActionAuditRecord) {
        let AuditIdentity {
            audit_id,
            capability_id,
            proposal_id,
        } = identity;
        match self.audit_logger.emit_audit_record(
            audit_id.clone(),
            capability_id.clone(),
            proposal_id.clone(),
            outcome,
            admission_time_ns,
            latency_ns,
            confirmation_level,
            fencing_token,
        ) {
            Ok(record) => (outcome, confirmation_level, record),
            Err(e) => {
                eprintln!(
                    "[PEP-AUDIT] CRITICAL: Durable audit WAL append failed: {}",
                    e
                );
                // FAIL-CLOSED: If durable WAL append fails, high-impact actuation outcomes
                // are strictly downgraded to SafeHold to prevent unaccountable execution.
                let safe_outcome = ExecutionOutcome::SafeHold;
                let safe_level = ConfirmationLevel::Unspecified;
                let emergency_audit_id = format!("{}-wal-err", audit_id);
                let prev_hash = self.audit_logger.last_hash();
                let current_hash = crate::audit::compute_audit_record_hash(
                    &emergency_audit_id,
                    &capability_id,
                    &proposal_id,
                    safe_outcome as i32,
                    admission_time_ns,
                    latency_ns,
                    self.audit_logger.pep_id(),
                    &prev_hash,
                    safe_level as i32,
                    fencing_token,
                );
                let emergency_record = ActionAuditRecord {
                    audit_id: emergency_audit_id,
                    capability_id,
                    proposal_id,
                    outcome: safe_outcome as i32,
                    admission_time_ns,
                    actuation_latency_ns: latency_ns,
                    executing_pep_id: self.audit_logger.pep_id().to_string(),
                    prev_audit_record_hash: prev_hash.to_vec(),
                    current_audit_record_hash: current_hash.to_vec(),
                    confirmation_level: safe_level as i32,
                    fencing_token,
                };
                if let Err(spill_err) = crate::audit::append_emergency_spill(
                    self.audit_logger.emergency_dir(),
                    &emergency_record,
                ) {
                    eprintln!(
                        "[PEP-AUDIT] CRITICAL: Emergency spill write failed: {}",
                        spill_err
                    );
                }
                (safe_outcome, safe_level, emergency_record)
            }
        }
    }

    /// Executes the full target containment pipeline with TOCTOU recheck, handle pinning,
    /// atomic actuation, independent observation verification, and sealed audit chaining.
    #[expect(
        clippy::too_many_arguments,
        reason = "Preserve the public PEP execution API and explicit security context inputs"
    )]
    pub fn execute_containment<R: PepReplayTracker>(
        &mut self,
        audit_id: String,
        proposal_id: String,
        envelope: &CapabilityEnvelope,
        token: &CapabilityToken,
        proof_of_possession_sig: Option<&[u8]>,
        presenter_pubkey: Option<&[u8; 32]>,
        replay_tracker: &mut R,
        admission_ctx: &AdmissionContext,
        _cgroup_fs_root: &Path,
    ) -> PipelineExecutionResult {
        let t_start = Instant::now();
        let admission_time_ns = admission_ctx.current_time_ns;
        let fencing_token = if token.conflict_domain_fence == 0 {
            token.epochs.as_ref().map_or(1, |e| e.policy_epoch)
        } else {
            token.conflict_domain_fence
        };

        // Prepare the idempotency key, but do not consult it until after current
        // target-side admission. A historical receipt cannot override revocation,
        // policy/topology epochs, proof-of-possession, or local safety state.
        let action_digest = &token.canonical_action_digest;
        let dedup_key = DeduplicationStore::derive_key(&token.capability_id, action_digest);
        let instruction = match token.action_type() {
            ContainmentActionType::ActionTypeCgroupFreeze => ContainmentInstruction::Freeze,
            ContainmentActionType::ActionTypeCgroupThaw => ContainmentInstruction::Thaw,
            // A placeholder contract for the fail-closed unsupported case below;
            // SAFE_HOLD is rejected by admission and never reaches actuation.
            ContainmentActionType::ActionTypeSafeHold => ContainmentInstruction::Freeze,
            ContainmentActionType::ActionTypeProcessTerminate => ContainmentInstruction::Terminate,
            ContainmentActionType::ActionTypeNetworkIsolate => ContainmentInstruction::Isolate,
            ContainmentActionType::ActionTypeNetworkRelease => ContainmentInstruction::Release,
            ContainmentActionType::ActionTypeBpfLsmBlock => ContainmentInstruction::BpfBlock,
            ContainmentActionType::ActionTypeBpfLsmRelease => ContainmentInstruction::BpfRelease,
            _ => ContainmentInstruction::Freeze,
        };
        let contract = ActionContract::for_instruction(instruction, "target");

        // Stage 1: Authenticate and preflight all non-mutating predicates. The
        // dry-run clone prevents replay consumption until Stage 3 has pinned
        // and verified the actual target process and cgroup.
        let mut preflight_ctx = admission_ctx.clone();
        preflight_ctx.dry_run_mode = true;
        let preflight_outcome = evaluate_admission(
            envelope,
            token,
            proof_of_possession_sig,
            presenter_pubkey,
            replay_tracker,
            &preflight_ctx,
        );

        if preflight_outcome != ExecutionOutcome::DryRunAdmitted {
            let latency_ns = t_start.elapsed().as_nanos() as u64;
            let (outcome, confirmation_level, audit) = self.record_audit(
                AuditIdentity {
                    audit_id,
                    capability_id: token.capability_id.clone(),
                    proposal_id,
                },
                preflight_outcome,
                admission_time_ns,
                latency_ns,
                ConfirmationLevel::Unspecified,
                fencing_token,
            );
            return PipelineExecutionResult::failed(outcome, confirmation_level, audit, latency_ns);
        }
        if admission_ctx.dry_run_mode {
            let latency_ns = t_start.elapsed().as_nanos() as u64;
            let (outcome, confirmation_level, audit) = self.record_audit(
                AuditIdentity {
                    audit_id,
                    capability_id: token.capability_id.clone(),
                    proposal_id,
                },
                ExecutionOutcome::DryRunAdmitted,
                admission_time_ns,
                latency_ns,
                ConfirmationLevel::Accepted,
                fencing_token,
            );
            return PipelineExecutionResult {
                outcome,
                confirmation_level,
                audit_record: audit,
                latency_ns,
                transactional_state: TransactionalExecutionState::Admitted,
                feedback_receipt: None,
            };
        }

        // Stage 2: Conflict Domain Mutual Exclusion & Monotonic Fencing (P5.7-09, P5.6-11)
        let reservation = ConflictDomain::from_token(token).and_then(|domain| {
            domain.reserve(token, fencing_token, self.conflict_table, replay_tracker)?;
            Ok(domain)
        });
        let domain = match reservation {
            Ok(domain) => domain,
            Err(rejection) => {
                let latency_ns = t_start.elapsed().as_nanos() as u64;
                let (outcome, confirmation_level, audit) = self.record_audit(
                    AuditIdentity {
                        audit_id,
                        capability_id: token.capability_id.clone(),
                        proposal_id,
                    },
                    rejection,
                    admission_time_ns,
                    latency_ns,
                    ConfirmationLevel::Accepted,
                    fencing_token,
                );
                return PipelineExecutionResult::failed(
                    outcome,
                    confirmation_level,
                    audit,
                    latency_ns,
                );
            }
        };
        let domain_id = domain.label;

        // Stage 3: TOCTOU State Recheck & Atomic Handle Pinning (P5.6-01, P5.6-02, P5.6-13)
        // Network-scoped containment actions (XDP CIDR drops/releases per ADR-0020) target
        // network packets at the interface layer and do not mutate local host process cgroups.
        let is_network_xdp_action = matches!(
            token.action_type(),
            ContainmentActionType::ActionTypeNetworkIsolate
                | ContainmentActionType::ActionTypeNetworkRelease
        ) && !token.target_resource.is_empty();

        let (pinned_pidfd, pinned_cgroup, target_cgroup_id) = if is_network_xdp_action {
            let cid = token
                .target_process
                .as_ref()
                .and_then(|t| kargus_common::parse_cgroup_id(&t.cgroup_uuid))
                .unwrap_or(0);
            (None, None, cid)
        } else {
            let Some(target) = &token.target_process else {
                self.conflict_table.release(&domain_id);
                let latency_ns = t_start.elapsed().as_nanos() as u64;
                let (outcome, confirmation_level, audit) = self.record_audit(
                    AuditIdentity {
                        audit_id,
                        capability_id: token.capability_id.clone(),
                        proposal_id,
                    },
                    ExecutionOutcome::RejectedTargetMismatch,
                    admission_time_ns,
                    latency_ns,
                    ConfirmationLevel::Accepted,
                    fencing_token,
                );
                return PipelineExecutionResult::failed(
                    outcome,
                    confirmation_level,
                    audit,
                    latency_ns,
                );
            };

            let (pinned_pidfd, pinned_cgroup) = match StateRechecker::verify_and_pin_target(target)
            {
                Ok(RecheckResult::Verified {
                    pinned_pidfd,
                    pinned_cgroup,
                }) => (pinned_pidfd, pinned_cgroup),
                Ok(RecheckResult::TargetExited) => {
                    self.conflict_table.release(&domain_id);
                    let latency_ns = t_start.elapsed().as_nanos() as u64;
                    let (outcome, confirmation_level, audit) = self.record_audit(
                        AuditIdentity {
                            audit_id,
                            capability_id: token.capability_id.clone(),
                            proposal_id,
                        },
                        ExecutionOutcome::RejectedTargetMismatch,
                        admission_time_ns,
                        latency_ns,
                        ConfirmationLevel::Accepted,
                        fencing_token,
                    );
                    return PipelineExecutionResult::failed(
                        outcome,
                        confirmation_level,
                        audit,
                        latency_ns,
                    );
                }
                failure @ (Ok(RecheckResult::StateDiverged(_)) | Err(_)) => {
                    eprintln!(
                        "[PEP-RECHECK] component=target_pep outcome=rejected error_code=INVALID_INPUT reason={failure:?}"
                    );
                    self.conflict_table.release(&domain_id);
                    let latency_ns = t_start.elapsed().as_nanos() as u64;
                    let (outcome, confirmation_level, audit) = self.record_audit(
                        AuditIdentity {
                            audit_id,
                            capability_id: token.capability_id.clone(),
                            proposal_id,
                        },
                        ExecutionOutcome::RejectedTargetMismatch,
                        admission_time_ns,
                        latency_ns,
                        ConfirmationLevel::Accepted,
                        fencing_token,
                    );
                    return PipelineExecutionResult::failed(
                        outcome,
                        confirmation_level,
                        audit,
                        latency_ns,
                    );
                }
            };

            // Extract canonical 64-bit cgroup ID for in-kernel BPF maps (ADR-0017, FIX-005)
            let target_cgroup_id =
                if let Some(numeric_id) = kargus_common::parse_cgroup_id(&target.cgroup_uuid) {
                    numeric_id
                } else {
                    // SECURITY INVARIANT (FIX-005): Fail closed on malformed cgroup identifiers.
                    // Never substitute host_pid, preventing BPF map key corruption.
                    self.conflict_table.release(&domain_id);
                    let latency_ns = t_start.elapsed().as_nanos() as u64;
                    let (outcome, confirmation_level, audit) = self.record_audit(
                        AuditIdentity {
                            audit_id,
                            capability_id: token.capability_id.clone(),
                            proposal_id,
                        },
                        ExecutionOutcome::RejectedParameterOutOfBounds,
                        admission_time_ns,
                        latency_ns,
                        ConfirmationLevel::Accepted,
                        fencing_token,
                    );
                    return PipelineExecutionResult::failed(
                        outcome,
                        confirmation_level,
                        audit,
                        latency_ns,
                    );
                };

            (Some(pinned_pidfd), pinned_cgroup, target_cgroup_id)
        };

        // A numeric cgroup ID identifies a kernel object; it is not a filesystem
        // path. When freeze/thaw is requested, a descriptor-pinned cgroup resolver (openat2 +
        // inode revalidation) must have successfully yielded a pinned cgroup handle in Stage 4.
        // If no handle is available, fail closed rather than turn an untrusted identifier into a path.
        if matches!(
            token.action_type(),
            ContainmentActionType::ActionTypeCgroupFreeze
                | ContainmentActionType::ActionTypeSafeHold
                | ContainmentActionType::ActionTypeCgroupThaw
        ) && pinned_cgroup.is_none()
        {
            self.conflict_table.release(&domain_id);
            let latency_ns = t_start.elapsed().as_nanos() as u64;
            let (outcome, confirmation_level, audit) = self.record_audit(
                AuditIdentity {
                    audit_id,
                    capability_id: token.capability_id.clone(),
                    proposal_id,
                },
                ExecutionOutcome::RejectedActuatorUnavailable,
                admission_time_ns,
                latency_ns,
                ConfirmationLevel::Accepted,
                fencing_token,
            );
            return PipelineExecutionResult::failed(outcome, confirmation_level, audit, latency_ns);
        }

        // Prepare action-specific receipts before the durable replay commit.
        // The receipts are still private to this pipeline and do not mutate;
        // they let admission reject an unavailable backend without consuming
        // a valid capability. Cgroup freeze/thaw uses the already pinned
        // handle, while BPF and XDP require a live verified link/map binding.
        let admitted_bpf_mutation =
            AdmittedBpfMutation::from_admitted_token(token, target_cgroup_id, admission_ctx);
        let admitted_cgroup_mutation =
            AdmittedCgroupMutation::from_admitted_token(token, target_cgroup_id, admission_ctx);
        let admitted_xdp_mutation = AdmittedXdpMutation::from_admitted_token(token, admission_ctx);
        let action_actuator_ready = match token.action_type() {
            ContainmentActionType::ActionTypeCgroupFreeze
            | ContainmentActionType::ActionTypeCgroupThaw => {
                admitted_cgroup_mutation.is_some()
                    && pinned_cgroup
                        .as_ref()
                        .map(CgroupFreezerActuator::can_write_pinned)
                        .unwrap_or(false)
            }
            ContainmentActionType::ActionTypeNetworkIsolate if token.target_resource.is_empty() => {
                admitted_bpf_mutation.is_some() && self.bpf_actuator.verify_attachment()
            }
            ContainmentActionType::ActionTypeNetworkRelease if token.target_resource.is_empty() => {
                admitted_bpf_mutation.is_some() && self.bpf_actuator.verify_attachment()
            }
            ContainmentActionType::ActionTypeNetworkIsolate
            | ContainmentActionType::ActionTypeNetworkRelease => {
                admitted_xdp_mutation.is_some()
                    && self
                        .xdp_actuator
                        .map(XdpActuator::is_attached)
                        .unwrap_or(false)
            }
            ContainmentActionType::ActionTypeBpfLsmBlock
            | ContainmentActionType::ActionTypeBpfLsmRelease => {
                admitted_bpf_mutation.is_some() && self.bpf_actuator.verify_attachment()
            }
            // Process termination and SAFE_HOLD have no authorized backend in
            // this release; the pipeline does not claim or partially emulate it.
            _ => false,
        };
        let mut final_admission_ctx = admission_ctx.clone();
        final_admission_ctx.actuator_ready = action_actuator_ready;

        // Re-run Phi_admit only after live process/cgroup identity, lease
        // receipts, and action-specific backend readiness have been verified.
        // This is where the durable nonce/replay transaction is committed.
        let admission_outcome = evaluate_admission(
            envelope,
            token,
            proof_of_possession_sig,
            presenter_pubkey,
            replay_tracker,
            &final_admission_ctx,
        );
        if admission_outcome != ExecutionOutcome::AdmittedAndEnforced {
            self.conflict_table.release(&domain_id);
            let latency_ns = t_start.elapsed().as_nanos() as u64;
            let (outcome, confirmation_level, audit) = self.record_audit(
                AuditIdentity {
                    audit_id,
                    capability_id: token.capability_id.clone(),
                    proposal_id,
                },
                admission_outcome,
                admission_time_ns,
                latency_ns,
                ConfirmationLevel::Accepted,
                fencing_token,
            );
            return PipelineExecutionResult::failed(outcome, confirmation_level, audit, latency_ns);
        }

        // Deduplication follows the full live admission and target checks; a
        // cached receipt cannot outlive revocation, freshness, or actuator
        // readiness decisions.
        match self.dedup_store.check(&dedup_key, contract.idempotency) {
            DedupCheckResult::CachedReceipt(_receipt) => {
                self.conflict_table.release(&domain_id);
                let latency_ns = t_start.elapsed().as_nanos() as u64;
                let (outcome, confirmation_level, audit) = self.record_audit(
                    AuditIdentity {
                        audit_id,
                        capability_id: token.capability_id.clone(),
                        proposal_id,
                    },
                    ExecutionOutcome::AdmittedAndEnforced,
                    admission_time_ns,
                    latency_ns,
                    ConfirmationLevel::Committed,
                    fencing_token,
                );
                return PipelineExecutionResult {
                    outcome,
                    confirmation_level,
                    audit_record: audit,
                    latency_ns,
                    transactional_state: TransactionalExecutionState::Verified,
                    feedback_receipt: None,
                };
            }
            DedupCheckResult::RejectedDuplicateClassIII => {
                self.conflict_table.release(&domain_id);
                let latency_ns = t_start.elapsed().as_nanos() as u64;
                let (outcome, confirmation_level, audit) = self.record_audit(
                    AuditIdentity {
                        audit_id,
                        capability_id: token.capability_id.clone(),
                        proposal_id,
                    },
                    ExecutionOutcome::RejectedNonceReplayed,
                    admission_time_ns,
                    latency_ns,
                    ConfirmationLevel::Accepted,
                    fencing_token,
                );
                return PipelineExecutionResult::failed(
                    outcome,
                    confirmation_level,
                    audit,
                    latency_ns,
                );
            }
            DedupCheckResult::NewExecution => {}
        }

        if token.conflict_domain_fence != 0
            && !parse_uuid_to_bytes(&token.nonce_uuid).is_some_and(|nonce| {
                replay_tracker.persist_conflict_domain_fence(&domain.key, fencing_token, &nonce)
            })
        {
            self.conflict_table.release(&domain_id);
            let latency_ns = t_start.elapsed().as_nanos() as u64;
            let (outcome, confirmation_level, audit) = self.record_audit(
                AuditIdentity {
                    audit_id,
                    capability_id: token.capability_id.clone(),
                    proposal_id,
                },
                ExecutionOutcome::RejectedActuatorUnavailable,
                admission_time_ns,
                latency_ns,
                ConfirmationLevel::Accepted,
                fencing_token,
            );
            return PipelineExecutionResult::failed(outcome, confirmation_level, audit, latency_ns);
        }

        // The crate-private receipts above were prepared after target recheck
        // and are used only if final admission succeeds. They turn the UTC
        // validity window into local monotonic/boottime deadlines so no backend
        // can actuate after the signed lease expires.
        // Stage 5: Kernel Actuation & Epistemic Level 1 (COMMITTED)
        let mut escalated_to_tier_e2 = false;
        let commit_res = match token.action_type() {
            ContainmentActionType::ActionTypeCgroupFreeze => {
                if let (Some(handle), Some(receipt)) =
                    (pinned_cgroup.as_ref(), admitted_cgroup_mutation.as_ref())
                {
                    let freeze_timeout = token
                        .parameter_bounds
                        .as_ref()
                        .and_then(|p| {
                            (p.max_duration_ms > 0)
                                .then_some(Duration::from_millis(p.max_duration_ms.min(50)))
                        })
                        .unwrap_or_else(CgroupFreezerActuator::default_freeze_timeout);

                    match CgroupFreezerActuator::freeze_pinned_with_timeout(
                        handle,
                        receipt,
                        freeze_timeout,
                    ) {
                        Ok(()) => Ok(()),
                        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                            // D-State Freeze Stall Detected (SEC-PRIV-02, ADR-0024 & C10-B04)!
                            // 1. Check whether underlying mutation committed before reporting error (PreCommitInspector)
                            let cgroup_freeze_committed =
                                PreCommitInspector::is_cgroup_freeze_committed(handle);

                            // 2. Validate authorized fallback discipline:
                            // "Do not: broaden to network isolation on any timeout"
                            // "every fallback independently passes admission."
                            let fallback_res =
                                AuthorizedFallbackValidator::validate_and_admit_fallback(
                                    token,
                                    admission_ctx,
                                );
                            let mut fallback_success = false;

                            if let Ok(ContainmentActionType::ActionTypeNetworkIsolate) =
                                fallback_res
                            {
                                // 1. Try In-Kernel eBPF LSM socket denial
                                if let Some(bpf_receipt) = admitted_bpf_mutation.as_ref() {
                                    if self.bpf_actuator.verify_attachment()
                                        && self
                                            .bpf_actuator
                                            .set_containment_flags_after_admission(
                                                bpf_receipt,
                                                target_cgroup_id,
                                                KARGUS_DENY_SOCKET,
                                            )
                                            .is_ok()
                                    {
                                        fallback_success = true;
                                        escalated_to_tier_e2 = true;
                                    }
                                }

                                // 2. Try XDP line-rate network drop if IP/prefix target is bound
                                if !fallback_success {
                                    if let (Some(actuator), Some(xdp_receipt)) =
                                        (self.xdp_actuator, admitted_xdp_mutation.as_ref())
                                    {
                                        if actuator.is_attached()
                                            && actuator
                                                .block_ip_after_admission(
                                                    xdp_receipt,
                                                    xdp_receipt.prefix(),
                                                )
                                                .is_ok()
                                        {
                                            fallback_success = true;
                                            escalated_to_tier_e2 = true;
                                        }
                                    }
                                }
                            }

                            if fallback_success {
                                Ok(())
                            } else if cgroup_freeze_committed {
                                // Underlying mutation committed ("1\n" written), but waiting on D-state tasks timed out.
                                // Return Ok(()) so Stage 6 Oracle checks and records PARTIAL state rather than uncommitted failure.
                                Ok(())
                            } else {
                                Err(e)
                            }
                        }
                        Err(e) => Err(e),
                    }
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "pinned cgroup handle unavailable for freeze",
                    ))
                }
            }
            ContainmentActionType::ActionTypeCgroupThaw => {
                if let (Some(handle), Some(receipt)) =
                    (pinned_cgroup.as_ref(), admitted_cgroup_mutation.as_ref())
                {
                    // Finding 6 & Finding 9: Clean up escalated BPF LSM socket denial flags ONLY if authorized
                    // and fail closed if removal fails
                    if let Some(bpf_receipt) = admitted_bpf_mutation.as_ref() {
                        if !self.bpf_actuator.verify_attachment() {
                            Err(std::io::Error::new(
                                std::io::ErrorKind::NotConnected,
                                "in-kernel BPF actuator attachment unverified; cannot clean up socket restriction during thaw",
                            ))
                        } else {
                            match self.bpf_actuator.remove_containment_after_admission(
                                bpf_receipt,
                                target_cgroup_id,
                                KARGUS_DENY_SOCKET,
                            ) {
                                Ok(_) => CgroupFreezerActuator::thaw_pinned(handle, receipt),
                                Err(e) => Err(std::io::Error::other(format!(
                                    "failed to remove in-kernel BPF socket denial during thaw: {}",
                                    e
                                ))),
                            }
                        }
                    } else {
                        CgroupFreezerActuator::thaw_pinned(handle, receipt)
                    }
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "pinned cgroup handle unavailable for thaw",
                    ))
                }
            }
            ContainmentActionType::ActionTypeSafeHold => Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "SAFE_HOLD has no verified target backend and cannot mutate partial state",
            )),
            ContainmentActionType::ActionTypeProcessTerminate => Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "process termination is prohibited by the target-side invariant",
            )),
            ContainmentActionType::ActionTypeNetworkIsolate => {
                if token.target_resource.is_empty() {
                    match admitted_bpf_mutation.as_ref() {
                        Some(receipt) => self
                            .bpf_actuator
                            .set_containment_flags_after_admission(
                                receipt,
                                target_cgroup_id,
                                KARGUS_DENY_SOCKET,
                            )
                            .map_err(|e| std::io::Error::other(e.to_string())),
                        None => Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "canonical BPF admission receipt unavailable",
                        )),
                    }
                } else {
                    match (self.xdp_actuator, admitted_xdp_mutation.as_ref()) {
                        (Some(actuator), Some(receipt)) => actuator
                            .block_ip_after_admission(receipt, receipt.prefix())
                            .map_err(|e| std::io::Error::other(e.to_string())),
                        _ => Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "exact XDP scope or verified XDP actuator unavailable",
                        )),
                    }
                }
            }
            ContainmentActionType::ActionTypeNetworkRelease => {
                if token.target_resource.is_empty() {
                    match admitted_bpf_mutation.as_ref() {
                        Some(receipt) => self
                            .bpf_actuator
                            .remove_containment_after_admission(
                                receipt,
                                target_cgroup_id,
                                KARGUS_DENY_SOCKET,
                            )
                            .map_err(|e| std::io::Error::other(e.to_string())),
                        None => Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "canonical BPF admission receipt unavailable",
                        )),
                    }
                } else {
                    match (self.xdp_actuator, admitted_xdp_mutation.as_ref()) {
                        (Some(actuator), Some(receipt)) => actuator
                            .unblock_ip_after_admission(receipt, receipt.prefix())
                            .map(|_| ())
                            .map_err(|error| std::io::Error::other(error.to_string())),
                        _ => Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "exact XDP release scope or verified XDP actuator unavailable",
                        )),
                    }
                }
            }
            ContainmentActionType::ActionTypeBpfLsmBlock => match admitted_bpf_mutation.as_ref() {
                Some(receipt) => self
                    .bpf_actuator
                    .set_containment_flags_after_admission(
                        receipt,
                        target_cgroup_id,
                        KARGUS_DENY_EXEC | KARGUS_DENY_SOCKET | KARGUS_DENY_FILE,
                    )
                    .map_err(|e| std::io::Error::other(e.to_string())),
                None => Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "canonical BPF admission receipt unavailable",
                )),
            },
            ContainmentActionType::ActionTypeBpfLsmRelease => {
                match admitted_bpf_mutation.as_ref() {
                    Some(receipt) => self
                        .bpf_actuator
                        .remove_containment_after_admission(
                            receipt,
                            target_cgroup_id,
                            KARGUS_DENY_EXEC | KARGUS_DENY_SOCKET | KARGUS_DENY_FILE,
                        )
                        .map_err(|error| std::io::Error::other(error.to_string())),
                    None => Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "canonical BPF release receipt unavailable",
                    )),
                }
            }
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Unsupported actuation action type",
            )),
        };

        if let Err(_act_err) = commit_res {
            self.conflict_table.release(&domain_id);
            let latency_ns = t_start.elapsed().as_nanos() as u64;
            let (outcome, confirmation_level, audit) = self.record_audit(
                AuditIdentity {
                    audit_id,
                    capability_id: token.capability_id.clone(),
                    proposal_id,
                },
                ExecutionOutcome::RejectedActuatorUnavailable,
                admission_time_ns,
                latency_ns,
                ConfirmationLevel::Accepted,
                fencing_token,
            );
            return PipelineExecutionResult::failed(outcome, confirmation_level, audit, latency_ns);
        }

        // Stage 6: Independent Observation Oracle (Level 2 OBSERVED)
        let oracle_timeout = Duration::from_millis(
            token
                .parameter_bounds
                .as_ref()
                .map_or(2_000, |p| p.max_duration_ms),
        );
        let obs_res = match token.action_type() {
            ContainmentActionType::ActionTypeCgroupFreeze
            | ContainmentActionType::ActionTypeSafeHold => {
                if escalated_to_tier_e2 {
                    // SEC-PRIV-02: Verify Tier E2 containment effect (BPF LSM socket denial or XDP block)
                    let bpf_verified = self
                        .bpf_actuator
                        .get_containment_flags(target_cgroup_id)
                        .map(|flags| flags.is_some_and(|v| v & KARGUS_DENY_SOCKET != 0))
                        .unwrap_or(false);

                    let xdp_verified = if let (Some(actuator), Some(receipt)) =
                        (self.xdp_actuator, admitted_xdp_mutation.as_ref())
                    {
                        let now_ns = kargus_common::try_boottime_now_ns().unwrap_or(0);
                        actuator
                            .try_has_exact_block(receipt.prefix(), now_ns)
                            .unwrap_or(false)
                    } else {
                        false
                    };

                    if bpf_verified || xdp_verified {
                        Ok(OracleObservation::EffectObserved { latency_micros: 0 })
                    } else {
                        Ok(OracleObservation::TimeoutOrUnknown)
                    }
                } else if let Some(ref handle) = pinned_cgroup {
                    let host_pid = token.target_process.as_ref().map_or(0, |t| t.host_pid);
                    ObservationOracle::verify_frozen_target_postcondition(
                        handle,
                        host_pid,
                        oracle_timeout,
                    )
                } else {
                    Ok(OracleObservation::TimeoutOrUnknown)
                }
            }
            ContainmentActionType::ActionTypeCgroupThaw => {
                if let Some(ref handle) = pinned_cgroup {
                    ObservationOracle::verify_thawed_postcondition_handle(handle, oracle_timeout)
                } else {
                    Ok(OracleObservation::TimeoutOrUnknown)
                }
            }
            ContainmentActionType::ActionTypeProcessTerminate => {
                if let Some(ref pidfd) = pinned_pidfd {
                    ObservationOracle::verify_process_terminated(pidfd.as_raw_fd(), oracle_timeout)
                } else {
                    Ok(OracleObservation::TimeoutOrUnknown)
                }
            }
            ContainmentActionType::ActionTypeNetworkIsolate if token.target_resource.is_empty() => {
                self.bpf_actuator
                    .get_containment_flags(target_cgroup_id)
                    .map(|flags| match flags {
                        Some(value) if value & KARGUS_DENY_SOCKET != 0 => {
                            OracleObservation::EffectObserved { latency_micros: 0 }
                        }
                        _ => OracleObservation::TimeoutOrUnknown,
                    })
                    .map_err(|error| std::io::Error::other(error.to_string()))
            }
            ContainmentActionType::ActionTypeNetworkIsolate => {
                match (self.xdp_actuator, admitted_xdp_mutation.as_ref()) {
                    (Some(actuator), Some(receipt)) => kargus_common::try_boottime_now_ns()
                        .map_err(|error| std::io::Error::other(error.to_string()))
                        .and_then(|now_ns| {
                            actuator
                                .try_has_exact_block(receipt.prefix(), now_ns)
                                .map(|active| {
                                    if active {
                                        OracleObservation::EffectObserved { latency_micros: 0 }
                                    } else {
                                        OracleObservation::TimeoutOrUnknown
                                    }
                                })
                                .map_err(|error| std::io::Error::other(error.to_string()))
                        }),
                    _ => Ok(OracleObservation::TimeoutOrUnknown),
                }
            }
            ContainmentActionType::ActionTypeNetworkRelease if token.target_resource.is_empty() => {
                self.bpf_actuator
                    .get_containment_flags(target_cgroup_id)
                    .map(|flags| match flags {
                        Some(value) if value & KARGUS_DENY_SOCKET != 0 => {
                            OracleObservation::TimeoutOrUnknown
                        }
                        _ => OracleObservation::EffectObserved { latency_micros: 0 },
                    })
                    .map_err(|error| std::io::Error::other(error.to_string()))
            }
            ContainmentActionType::ActionTypeNetworkRelease => {
                match (self.xdp_actuator, admitted_xdp_mutation.as_ref()) {
                    (Some(actuator), Some(receipt)) => kargus_common::try_boottime_now_ns()
                        .map_err(|error| std::io::Error::other(error.to_string()))
                        .and_then(|now_ns| {
                            actuator
                                .try_has_exact_block(receipt.prefix(), now_ns)
                                .map(|active| {
                                    if !active {
                                        OracleObservation::EffectObserved { latency_micros: 0 }
                                    } else {
                                        OracleObservation::TimeoutOrUnknown
                                    }
                                })
                                .map_err(|error| std::io::Error::other(error.to_string()))
                        }),
                    _ => Ok(OracleObservation::TimeoutOrUnknown),
                }
            }
            ContainmentActionType::ActionTypeBpfLsmBlock => self
                .bpf_actuator
                .get_containment_flags(target_cgroup_id)
                .map(|flags| match flags {
                    Some(value)
                        if value & (KARGUS_DENY_EXEC | KARGUS_DENY_SOCKET | KARGUS_DENY_FILE)
                            == (KARGUS_DENY_EXEC | KARGUS_DENY_SOCKET | KARGUS_DENY_FILE) =>
                    {
                        OracleObservation::EffectObserved { latency_micros: 0 }
                    }
                    _ => OracleObservation::TimeoutOrUnknown,
                })
                .map_err(|error| std::io::Error::other(error.to_string())),
            ContainmentActionType::ActionTypeBpfLsmRelease => self
                .bpf_actuator
                .get_containment_flags(target_cgroup_id)
                .map(|flags| match flags {
                    Some(value)
                        if value & (KARGUS_DENY_EXEC | KARGUS_DENY_SOCKET | KARGUS_DENY_FILE)
                            != 0 =>
                    {
                        OracleObservation::TimeoutOrUnknown
                    }
                    _ => OracleObservation::EffectObserved { latency_micros: 0 },
                })
                .map_err(|error| std::io::Error::other(error.to_string())),
            _ => Ok(OracleObservation::TimeoutOrUnknown),
        };

        let (final_outcome, final_level) = match obs_res {
            Ok(OracleObservation::EffectObserved { .. }) => (
                ExecutionOutcome::AdmittedAndEnforced,
                ConfirmationLevel::Observed,
            ),
            Ok(OracleObservation::TargetMigrated) => {
                // SEC-TOCTOU-04: Target process migrated to an unconfined cgroup before freeze took effect!
                // ADR-0024: Reversible rollback: Thaw the evacuated cgroup to prevent DoS on innocent workloads.
                if let (Some(handle), Some(receipt)) =
                    (pinned_cgroup.as_ref(), admitted_cgroup_mutation.as_ref())
                {
                    let _ = CgroupFreezerActuator::thaw_pinned(handle, receipt);
                }
                (
                    ExecutionOutcome::RejectedTargetMismatch,
                    ConfirmationLevel::Accepted,
                )
            }
            Ok(OracleObservation::TimeoutOrUnknown) | Err(_) => {
                // Do not clear enforcement on uncertain observation: removing
                // all map bits could erase pre-existing denials and make a
                // failed oracle result expand authority. Keep the target
                // confined and report that the postcondition was not observed.
                (
                    ExecutionOutcome::RejectedLocalInvariantVeto,
                    ConfirmationLevel::Committed,
                )
            }
        };

        // Stage 8: Release Conflict Domain Lock
        self.conflict_table.release(&domain_id);

        // Stage 9: Emit Sealed Action Audit Record (O6) with BLAKE3 Hash Chaining
        let latency_ns = t_start.elapsed().as_nanos() as u64;
        let (final_outcome, final_level, audit) = self.record_audit(
            AuditIdentity {
                audit_id,
                capability_id: token.capability_id.clone(),
                proposal_id: proposal_id.clone(),
            },
            final_outcome,
            admission_time_ns,
            latency_ns,
            final_level,
            fencing_token,
        );

        // Stage 7: Record Deduplication Receipt ONLY on successful enforcement and durable audit
        if final_outcome == ExecutionOutcome::AdmittedAndEnforced {
            let receipt = ExecutionReceipt {
                execution_id: audit.audit_id.clone(),
                capability_id: token.capability_id.clone(),
                timestamp_ns: admission_time_ns,
                outcome_code: final_outcome as u32,
                message: format!("{:?}", final_level),
            };
            self.dedup_store
                .record(dedup_key, contract.idempotency, receipt);
        } else if final_outcome == ExecutionOutcome::SafeHold {
            // Post-actuation WAL failure rollback: fail-closed containment to enforce SafeHold
            eprintln!("[PEP-FAILSAFE] Post-actuation audit failure: enforcing safe-hold rollback containment");
            match token.action_type() {
                ContainmentActionType::ActionTypeCgroupThaw => {
                    if let (Some(handle), Some(receipt)) =
                        (pinned_cgroup.as_ref(), admitted_cgroup_mutation.as_ref())
                    {
                        match CgroupFreezerActuator::freeze_pinned(handle, receipt) {
                            Ok(_) => {
                                if CgroupFreezerActuator::verify_frozen(handle).is_ok() {
                                    eprintln!("[PEP-FAILSAFE] Post-actuation rollback verified: target cgroup confirmed frozen");
                                } else {
                                    eprintln!("[PEP-CRITICAL] Post-actuation rollback unverified: target cgroup not frozen!");
                                }
                            }
                            Err(e) => {
                                eprintln!(
                                    "[PEP-CRITICAL] Post-actuation rollback execution failed: {}",
                                    e
                                );
                            }
                        }
                    }
                }
                ContainmentActionType::ActionTypeNetworkRelease => {
                    if token.target_resource.is_empty() {
                        if let Some(receipt) = admitted_bpf_mutation.as_ref() {
                            if let Err(e) = self.bpf_actuator.set_containment_flags_after_admission(
                                receipt,
                                target_cgroup_id,
                                KARGUS_DENY_SOCKET,
                            ) {
                                eprintln!(
                                    "[PEP-CRITICAL] Post-actuation cgroup network rollback failed: {}",
                                    e
                                );
                            } else {
                                eprintln!("[PEP-FAILSAFE] Post-actuation cgroup network rollback verified: KARGUS_DENY_SOCKET restored");
                            }
                        }
                    } else if let (Some(actuator), Some(receipt)) =
                        (self.xdp_actuator, admitted_xdp_mutation.as_ref())
                    {
                        if let Err(e) = actuator.block_ip_after_admission(receipt, receipt.prefix())
                        {
                            eprintln!(
                                "[PEP-CRITICAL] Post-actuation network rollback failed: {}",
                                e
                            );
                        } else {
                            eprintln!("[PEP-FAILSAFE] Post-actuation network rollback verified: IP re-blocked");
                        }
                    }
                }
                ContainmentActionType::ActionTypeBpfLsmRelease => {
                    if let Some(receipt) = admitted_bpf_mutation.as_ref() {
                        if let Err(e) = self.bpf_actuator.set_containment_flags_after_admission(
                            receipt,
                            target_cgroup_id,
                            KARGUS_DENY_EXEC | KARGUS_DENY_SOCKET | KARGUS_DENY_FILE,
                        ) {
                            eprintln!("[PEP-CRITICAL] Post-actuation BPF rollback failed: {}", e);
                        } else {
                            eprintln!("[PEP-FAILSAFE] Post-actuation BPF rollback verified: LSM flags restored to deny");
                        }
                    }
                }
                _ => {}
            }
        }

        let tx_state =
            TransactionalExecutionState::from_outcome_and_level(final_outcome, final_level);
        let feedback_receipt = Some(TransactionalFeedbackReceipt {
            receipt_id: format!("rcpt-{}", audit.audit_id),
            saga_id: token.undo_saga_id.clone(),
            capability_id: token.capability_id.clone(),
            proposal_id,
            target_resource: token.target_resource.clone(),
            initial_state: TransactionalExecutionState::Prepared,
            final_state: tx_state,
            outcome: final_outcome,
            confirmation_level: final_level,
            oracle_observation: format!("{:?}", obs_res),
            fallback_attempted: escalated_to_tier_e2,
            fallback_passed_admission: escalated_to_tier_e2,
            prepared_at_ns: admission_time_ns.saturating_sub(latency_ns),
            admitted_at_ns: admission_time_ns,
            committed_at_ns: admission_time_ns,
            completed_at_ns: admission_time_ns + latency_ns,
        });

        PipelineExecutionResult {
            outcome: final_outcome,
            confirmation_level: final_level,
            audit_record: audit,
            latency_ns,
            transactional_state: tx_state,
            feedback_receipt,
        }
    }
}

#[cfg(test)]
mod d03_conflict_domain_tests {
    use super::*;
    use crate::replay::DurablePepReplayStore;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn signed_fence_blocks_legacy_and_old_orders_after_reopen_and_window_shift() {
        let directory = std::env::temp_dir().join(format!(
            "kargus-d03-domain-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let domain = ConflictDomain {
            label: "domain:42".into(),
            key: [42; 32],
        };
        {
            let mut replay = DurablePepReplayStore::open(&directory).unwrap();
            assert!(DurablePepReplayStore::open(&directory).is_err());
            for fence in 1..=1100 {
                let mut nonce = [0; 16];
                nonce[..8].copy_from_slice(&u64::to_be_bytes(fence));
                assert!(replay.persist_conflict_domain_fence(&domain.key, fence, &nonce));
                assert_eq!(replay.conflict_domain_watermark(&domain.key), Some(fence));
            }
        }
        let replay = DurablePepReplayStore::open(&directory).unwrap();
        assert_eq!(replay.conflict_domain_watermark(&domain.key), Some(1100));
        let locks = ConflictDomainLockTable::new();
        for fence in [0, 1, 1099, 1100] {
            let token = CapabilityToken {
                conflict_domain_fence: fence,
                ..Default::default()
            };
            assert_eq!(
                domain.reserve(&token, 1, &locks, &replay),
                Err(ExecutionOutcome::RejectedFenceSuperseded)
            );
        }
        let token = CapabilityToken {
            conflict_domain_fence: 1101,
            ..Default::default()
        };
        assert!(domain.reserve(&token, 1101, &locks, &replay).is_ok());
        assert_eq!(
            domain.reserve(&token, 1101, &locks, &replay),
            Err(ExecutionOutcome::RejectedFenceSuperseded)
        );
        locks.release(&domain.label);
        assert!(domain.reserve(&token, 1101, &locks, &replay).is_ok());
        drop(replay);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
