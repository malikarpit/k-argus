//! # dry_run.rs
//! Dry-run decision trace generator for target PEP.
//! Emits full admission evaluation trace with ZERO filesystem side effects (INV-AUTH-05).

use crate::admission::{evaluate_admission, AdmissionContext};
use crate::replay::SlidingBitmaskReplayTracker;
use kargus_common::{CapabilityEnvelope, CapabilityToken, ExecutionOutcome};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DryRunDecisionTrace {
    pub capability_id: String,
    pub target_process_pid: u32,
    pub evaluated_outcome: String,
    pub outcome_code: i32,
    pub admission_timestamp_ns: u64,
    pub dry_run_mode: bool,
    pub zero_side_effects_guaranteed: bool,
}

pub struct DryRunTracer;

impl DryRunTracer {
    /// Executes a dry-run evaluation on a capability token and produces a decision trace.
    /// Strictly guarantees that no OS mutations or replay bitmask mutations occur (INV-AUTH-05).
    pub fn trace_admission(
        envelope: &CapabilityEnvelope,
        token: &CapabilityToken,
        proof_of_possession_sig: Option<&[u8]>,
        presenter_pubkey: Option<&[u8; 32]>,
        replay_tracker: &mut SlidingBitmaskReplayTracker,
        ctx: &AdmissionContext,
    ) -> DryRunDecisionTrace {
        // Enforce dry_run_mode flag in context copy
        let dry_run_ctx = AdmissionContext {
            local_boot_uuid: ctx.local_boot_uuid,
            local_cgroup_uuid: ctx.local_cgroup_uuid,
            local_pidfd_birth_nsec: ctx.local_pidfd_birth_nsec,
            local_host_pid: ctx.local_host_pid,
            local_mnt_ns_id: ctx.local_mnt_ns_id,
            min_policy_epoch: ctx.min_policy_epoch,
            current_topology_epoch: ctx.current_topology_epoch,
            current_time_ns: ctx.current_time_ns,
            authority_public_key: ctx.authority_public_key,
            dry_run_mode: true,
            actuator_ready: ctx.actuator_ready,
            active_affected_nodes: ctx.active_affected_nodes,
            is_essential_service: ctx.is_essential_service,
        };

        let outcome = evaluate_admission(
            envelope,
            token,
            proof_of_possession_sig,
            presenter_pubkey,
            replay_tracker,
            &dry_run_ctx,
        );

        let outcome_str = match outcome {
            ExecutionOutcome::DryRunAdmitted => "DRY_RUN_ADMITTED",
            ExecutionOutcome::AdmittedAndEnforced => "ADMITTED_AND_ENFORCED",
            ExecutionOutcome::RejectedSignatureInvalid => "REJECTED_SIGNATURE_INVALID",
            ExecutionOutcome::RejectedPresenterMismatch => "REJECTED_PRESENTER_MISMATCH",
            ExecutionOutcome::RejectedTargetMismatch => "REJECTED_TARGET_MISMATCH",
            ExecutionOutcome::RejectedParameterOutOfBounds => "REJECTED_PARAMETER_OUT_OF_BOUNDS",
            ExecutionOutcome::RejectedLeaseExpired => "REJECTED_LEASE_EXPIRED",
            ExecutionOutcome::RejectedStalePolicyEpoch => "REJECTED_STALE_POLICY_EPOCH",
            ExecutionOutcome::RejectedNonceReplayed => "REJECTED_NONCE_REPLAYED",
            ExecutionOutcome::RejectedLocalInvariantVeto => "REJECTED_LOCAL_INVARIANT_VETO",
            ExecutionOutcome::RejectedActuatorUnavailable => "REJECTED_ACTUATOR_UNAVAILABLE",
            ExecutionOutcome::RejectedBlastRadiusExceeded => "REJECTED_BLAST_RADIUS_EXCEEDED",
            ExecutionOutcome::RejectedTopologyEpochMismatch => "REJECTED_TOPOLOGY_EPOCH_MISMATCH",
            ExecutionOutcome::RejectedUnauthorizedIssuer => "REJECTED_UNAUTHORIZED_ISSUER",
            ExecutionOutcome::RejectedStateDiverged => "REJECTED_STATE_DIVERGED",
            ExecutionOutcome::RejectedTargetExited => "REJECTED_TARGET_EXITED",
            ExecutionOutcome::RejectedFenceSuperseded => "REJECTED_FENCE_SUPERSEDED",
            ExecutionOutcome::FailedTimeoutUnknown => "FAILED_TIMEOUT_UNKNOWN",
            ExecutionOutcome::Unspecified => "UNSPECIFIED",
        };

        let pid = token.target_process.as_ref().map(|p| p.host_pid).unwrap_or(0);

        DryRunDecisionTrace {
            capability_id: token.capability_id.clone(),
            target_process_pid: pid,
            evaluated_outcome: outcome_str.to_string(),
            outcome_code: outcome as i32,
            admission_timestamp_ns: ctx.current_time_ns,
            dry_run_mode: true,
            zero_side_effects_guaranteed: true,
        }
    }
}
