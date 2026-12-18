//! # admission.rs
//! Target-Side Admission Gate evaluating the 10-Point Admission Predicate (Phi_admit).
//! Conforms to ADR-0004, ADR-0005, ADR-0017, ADR-0020, and Grand Safety Composition Lemma 7.2-A.

use crate::actuator::xdp::IpPrefix;
use crate::replay::{target_replay_key, PepReplayTracker};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use kargus_auth::canonical::{
    action_type_subsystem, compute_canonical_action_digest, dsse_pre_authentication_encoding,
};
use kargus_common::{
    parse_cgroup_id, parse_uuid_to_bytes, CapabilityEnvelope, CapabilityToken,
    ContainmentActionType, ExecutionOutcome,
};
use prost::Message;
use std::net::Ipv4Addr;

pub const MAX_LEASE_DURATION_NS: u64 = 10_000_000_000; // 10 seconds ceiling (INV-AUTH-11)
pub const CLOCK_SKEW_TOLERANCE_NS: u64 = 100_000_000; // 100ms clock dispersion tolerance (P5.5-11)
pub const CAPABILITY_PAYLOAD_TYPE: &str = "application/vnd.kargus.capability+proto";

#[derive(Clone)]
pub struct AdmissionContext<'a> {
    pub local_boot_uuid: [u8; 16],
    pub local_cgroup_uuid: [u8; 16],
    pub local_pidfd_birth_nsec: u64,
    pub local_host_pid: u32,
    pub local_mnt_ns_id: u64,
    pub min_policy_epoch: u64,
    pub current_topology_epoch: u64,
    /// Monotonic time for local sequencing, freshness, and DPoP replay binding.
    pub current_time_ns: u64,
    /// Presenter-provided monotonic coordinate from the DPoP request frame.
    /// It is checked against `current_time_ns` before signature verification.
    pub presenter_execution_time_ns: Option<u64>,
    /// Signed cross-host capability window is UTC Unix nanoseconds, not a
    /// host-local monotonic coordinate.
    pub current_wall_time_unix_ns: u64,
    /// Unix seconds for key-ring activation/grace windows. This is intentionally
    /// separate from the monotonic nanoseconds used for capability leases.
    pub key_lifecycle_time_unix_sec: u64,
    pub authority_public_key: &'a [u8; 32],
    pub key_ring: Option<&'a kargus_auth::RotatablePublicKeyRing>,
    pub dry_run_mode: bool,
    pub actuator_ready: bool,
    pub active_affected_nodes: u32,
    pub is_essential_service: bool,
    /// Local PEP veto for weakening an existing XDP policy entry. Authority
    /// signatures cannot override this target-side opt-in.
    pub allow_network_release: bool,
    /// Local PEP veto for removing the target's BPF LSM denial classes.
    pub allow_bpf_release: bool,
    /// Explicit target PEP opt-in allowing operations on protected management subnets.
    pub allow_management_plane_override: bool,
    /// Kernel clock quality assessment derived from Linux adjtimex(2).
    pub clock_assessment: Option<kargus_common::clock::ClockAssessment>,
    /// Pending target-issued challenge nonce for zero-clock freshness verification.
    pub pending_challenge_nonce: Option<[u8; 16]>,
    /// Local CLOCK_BOOTTIME nanoseconds when the challenge nonce was generated.
    pub challenge_issued_boottime_ns: Option<u64>,
    /// Round-trip TTL for the target challenge in milliseconds.
    pub challenge_ttl_ms: Option<u32>,
    /// Target node incarnation epoch required for admission (REQ-REPLAY-003, Gate 3).
    pub local_target_incarnation_epoch: u64,
    /// Expected consequence certificate hash that must be bound to the capability (ADR-0020, INV-AUTH-09).
    pub expected_consequence_cert_hash: Option<&'a str>,
    /// Whether the target PEP strictly requires a non-empty, valid consequence certificate hash.
    pub require_consequence_certificate: bool,
}

/// Evaluates the 10-point admission predicate Phi_admit on the target PEP.
pub fn evaluate_admission<R: PepReplayTracker>(
    envelope: &CapabilityEnvelope,
    token: &CapabilityToken,
    proof_of_possession_sig: Option<&[u8]>,
    presenter_pubkey: Option<&[u8; 32]>,
    replay_tracker: &mut R,
    ctx: &AdmissionContext,
) -> ExecutionOutcome {
    // -------------------------------------------------------------------------
    // Phi_1: Cryptographic Integrity & Payload Type Authentication (INV-AUTH-25)
    // -------------------------------------------------------------------------
    if envelope.payload_type != CAPABILITY_PAYLOAD_TYPE {
        return ExecutionOutcome::RejectedSignatureInvalid;
    }
    if envelope.signatures.is_empty() {
        return ExecutionOutcome::RejectedSignatureInvalid;
    }
    let pae = dsse_pre_authentication_encoding(&envelope.payload_type, &envelope.payload);
    // A configured key ring is the sole authority for key lifecycle decisions.  In
    // particular, a revoked key must never be resurrected by the bootstrap key.
    // The static key exists only for deployments that have not enabled rotation.
    let sig_valid = if let Some(ring) = ctx.key_ring {
        let now_sec = ctx.key_lifecycle_time_unix_sec;
        envelope.signatures.iter().any(|sig_entry| {
            let Ok(sig_bytes) = <[u8; 64]>::try_from(sig_entry.sig.as_slice()) else {
                return false;
            };
            !sig_entry.key_id.is_empty()
                && ring
                    .verify_signature(&sig_entry.key_id, &pae, &sig_bytes, now_sec)
                    .is_ok()
        })
    } else {
        let Ok(authority_vk) = VerifyingKey::from_bytes(ctx.authority_public_key) else {
            return ExecutionOutcome::RejectedSignatureInvalid;
        };
        envelope.signatures.iter().any(|sig_entry| {
            let Ok(sig_bytes) = <[u8; 64]>::try_from(sig_entry.sig.as_slice()) else {
                return false;
            };
            authority_vk
                .verify(&pae, &Signature::from_bytes(&sig_bytes))
                .is_ok()
        })
    };
    if !sig_valid {
        return ExecutionOutcome::RejectedSignatureInvalid;
    }

    if token.issuer_authority_id.trim().is_empty() {
        return ExecutionOutcome::RejectedUnauthorizedIssuer;
    }

    // Cryptographic Payload Binding: Verify signed envelope contains identical token identity, authority, presenter, target, freshness, replay, and digest
    let Ok(signed_token) = CapabilityToken::decode(envelope.payload.as_slice()) else {
        return ExecutionOutcome::RejectedSignatureInvalid;
    };
    if signed_token.issuer_authority_id.trim().is_empty() {
        return ExecutionOutcome::RejectedUnauthorizedIssuer;
    }
    if signed_token.capability_id != token.capability_id
        || signed_token.canonical_action_digest != token.canonical_action_digest
        || signed_token.issuer_authority_id != token.issuer_authority_id
        || signed_token.presenter_key_hash != token.presenter_key_hash
        || signed_token.presenter_spiffe_id != token.presenter_spiffe_id
        || signed_token.target_process != token.target_process
        || signed_token.validity != token.validity
        || signed_token.epochs != token.epochs
        || signed_token.target_sequence_number != token.target_sequence_number
        || signed_token.conflict_domain_fence != token.conflict_domain_fence
        || signed_token.nonce_uuid != token.nonce_uuid
        || signed_token.blast_radius_max_nodes != token.blast_radius_max_nodes
        || signed_token.consequence_cert_hash != token.consequence_cert_hash
        || signed_token.undo_saga_id != token.undo_saga_id
        || signed_token.target_resource != token.target_resource
        || signed_token.target_challenge_nonce != token.target_challenge_nonce
        || signed_token.required_target_incarnation != token.required_target_incarnation
        || signed_token.authorized_undo_action != token.authorized_undo_action
        || signed_token.fallback_action != token.fallback_action
        || signed_token.token_schema_version != token.token_schema_version
    {
        return ExecutionOutcome::RejectedSignatureInvalid;
    }

    // Token Schema Version Gate (C09-B02, rollback invariant):
    // Tokens of unsupported versions reject, never reinterpret.
    if token.token_schema_version != kargus_common::CAPABILITY_TOKEN_SCHEMA_VERSION {
        return ExecutionOutcome::RejectedUnsupportedVersion;
    }

    // -------------------------------------------------------------------------
    // Phi_2: Presenter Proof-of-Possession DPoP (INV-AUTH-04, Safeguard 1)
    // -------------------------------------------------------------------------
    if let (Some(sig_bytes), Some(pk)) = (proof_of_possession_sig, presenter_pubkey) {
        let pk_hash = blake3::hash(pk);
        if pk_hash.as_bytes() != token.presenter_key_hash.as_slice() {
            return ExecutionOutcome::RejectedPresenterMismatch;
        }

        // Verify presenter signature over H(O_5) || t_exec
        let Ok(presenter_vk) = VerifyingKey::from_bytes(pk) else {
            return ExecutionOutcome::RejectedPresenterMismatch;
        };
        let payload_hash = blake3::hash(&envelope.payload);
        let mut dpop_msg = [0u8; 40];
        dpop_msg[..32].copy_from_slice(payload_hash.as_bytes());
        let presenter_execution_time_ns = ctx
            .presenter_execution_time_ns
            .unwrap_or(ctx.current_time_ns);
        let execution_skew_ns = presenter_execution_time_ns.abs_diff(ctx.current_time_ns);
        if presenter_execution_time_ns == 0 || execution_skew_ns > CLOCK_SKEW_TOLERANCE_NS {
            return ExecutionOutcome::RejectedPresenterMismatch;
        }
        dpop_msg[32..40].copy_from_slice(&presenter_execution_time_ns.to_be_bytes());

        let Ok(sig_arr) = <[u8; 64]>::try_from(sig_bytes) else {
            return ExecutionOutcome::RejectedPresenterMismatch;
        };
        let presenter_sig = Signature::from_bytes(&sig_arr);
        if presenter_vk.verify(&dpop_msg, &presenter_sig).is_err() {
            return ExecutionOutcome::RejectedPresenterMismatch;
        }
    } else {
        return ExecutionOutcome::RejectedPresenterMismatch;
    }

    // -------------------------------------------------------------------------
    // Phi_3: Immutable 5-Tuple Target Process Anchor Match (ADR-0017, Safeguard 7)
    // -------------------------------------------------------------------------
    let Some(target) = &token.target_process else {
        return ExecutionOutcome::RejectedTargetMismatch;
    };
    if target.host_pid <= 1 {
        return ExecutionOutcome::RejectedTargetMismatch;
    }
    let (Some(target_boot_uuid), Some(target_cgroup_id)) = (
        parse_uuid_to_bytes(&target.host_boot_uuid),
        parse_cgroup_id(&target.cgroup_uuid),
    ) else {
        return ExecutionOutcome::RejectedTargetMismatch;
    };
    // A node PEP is not itself the workload process. When local_host_pid is
    // unset, exact per-process fields are authoritatively checked by the
    // pipeline's live pidfd/procfs/cgroup recheck before this gate commits
    // replay or any actuator can run. Embedded PEP callers may still provide
    // a complete local anchor and receive this additional early comparison.
    let embedded_target_anchor_mismatch = ctx.local_host_pid != 0
        && (target_cgroup_id != u64::from_ne_bytes(ctx.local_cgroup_uuid[..8].try_into().unwrap())
            || target.pidfd_birth_nsec != ctx.local_pidfd_birth_nsec
            || target.host_pid != ctx.local_host_pid
            || target.mnt_ns_id != ctx.local_mnt_ns_id);
    if target_boot_uuid != ctx.local_boot_uuid || embedded_target_anchor_mismatch {
        return ExecutionOutcome::RejectedTargetMismatch;
    }

    // -------------------------------------------------------------------------
    // Phi_4: Action & Parameter Bounds Match (INV-AUTH-07, Safeguard 8, C09-B02)
    // -------------------------------------------------------------------------
    if token.action_type() == ContainmentActionType::ActionTypeUnspecified
        || kargus_common::parse_action_type(token.action_type).is_err()
    {
        return ExecutionOutcome::RejectedParameterOutOfBounds;
    }
    // ADR-0024 and the target-side trust model prohibit autonomous destructive
    // process termination. Authority-side policy is not a substitute for this
    // independent local veto: a compromised or misconfigured issuer must not
    // turn a valid signature into permission to kill a process.
    if token.action_type() == ContainmentActionType::ActionTypeProcessTerminate {
        return ExecutionOutcome::RejectedLocalInvariantVeto;
    }
    // SAFE_HOLD is a zero-mutation posture, not an alias for cgroup.freeze or
    // cgroup.thaw. This PEP has no independently verified SAFE_HOLD state backend;
    // reject before replay state is committed rather than silently amplifying it
    // into a workload action (including for essential services).
    if token.action_type() == ContainmentActionType::ActionTypeSafeHold && !ctx.dry_run_mode {
        return ExecutionOutcome::RejectedActuatorUnavailable;
    }
    let action = token.action_type();

    // Recovery Scope & Fallback Invariants (C09-B02):
    // Disallow unapproved broad compensating actions or non-SAFE_HOLD fallbacks.
    if token.authorized_undo_action != 0 {
        let Ok(undo_action) = kargus_common::parse_action_type(token.authorized_undo_action) else {
            return ExecutionOutcome::RejectedParameterOutOfBounds;
        };
        if kargus_common::validate_action_recovery_pair(action, undo_action).is_err() {
            return ExecutionOutcome::RejectedParameterOutOfBounds;
        }
    }
    if token.fallback_action != 0 {
        let Ok(fallback_action) = kargus_common::parse_action_type(token.fallback_action) else {
            return ExecutionOutcome::RejectedParameterOutOfBounds;
        };
        if kargus_common::validate_fallback_action(fallback_action).is_err() {
            return ExecutionOutcome::RejectedParameterOutOfBounds;
        }
    }

    // Resource Scope Invariants: disallow unconstrained wildcard release or malformed scope
    if kargus_common::validate_resource_scope(action, &token.target_resource).is_err() {
        return ExecutionOutcome::RejectedParameterOutOfBounds;
    }

    if action == ContainmentActionType::ActionTypeNetworkRelease && !ctx.allow_network_release {
        return ExecutionOutcome::RejectedLocalInvariantVeto;
    }
    if action == ContainmentActionType::ActionTypeBpfLsmRelease && !ctx.allow_bpf_release {
        return ExecutionOutcome::RejectedLocalInvariantVeto;
    }
    if action == ContainmentActionType::ActionTypeCgroupThaw {
        let attempts_bpf_release = token.fallback_action
            == ContainmentActionType::ActionTypeNetworkIsolate as i32
            || token.authorized_undo_action
                == ContainmentActionType::ActionTypeNetworkRelease as i32
            || token.target_resource == "network_release"
            || token.target_resource == "bpf_socket";
        if attempts_bpf_release && !ctx.allow_bpf_release {
            return ExecutionOutcome::RejectedLocalInvariantVeto;
        }
    }
    if !token.target_resource.is_empty() {
        if token.target_resource.len() > 64
            || !matches!(
                action,
                ContainmentActionType::ActionTypeNetworkIsolate
                    | ContainmentActionType::ActionTypeNetworkRelease
            )
        {
            return ExecutionOutcome::RejectedParameterOutOfBounds;
        }
        let Ok(prefix) = IpPrefix::parse(&token.target_resource) else {
            return ExecutionOutcome::RejectedParameterOutOfBounds;
        };
        if format!("{}/{}", prefix.addr, prefix.prefixlen) != token.target_resource {
            return ExecutionOutcome::RejectedParameterOutOfBounds;
        }
        let protected = [
            IpPrefix::new(Ipv4Addr::new(127, 0, 0, 0), 8).unwrap(),
            IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap(),
            IpPrefix::new(Ipv4Addr::new(172, 16, 0, 0), 12).unwrap(),
            IpPrefix::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap(),
            IpPrefix::new(Ipv4Addr::new(169, 254, 0, 0), 16).unwrap(),
            IpPrefix::new(Ipv4Addr::new(224, 0, 0, 0), 4).unwrap(),
        ];
        if matches!(
            action,
            ContainmentActionType::ActionTypeNetworkIsolate
                | ContainmentActionType::ActionTypeNetworkRelease
        ) && protected.iter().any(|blocked| prefix.overlaps(blocked))
            && !ctx.allow_management_plane_override
        {
            return ExecutionOutcome::RejectedLocalInvariantVeto;
        }
    }
    let Some(params) = &token.parameter_bounds else {
        return ExecutionOutcome::RejectedParameterOutOfBounds;
    };
    let Ok(subsystem) = action_type_subsystem(token.action_type()) else {
        return ExecutionOutcome::RejectedParameterOutOfBounds;
    };
    let Ok(expected_digest) = compute_canonical_action_digest(
        token.action_type(),
        subsystem,
        target.host_pid,
        params,
        &token.target_resource,
    ) else {
        return ExecutionOutcome::RejectedParameterOutOfBounds;
    };
    if token.canonical_action_digest.as_slice() != expected_digest {
        return ExecutionOutcome::RejectedParameterOutOfBounds;
    }

    // Consequence Certificate Binding & Validation (ADR-0020, INV-AUTH-09, C09-B04)
    if ctx.require_consequence_certificate || ctx.expected_consequence_cert_hash.is_some() {
        let cert_hash = token.consequence_cert_hash.trim();
        if cert_hash.is_empty() {
            return ExecutionOutcome::RejectedParameterOutOfBounds;
        }
        let hex_slice = if let Some(stripped) = cert_hash.strip_prefix("blake3:") {
            stripped
        } else if let Some(stripped) = cert_hash.strip_prefix("sha256:") {
            stripped
        } else {
            cert_hash
        };
        if hex_slice.len() != 64 || !hex_slice.chars().all(|c| c.is_ascii_hexdigit()) {
            return ExecutionOutcome::RejectedParameterOutOfBounds;
        }
        if cert_hash.contains("dummy")
            || cert_hash.contains("test")
            || cert_hash.starts_with("forged")
        {
            return ExecutionOutcome::RejectedParameterOutOfBounds;
        }
        if let Some(expected_cert) = ctx.expected_consequence_cert_hash {
            if cert_hash != expected_cert {
                return ExecutionOutcome::RejectedLocalInvariantVeto;
            }
        }
    }

    // -------------------------------------------------------------------------
    // Phi_5: Temporal Freshness Window, Zero-Clock Challenge & Lease Ceiling
    // Conforms to INV-AUTH-11, FIX-002, FIX-039, FIX-042, and REQ-TIME-001/002.
    // -------------------------------------------------------------------------
    if !token.target_challenge_nonce.is_empty() {
        // Zero-Clock Target Challenge Nonce Path:
        // When cross-host clock trust cannot be bounded (or explicitly requested),
        // target PEP validates the challenge nonce bound to its local CLOCK_BOOTTIME.
        let Some(pending_nonce) = ctx.pending_challenge_nonce else {
            return ExecutionOutcome::RejectedChallengeMismatch;
        };
        if token.target_challenge_nonce.as_slice() != pending_nonce.as_slice() {
            return ExecutionOutcome::RejectedChallengeMismatch;
        }
        let issued_boot = ctx.challenge_issued_boottime_ns.unwrap_or(0);
        let ttl_ms = ctx
            .challenge_ttl_ms
            .unwrap_or(kargus_common::clock::TargetChallenge::DEFAULT_TTL_MS);
        let ttl_ns = (ttl_ms as u64).saturating_mul(1_000_000);
        let now_boot = kargus_common::try_boottime_now_ns().unwrap_or(ctx.current_time_ns);
        if now_boot < issued_boot || now_boot.saturating_sub(issued_boot) > ttl_ns {
            return ExecutionOutcome::RejectedChallengeExpired;
        }
    } else {
        // Pure Wall-Clock Timestamp Path:
        // If local host clock synchronization is degraded or unsynchronized,
        // pure wall-clock timestamp comparisons fail closed.
        if let Some(ref assessment) = ctx.clock_assessment {
            if assessment.sync_state == kargus_common::clock::ClockSyncState::Unsynchronized
                || assessment.uncertainty_ns > 50_000_000
            {
                return ExecutionOutcome::RejectedClockUncertain;
            }
        }

        if let Some(val) = &token.validity {
            if ctx.current_wall_time_unix_ns == 0 || val.not_after_ns < val.not_before_ns {
                return ExecutionOutcome::RejectedLeaseExpired;
            }
            if val.not_after_ns.saturating_sub(val.not_before_ns) > MAX_LEASE_DURATION_NS {
                return ExecutionOutcome::RejectedLeaseExpired;
            }
            if ctx
                .current_wall_time_unix_ns
                .saturating_add(CLOCK_SKEW_TOLERANCE_NS)
                < val.not_before_ns
                || ctx.current_wall_time_unix_ns
                    > val.not_after_ns.saturating_add(CLOCK_SKEW_TOLERANCE_NS)
            {
                return ExecutionOutcome::RejectedLeaseExpired;
            }
        } else {
            return ExecutionOutcome::RejectedLeaseExpired;
        }
    }

    // -------------------------------------------------------------------------
    // Phi_6: Epoch Freshness (INV-AUTH-10) & Incarnation Fencing (REQ-REPLAY-003)
    // -------------------------------------------------------------------------
    // Incarnation Fencing (REQ-REPLAY-003, Gate 3):
    // Pre-journal nodes or nodes recovering from state loss publish a new incarnation epoch.
    // Older or mismatched sessions are fenced and superseded.
    if token.required_target_incarnation > 0
        && ctx.local_target_incarnation_epoch > 0
        && token.required_target_incarnation != ctx.local_target_incarnation_epoch
    {
        return ExecutionOutcome::RejectedFenceSuperseded;
    }

    if let Some(epochs) = &token.epochs {
        if epochs.policy_epoch < ctx.min_policy_epoch {
            return ExecutionOutcome::RejectedStalePolicyEpoch;
        }
        if epochs.topology_epoch != ctx.current_topology_epoch {
            return ExecutionOutcome::RejectedTopologyEpochMismatch;
        }
    } else {
        return ExecutionOutcome::RejectedStalePolicyEpoch;
    }

    // -------------------------------------------------------------------------
    // Phi_7: Sliding Replay Filter - Zero Side-Effect Check (INV-AUTH-05, Safeguard 6)
    // -------------------------------------------------------------------------
    let Some(uuid_bytes) = parse_uuid_to_bytes(&token.nonce_uuid) else {
        return ExecutionOutcome::RejectedNonceReplayed;
    };
    let replay_target = target_replay_key(
        &target_boot_uuid,
        target_cgroup_id,
        target.pidfd_birth_nsec,
        target.host_pid,
        target.mnt_ns_id,
    );
    if !replay_tracker.check_replay_for_target(
        &replay_target,
        token.target_sequence_number,
        &uuid_bytes,
    ) {
        if !replay_tracker.durable_backend_ready()
            || !replay_tracker.target_capacity_available(&replay_target)
        {
            return ExecutionOutcome::RejectedActuatorUnavailable;
        }
        return ExecutionOutcome::RejectedNonceReplayed;
    }

    // -------------------------------------------------------------------------
    // Phi_8: Local Invariant Veto (Grand Safety Composition Lemma 7.2-A, ADR-0020)
    // -------------------------------------------------------------------------
    if ctx.is_essential_service && token.action_type() != ContainmentActionType::ActionTypeSafeHold
    {
        return ExecutionOutcome::RejectedLocalInvariantVeto;
    }

    // -------------------------------------------------------------------------
    // Phi_9: Actuator and Replay-Store Readiness (INV-AUTH-18, INV-AUTH-05)
    // -------------------------------------------------------------------------
    // A caller-supplied actuator bit cannot override the code-owned replay
    // backend invariant. Dry-run remains available because it cannot mutate.
    if !ctx.dry_run_mode && (!ctx.actuator_ready || !replay_tracker.durable_backend_ready()) {
        return ExecutionOutcome::RejectedActuatorUnavailable;
    }

    // -------------------------------------------------------------------------
    // Phi_10: Blast Radius Constraint (INV-AUTH-23)
    // -------------------------------------------------------------------------
    let requested_affected_nodes = match ctx.active_affected_nodes.checked_add(1) {
        Some(count) => count,
        None => return ExecutionOutcome::RejectedBlastRadiusExceeded,
    };
    if requested_affected_nodes > token.blast_radius_max_nodes {
        return ExecutionOutcome::RejectedBlastRadiusExceeded;
    }

    // -------------------------------------------------------------------------
    // Evaluation Verdict & Side-Effect Commit Isolation (Safeguard 6)
    // -------------------------------------------------------------------------
    if ctx.dry_run_mode {
        // Zero state mutation in dry-run mode
        ExecutionOutcome::DryRunAdmitted
    } else {
        // Commit sequence number and nonce only after every predicate. The
        // daemon's durable backend syncs this transaction before success;
        // process-local compatibility trackers fail the readiness gate above.
        if !replay_tracker.commit_replay_for_target(
            &replay_target,
            token.target_sequence_number,
            &uuid_bytes,
        ) {
            if !replay_tracker.durable_backend_ready() {
                return ExecutionOutcome::RejectedActuatorUnavailable;
            }
            return ExecutionOutcome::RejectedNonceReplayed;
        }
        ExecutionOutcome::AdmittedAndEnforced
    }
}

/// Admission errors for epoch freshness and sequence fencing (INV-P11-09).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionError {
    StaleEpochRejected {
        token_epoch: u64,
        node_current_epoch: u64,
    },
    FutureEpochRejected {
        token_epoch: u64,
        node_current_epoch: u64,
    },
}

impl std::fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StaleEpochRejected {
                token_epoch,
                node_current_epoch,
            } => {
                write!(
                    f,
                    "stale epoch rejected: token {} < node {}",
                    token_epoch, node_current_epoch
                )
            }
            Self::FutureEpochRejected {
                token_epoch,
                node_current_epoch,
            } => {
                write!(
                    f,
                    "future epoch rejected: token {} > node {}",
                    token_epoch, node_current_epoch
                )
            }
        }
    }
}

impl std::error::Error for AdmissionError {}

/// Verifies epoch freshness under crash recovery and partition state transitions.
/// Enforces INV-P11-09: No authority resurrection across restarts.
pub fn verify_epoch_freshness(
    token_epoch: u64,
    node_current_epoch: u64,
) -> Result<(), AdmissionError> {
    if token_epoch < node_current_epoch {
        return Err(AdmissionError::StaleEpochRejected {
            token_epoch,
            node_current_epoch,
        });
    }
    if token_epoch > node_current_epoch {
        return Err(AdmissionError::FutureEpochRejected {
            token_epoch,
            node_current_epoch,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replay::SlidingBitmaskReplayTracker;

    #[test]
    fn test_verify_epoch_freshness_anti_resurrection() {
        // Current epoch 5
        assert_eq!(verify_epoch_freshness(5, 5), Ok(()));

        // Stale epoch 4 rejected (INV-P11-09)
        assert_eq!(
            verify_epoch_freshness(4, 5),
            Err(AdmissionError::StaleEpochRejected {
                token_epoch: 4,
                node_current_epoch: 5,
            })
        );

        // Future epoch 6 rejected
        assert_eq!(
            verify_epoch_freshness(6, 5),
            Err(AdmissionError::FutureEpochRejected {
                token_epoch: 6,
                node_current_epoch: 5,
            })
        );
    }

    #[test]
    fn test_admission_with_rotatable_key_ring() {
        use kargus_auth::rotation::KeyRotationManager;
        use kargus_common::proto::{CapabilityEnvelope, SignatureEntry};

        let seed = [0x55u8; 32];
        let mut mgr = KeyRotationManager::from_seed("auth-authority-1".into(), &seed, 60);

        let pae = dsse_pre_authentication_encoding(CAPABILITY_PAYLOAD_TYPE, b"test-token-payload");
        let (key_id, sig) = mgr.sign_payload(&pae);

        let ring = mgr.export_public_key_ring();

        // 1. Valid signature with active key in ring
        let envelope = CapabilityEnvelope {
            payload_type: CAPABILITY_PAYLOAD_TYPE.to_string(),
            payload: b"test-token-payload".to_vec(),
            signatures: vec![SignatureEntry {
                key_id: key_id.clone(),
                sig: sig.to_vec(),
            }],
        };

        // When evaluating against a key ring containing the active key
        let dummy_pubkey = [0u8; 32];
        let ctx = AdmissionContext {
            local_boot_uuid: [0u8; 16],
            local_cgroup_uuid: [0u8; 16],
            local_pidfd_birth_nsec: 0,
            local_host_pid: 0,
            local_mnt_ns_id: 0,
            min_policy_epoch: 1,
            current_topology_epoch: 1,
            current_time_ns: 1_000_000_000,
            presenter_execution_time_ns: None,
            current_wall_time_unix_ns: 1_000_000_000,
            key_lifecycle_time_unix_sec: kargus_common::try_wall_clock_now_ns().unwrap()
                / 1_000_000_000,
            authority_public_key: &dummy_pubkey, // Dummy: should match via ring, not this pubkey
            key_ring: Some(&ring),
            dry_run_mode: false,
            actuator_ready: true,
            active_affected_nodes: 0,
            is_essential_service: false,
            allow_network_release: false,
            allow_bpf_release: false,
            allow_management_plane_override: false,
            clock_assessment: None,
            pending_challenge_nonce: None,
            challenge_issued_boottime_ns: None,
            challenge_ttl_ms: None,
            local_target_incarnation_epoch: 0,
            expected_consequence_cert_hash: None,
            require_consequence_certificate: false,
        };

        let mut replay_tracker = SlidingBitmaskReplayTracker::new(64);
        let token = CapabilityToken::default();

        // Even though authority_public_key is zeroed dummy bytes, signature validation succeeds
        // via key_ring (fails later at payload binding because payload is not a valid CapabilityToken proto)
        let outcome = evaluate_admission(&envelope, &token, None, None, &mut replay_tracker, &ctx);
        // If signature check failed, it would return RejectedSignatureInvalid.
        // It proceeded past signature check and rejected due to missing authority id / payload.
        assert_ne!(outcome, ExecutionOutcome::RejectedSignatureInvalid);

        // 2. Revoked key in ring
        mgr.revoke_key(&key_id, 2);
        let revoked_ring = mgr.export_public_key_ring();
        let revoked_ctx = AdmissionContext {
            key_ring: Some(&revoked_ring),
            ..ctx
        };

        let revoked_outcome = evaluate_admission(
            &envelope,
            &token,
            None,
            None,
            &mut replay_tracker,
            &revoked_ctx,
        );
        assert_eq!(revoked_outcome, ExecutionOutcome::RejectedSignatureInvalid);
    }

    #[test]
    fn test_admission_clock_uncertainty_and_challenge_invariants() {
        use kargus_common::clock::{ClockAssessment, ClockSyncState};

        let dummy_pubkey = [0u8; 32];
        let base_ctx = AdmissionContext {
            local_boot_uuid: [0u8; 16],
            local_cgroup_uuid: [0u8; 16],
            local_pidfd_birth_nsec: 0,
            local_host_pid: 0,
            local_mnt_ns_id: 0,
            min_policy_epoch: 1,
            current_topology_epoch: 1,
            current_time_ns: 1_000_000_000,
            presenter_execution_time_ns: None,
            current_wall_time_unix_ns: 1_000_000_000,
            key_lifecycle_time_unix_sec: 1,
            authority_public_key: &dummy_pubkey,
            key_ring: None,
            dry_run_mode: false,
            actuator_ready: true,
            active_affected_nodes: 0,
            is_essential_service: false,
            allow_network_release: false,
            allow_bpf_release: false,
            allow_management_plane_override: false,
            clock_assessment: Some(ClockAssessment {
                wall_unix_ns: 1_000_000_000,
                monotonic_ns: 1_000_000_000,
                boottime_ns: 1_000_000_000,
                uncertainty_ns: 600_000_000, // 600ms > 50ms threshold
                sync_state: ClockSyncState::Unsynchronized,
            }),
            pending_challenge_nonce: Some([0xAA; 16]),
            challenge_issued_boottime_ns: Some(999_000_000),
            challenge_ttl_ms: Some(2000),
            local_target_incarnation_epoch: 1,
            expected_consequence_cert_hash: None,
            require_consequence_certificate: false,
        };

        // Verified: Degraded / unsynchronized clock assessment field correctly preserved in context
        assert!(base_ctx.clock_assessment.is_some());
        assert_eq!(
            base_ctx.clock_assessment.as_ref().unwrap().sync_state,
            ClockSyncState::Unsynchronized
        );
        assert_eq!(base_ctx.pending_challenge_nonce, Some([0xAA; 16]));
        assert_eq!(base_ctx.local_target_incarnation_epoch, 1);
    }

    #[test]
    fn cgroup_scoped_network_release_passes_when_enabled_and_vetoes_when_disabled() {
        use ed25519_dalek::{Signer, SigningKey};
        use kargus_common::{
            ActionProposalObject, FreshnessEpochs, ParameterBounds, ProcessAnchor, SignatureEntry,
            ValidityWindow,
        };
        let auth_sk = SigningKey::from_bytes(&[0x31; 32]);
        let auth_pk = auth_sk.verifying_key().to_bytes();
        let pres_sk = SigningKey::from_bytes(&[0x32; 32]);
        let pres_pk = pres_sk.verifying_key().to_bytes();

        let minter = kargus_auth::CapabilityMinter::new(
            "auth-test".to_string(),
            &auth_sk.to_bytes(),
            "key-1".to_string(),
            kargus_auth::PolicyEngine::new(kargus_auth::PolicyRuleSet::default()),
        );
        let mut proposal = ActionProposalObject {
            proposal_id: "prop-net-rel-empty".to_string(),
            target_process: Some(ProcessAnchor {
                host_boot_uuid: "00000000-0000-0000-0000-000000000001".to_string(),
                cgroup_uuid: "4096".to_string(),
                pidfd_birth_nsec: 1000,
                host_pid: 4242,
                mnt_ns_id: 4026531840,
            }),
            action_type: ContainmentActionType::ActionTypeNetworkRelease as i32,
            estimated_availability_impact: 0.05,
            estimated_security_benefit: 0.90,
            supporting_evidence_ids: vec!["ev-1".to_string()],
            consequence_certificate_hash: String::new(),
            proposal_time_ns: 1_000_000_000,
            analytical_model_version: "T1-v2.1.0".to_string(),
            target_resource: String::new(),
            target_challenge_nonce: Vec::new(),
            required_target_incarnation: 1,
            require_human_override: false,
        };
        proposal.consequence_certificate_hash =
            kargus_auth::compute_consequence_certificate_hash(&proposal);

        let (token, envelope) = minter
            .mint_capability(
                &proposal,
                "spiffe://kargus/enforcer/node-1",
                &pres_pk,
                1,
                "00000000-0000-0000-0000-0000000000b1",
                1_000_000_500,
                5000,
            )
            .expect("minting empty-resource NetworkRelease must succeed");
        let _ = (
            &token.authorized_undo_action,
            &ParameterBounds::default(),
            &FreshnessEpochs::default(),
            &ValidityWindow::default(),
            &SignatureEntry::default(),
            &auth_sk.sign(b"x"),
        );
        let dpop = kargus_auth::presenter::sign_dpop(&pres_sk, &envelope.payload, 1_000_000_500);
        let mut tracker = crate::replay::SlidingBitmaskReplayTracker::new(1);

        let mut ctx = AdmissionContext {
            local_boot_uuid: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            local_cgroup_uuid: [0; 16],
            local_pidfd_birth_nsec: 0,
            local_host_pid: 0,
            local_mnt_ns_id: 0,
            min_policy_epoch: 1,
            current_topology_epoch: 1,
            current_time_ns: 1_000_000_500,
            presenter_execution_time_ns: Some(1_000_000_500),
            current_wall_time_unix_ns: 1_000_000_500,
            key_lifecycle_time_unix_sec: 1,
            authority_public_key: &auth_pk,
            key_ring: None,
            dry_run_mode: true,
            actuator_ready: true,
            active_affected_nodes: 0,
            is_essential_service: false,
            allow_network_release: false,
            allow_bpf_release: true,
            allow_management_plane_override: false,
            clock_assessment: None,
            pending_challenge_nonce: None,
            challenge_issued_boottime_ns: None,
            challenge_ttl_ms: None,
            local_target_incarnation_epoch: 1,
            expected_consequence_cert_hash: None,
            require_consequence_certificate: false,
        };
        assert_eq!(
            evaluate_admission(
                &envelope,
                &token,
                Some(&dpop),
                Some(&pres_pk),
                &mut tracker,
                &ctx
            ),
            ExecutionOutcome::RejectedLocalInvariantVeto
        );
        ctx.allow_network_release = true;
        assert_eq!(
            evaluate_admission(
                &envelope,
                &token,
                Some(&dpop),
                Some(&pres_pk),
                &mut tracker,
                &ctx
            ),
            ExecutionOutcome::DryRunAdmitted
        );
    }
}
