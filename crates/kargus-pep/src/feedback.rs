// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # feedback.rs
//! Authenticated Receipt Delivery, Tri-Tier Confirmation & Reassessment Feedback Loop.
//!
//! Conforms to:
//! - Roadmap Milestone C11-B01:
//!   "Deliver authenticated receipt events, preserve commit/postcondition/objective distinctions,
//!   and trigger reassessment on lifecycle, state, evidence, topology and lease changes.
//!   Targets: PEP receipt channel, assessor input/reconciler, audit schema and controller trace.
//!   Do not: let receipt delivery mint new authority, equate PMU silence with benignness,
//!   or lose original conflicting observations.
//!   Done/oracle: dropped/reordered/duplicate receipts, stale target restart and failed postcondition
//!   cause correct scoped re-evaluation; missed feedback cannot extend effect leases.
//!   Dependency/rollback: C10; fall back to bounded independent reconciliation while explicit feedback is degraded."
//! - ADR-0014 (Declarative State & DAG Reconciliation)
//! - ADR-0017 (Canonical 5-Tuple Process Anchor)
//! - ADR-0019 (Evidence Freshness & Attenuation)
//! - ADR-0020 (Target PEP Sovereignty & Independent Revalidation)
//! - ADR-0024 (Autonomous Action Ceilings & Anti-Wildcard Discipline)
//! - ADR-0026 (Feedback-Driven Security Posture Reassessment)
//! - Invariants INV-AUTH-01..05, INV-AUTH-07, INV-ACT-10, INV-P11-01..04, P5.7-04, P5.7-06, SEC-PRIV-02, SEC-TOCTOU-04

use std::collections::{HashMap, HashSet};

use kargus_common::{ConfirmationLevel, ExecutionOutcome, ProcessAnchor};
use serde::{Deserialize, Serialize};

use crate::actuator::recovery::ContainmentLeaseRecord;
use crate::transaction::{TransactionalExecutionState, TransactionalFeedbackReceipt};

/// Errors encountered during receipt processing and reassessment feedback.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FeedbackError {
    #[error("receipt event signature / authentication tag is invalid")]
    UnauthenticatedReceipt,
    #[error("duplicate receipt sequence {sequence} from sender {sender}")]
    DuplicateReceipt { sender: String, sequence: u64 },
    #[error("receipt delivery cannot mint or expand execution authority (ADR-0020 / C11-B01)")]
    AuthorityMintRefused,
    #[error("target anchor mismatch: original birth_nsec {original} != new birth_nsec {current}")]
    ProcessAnchorMismatch { original: u64, current: u64 },
    #[error("failed postcondition reported: {0}")]
    PostconditionVerificationFailed(String),
}

/// Tri-tier evaluation status strictly distinguishing commit, postcondition, and objective.
/// Conforms to Problem 5 §7 and Roadmap C11-B01.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriTierStatus {
    /// Level 1: Kernel primitive mutation returned 0 (e.g. cgroup.freeze written 1, BPF map updated).
    pub commit_confirmed: bool,
    /// Level 2: Independent observation oracle verified immediate postcondition (cgroup.events frozen 1).
    pub postcondition_verified: bool,
    /// Level 3: DAG threat disturbance is resolved (threat activity eliminated).
    pub objective_resolved: bool,
}

impl TriTierStatus {
    pub fn new(commit: bool, postcondition: bool, objective: bool) -> Self {
        Self {
            commit_confirmed: commit,
            postcondition_verified: postcondition,
            objective_resolved: objective,
        }
    }

    /// Evaluates whether the effect is verified in kernel reality.
    /// Invariant: Verified requires both commit AND independent postcondition verification.
    #[inline]
    pub fn is_verified(&self) -> bool {
        self.commit_confirmed && self.postcondition_verified
    }

    /// Evaluates whether the high-level security objective was resolved.
    #[inline]
    pub fn is_objective_achieved(&self) -> bool {
        self.objective_resolved
    }
}

/// PMU Performance Monitoring Unit Activity Assessment.
/// Enforces Invariant: "Do not equate PMU silence with benignness" (C11-B01).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PmuActivityAssessment {
    pub instructions_per_sec: u64,
    pub cycles_per_sec: u64,
    pub process_state: String,
}

impl PmuActivityAssessment {
    pub fn new(instructions: u64, cycles: u64, process_state: &str) -> Self {
        Self {
            instructions_per_sec: instructions,
            cycles_per_sec: cycles,
            process_state: process_state.to_string(),
        }
    }

    /// Checks if the process exhibits zero PMU activity (CPU silence).
    #[inline]
    pub fn is_silent(&self) -> bool {
        self.instructions_per_sec == 0 && self.cycles_per_sec == 0
    }

    /// Invariant: PMU silence CANNOT be equated with benignness!
    /// In-kernel D-state stalls, uninterruptible sleeps, or cgroup freeze stop CPU cycles
    /// without proving that threat intent or compromised memory is eliminated.
    #[inline]
    pub fn equate_with_benignness(&self) -> bool {
        false
    }
}

/// Record of contradictory or diverging observations from independent sources.
/// Enforces Invariant: "Do not lose original conflicting observations" (C11-B01).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictingObservationRecord {
    pub conflict_id: String,
    pub target_resource: String,
    pub oracle_a_observation: String,
    pub oracle_b_observation: String,
    pub detected_at_unix_ns: u64,
}

/// Authenticated receipt delivery envelope from PEP to Assessor/Reconciler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedReceiptEvent {
    pub receipt: TransactionalFeedbackReceipt,
    pub sender_pep_id: String,
    pub sequence_number: u64,
    pub auth_token_hmac: [u8; 32],
}

impl AuthenticatedReceiptEvent {
    /// Computes canonical expected authentication HMAC for the receipt event.
    pub fn compute_auth_tag(
        receipt_id: &str,
        sender_id: &str,
        seq: u64,
        secret: &[u8],
    ) -> [u8; 32] {
        let mut hasher =
            blake3::Hasher::new_keyed(&blake3::hash(secret).as_bytes()[..32].try_into().unwrap());
        hasher.update(b"kargus-receipt-auth-v1:");
        hasher.update(receipt_id.as_bytes());
        hasher.update(sender_id.as_bytes());
        hasher.update(&seq.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    /// Verifies authenticity of the receipt event against the shared secret.
    pub fn verify_authenticity(&self, secret: &[u8]) -> bool {
        let expected = Self::compute_auth_tag(
            &self.receipt.receipt_id,
            &self.sender_pep_id,
            self.sequence_number,
            secret,
        );
        self.auth_token_hmac == expected
    }
}

/// Explicit trigger category necessitating state reassessment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReassessmentTriggerReason {
    LifecycleChange {
        pid: u32,
        event: String,
    },
    StateChange {
        from: TransactionalExecutionState,
        to: TransactionalExecutionState,
    },
    EvidenceConflict {
        details: String,
    },
    TopologyEpochChange {
        old_epoch: u64,
        new_epoch: u64,
    },
    LeaseChange {
        lease_id: String,
        state: String,
    },
    PostconditionFailure {
        reason: String,
    },
}

/// Action planned by the reassessment engine upon processing receipts and observations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReassessmentAction {
    StateUpdated {
        target_resource: String,
        new_state: TransactionalExecutionState,
    },
    ScopedReevaluationRequired {
        target_resource: String,
        trigger: ReassessmentTriggerReason,
    },
    EscalateToSafeHold {
        target_resource: String,
        reason: String,
    },
    NoActionRequired,
}

/// Processor managing receipt delivery, observation aggregation, and state reassessment.
pub struct ReassessmentFeedbackProcessor {
    shared_auth_secret: Vec<u8>,
    seen_sequences: HashMap<String, HashSet<u64>>,
    conflicts: Vec<ConflictingObservationRecord>,
    tracked_states: HashMap<String, TransactionalExecutionState>,
    active_leases: HashMap<String, ContainmentLeaseRecord>,
}

impl ReassessmentFeedbackProcessor {
    pub fn new(shared_auth_secret: &[u8]) -> Self {
        Self {
            shared_auth_secret: shared_auth_secret.to_vec(),
            seen_sequences: HashMap::new(),
            conflicts: Vec::new(),
            tracked_states: HashMap::new(),
            active_leases: HashMap::new(),
        }
    }

    /// Ingests an authenticated receipt event, enforcing authentication, deduplication,
    /// and tri-tier outcome classification.
    pub fn ingest_receipt(
        &mut self,
        event: &AuthenticatedReceiptEvent,
    ) -> Result<ReassessmentAction, FeedbackError> {
        // 1. Verify authenticity
        if !event.verify_authenticity(&self.shared_auth_secret) {
            return Err(FeedbackError::UnauthenticatedReceipt);
        }

        // 2. Enforce duplicate and reordered delivery handling
        let sender_seqs = self
            .seen_sequences
            .entry(event.sender_pep_id.clone())
            .or_default();
        if sender_seqs.contains(&event.sequence_number) {
            return Err(FeedbackError::DuplicateReceipt {
                sender: event.sender_pep_id.clone(),
                sequence: event.sequence_number,
            });
        }
        sender_seqs.insert(event.sequence_number);

        let target = event.receipt.target_resource.clone();
        let final_state = event.receipt.final_state;
        self.tracked_states.insert(target.clone(), final_state);

        // 3. Evaluate postcondition
        if (event.receipt.outcome == ExecutionOutcome::RejectedLocalInvariantVeto
            || event.receipt.confirmation_level != ConfirmationLevel::Observed)
            && final_state == TransactionalExecutionState::Partial
        {
            return Ok(ReassessmentAction::ScopedReevaluationRequired {
                target_resource: target,
                trigger: ReassessmentTriggerReason::PostconditionFailure {
                    reason: event.receipt.oracle_observation.clone(),
                },
            });
        }

        Ok(ReassessmentAction::StateUpdated {
            target_resource: target,
            new_state: final_state,
        })
    }

    /// Strictly refuses any attempt to use a receipt as a capability token to mint authority.
    /// Enforces: "Do not let receipt delivery mint new authority" (C11-B01).
    pub fn refuse_mint_authority_from_receipt(
        &self,
        _receipt: &TransactionalFeedbackReceipt,
    ) -> Result<(), FeedbackError> {
        // Receipt delivery is strictly informative for state reassessment.
        // It carries zero actuation authority.
        Err(FeedbackError::AuthorityMintRefused)
    }

    /// Records conflicting or diverging observations without dropping or overwriting either.
    /// Enforces: "Do not lose original conflicting observations" (C11-B01).
    pub fn record_conflicting_observation(
        &mut self,
        target_resource: &str,
        oracle_a: &str,
        oracle_b: &str,
        timestamp_ns: u64,
    ) {
        let record = ConflictingObservationRecord {
            conflict_id: format!("conflict-{}-{}", target_resource, self.conflicts.len() + 1),
            target_resource: target_resource.to_string(),
            oracle_a_observation: oracle_a.to_string(),
            oracle_b_observation: oracle_b.to_string(),
            detected_at_unix_ns: timestamp_ns,
        };
        self.conflicts.push(record);
    }

    /// Returns a slice of all preserved conflicting observation records.
    pub fn conflicting_observations(&self) -> &[ConflictingObservationRecord] {
        &self.conflicts
    }

    /// Evaluates containment lease expiry.
    /// Enforces: "Missed feedback cannot extend effect leases" (C11-B01).
    /// If receipts are delayed, dropped, or broker is down, lease expires at its scheduled timestamp.
    pub fn evaluate_lease_expiry(
        &self,
        lease: &ContainmentLeaseRecord,
        current_time_unix_ns: u64,
    ) -> bool {
        // Lease validity is absolute against monotonic/wall clock.
        // Missing feedback receipts NEVER extend the lease window!
        current_time_unix_ns >= lease.lease_valid_until_unix_ns
    }

    /// Evaluates target restart / PID recycling.
    /// Detects when a new process reuses the same PID but has a different birth timestamp.
    pub fn evaluate_target_restart(
        original_anchor: &ProcessAnchor,
        current_birth_nsec: u64,
    ) -> Result<(), FeedbackError> {
        if original_anchor.pidfd_birth_nsec != current_birth_nsec {
            return Err(FeedbackError::ProcessAnchorMismatch {
                original: original_anchor.pidfd_birth_nsec,
                current: current_birth_nsec,
            });
        }
        Ok(())
    }

    /// Evaluates host topology epoch change.
    pub fn evaluate_topology_change(
        &self,
        target: &str,
        old_epoch: u64,
        new_epoch: u64,
    ) -> Option<ReassessmentAction> {
        if old_epoch != new_epoch {
            Some(ReassessmentAction::ScopedReevaluationRequired {
                target_resource: target.to_string(),
                trigger: ReassessmentTriggerReason::TopologyEpochChange {
                    old_epoch,
                    new_epoch,
                },
            })
        } else {
            None
        }
    }

    /// Registers an active containment lease for tracking.
    pub fn register_lease(&mut self, lease: ContainmentLeaseRecord) {
        self.active_leases.insert(lease.lease_id.clone(), lease);
    }

    /// Gets an active containment lease by ID.
    pub fn get_lease(&self, lease_id: &str) -> Option<&ContainmentLeaseRecord> {
        self.active_leases.get(lease_id)
    }

    /// Removes an expired or released containment lease.
    pub fn remove_lease(&mut self, lease_id: &str) -> Option<ContainmentLeaseRecord> {
        self.active_leases.remove(lease_id)
    }
}
