//! # partition.rs
//! Target-Side Asymmetric Partition Guard, Replay State, and Reconnect History Engine.
//! Conforms to Roadmap Batch C11-B03, ADR-0004, ADR-0006, ADR-0014, ADR-0017, ADR-0020, ADR-0026,
//! and Formal Invariants INV-P11-01..INV-P11-12.

use kargus_common::history::{HistoryLedgerRecorder, HistoryRecord};
use kargus_common::{CapabilityToken, ExecutionOutcome};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Minimum required stability dwell duration before unfreezing after a partition or flap.
/// Conforms to Problem 11 (§4, INV-P11-10): tau_dwell >= 5.0s.
pub const MIN_STABILITY_DWELL_NS: u64 = 5_000_000_000;

/// Network partition topology state observed by the local node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PartitionTopologyState {
    /// Fully connected mesh operating nominally.
    Healthy,
    /// Unidirectional ingress cut (traffic from peer to local node dropped).
    AsymmetricIngress,
    /// Unidirectional egress cut (traffic from local node to peer dropped; receipts lost).
    AsymmetricEgress,
    /// Complete bidirectional severance between partitions.
    SymmetricSplit,
    /// Intermittent link oscillation; dwell timer active.
    Flapping,
}

impl PartitionTopologyState {
    /// Returns true if any partition or flapping condition is active.
    pub fn is_degraded(&self) -> bool {
        !matches!(self, PartitionTopologyState::Healthy)
    }

    /// Returns true if high-impact containment actions (E3–E5) must be frozen.
    pub fn must_freeze_high_impact(&self) -> bool {
        self.is_degraded()
    }
}

/// Action tier categorization for partition-aware containment decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionImpactTier {
    /// E0: Audit / Telemetry / Passive query (Zero blast radius).
    E0Audit,
    /// E1: Local warning / Read-only drift alert.
    E1ReadOnly,
    /// E2: Soft rate-limit / Local safe-hold.
    E2LocalSafeHold,
    /// E3: BPF LSM execution deny / cgroup freeze (High impact).
    E3CgroupFreeze,
    /// E4: Network egress quarantine / XDP drop (High impact).
    E4NetworkQuarantine,
    /// E5: Host containment / SIGKILL termination (Irreversible).
    E5ProcessTermination,
}

impl ActionImpactTier {
    pub fn is_high_impact(&self) -> bool {
        matches!(
            self,
            ActionImpactTier::E3CgroupFreeze
                | ActionImpactTier::E4NetworkQuarantine
                | ActionImpactTier::E5ProcessTermination
        )
    }

    pub fn from_action_type(action_type: i32) -> Self {
        match action_type {
            0 => ActionImpactTier::E0Audit,
            1 => ActionImpactTier::E3CgroupFreeze,
            2 => ActionImpactTier::E2LocalSafeHold,
            3 => ActionImpactTier::E4NetworkQuarantine,
            4 => ActionImpactTier::E5ProcessTermination,
            _ => ActionImpactTier::E3CgroupFreeze,
        }
    }
}

/// Error returned when reconnect is attempted before the anti-flapping dwell window has elapsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("Reconnect suppressed: link stability dwell {elapsed_ns}ns < required {required_ns}ns (INV-P11-10)")]
pub struct ReconnectDwellSuppressed {
    pub elapsed_ns: u64,
    pub required_ns: u64,
}

/// Represents a paraconsistent conflicting observation retained during network partition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParaconsistentObservation {
    pub observation_id: String,
    pub recorded_at_ns: u64,
    pub local_claim: String,
    pub peer_claim: Option<String>,
    pub epistemic_status: String,
}

/// Summary of a healed history merge.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergedHistorySummary {
    pub pre_merge_record_count: usize,
    pub incoming_record_count: usize,
    pub post_merge_record_count: usize,
    pub contradictions_retained: usize,
    pub hash_chain_valid: bool,
}

/// Partition Policy Guard enforcing partition invariants, anti-resurrection, and anti-replay.
#[derive(Debug)]
pub struct PartitionPolicyGuard {
    topology_state: PartitionTopologyState,
    state_entered_boottime_ns: u64,
    min_stability_dwell_ns: u64,
    current_policy_epoch: u64,
    seen_token_nonces: HashSet<[u8; 16]>,
    paraconsistent_log: Vec<ParaconsistentObservation>,
    history_records: Vec<HistoryRecord>,
}

impl PartitionPolicyGuard {
    pub fn new(initial_epoch: u64, initial_boottime_ns: u64) -> Self {
        Self {
            topology_state: PartitionTopologyState::Healthy,
            state_entered_boottime_ns: initial_boottime_ns,
            min_stability_dwell_ns: MIN_STABILITY_DWELL_NS,
            current_policy_epoch: initial_epoch,
            seen_token_nonces: HashSet::new(),
            paraconsistent_log: Vec::new(),
            history_records: Vec::new(),
        }
    }

    pub fn current_topology_state(&self) -> PartitionTopologyState {
        self.topology_state
    }

    pub fn current_policy_epoch(&self) -> u64 {
        self.current_policy_epoch
    }

    /// Sets the network partition state and records the transition timestamp.
    pub fn set_partition_state(
        &mut self,
        new_state: PartitionTopologyState,
        current_boottime_ns: u64,
    ) {
        if self.topology_state != new_state {
            self.topology_state = new_state;
            self.state_entered_boottime_ns = current_boottime_ns;
        }
    }

    /// Monotonically advances the policy epoch after authority restart or policy revocation (INV-P11-09).
    pub fn advance_policy_epoch(&mut self, new_epoch: u64) {
        assert!(
            new_epoch > self.current_policy_epoch,
            "Policy epoch must increase monotonically (INV-P11-09)"
        );
        self.current_policy_epoch = new_epoch;
    }

    /// Evaluates target-side admission under current partition and epoch constraints.
    /// Conforms to INV-P11-01, INV-P11-02, INV-P11-03, INV-P11-05, INV-P11-06, INV-P11-09.
    pub fn evaluate_partition_admission(
        &mut self,
        token: &CapabilityToken,
        impact_tier: ActionImpactTier,
        current_wall_time_unix_ns: u64,
        nonce_bytes: Option<&[u8; 16]>,
    ) -> ExecutionOutcome {
        // 1. INV-P11-05: Lifetime binding (check expiry against current wall clock)
        if let Some(ref val) = token.validity {
            if current_wall_time_unix_ns > val.not_after_ns {
                return ExecutionOutcome::RejectedLeaseExpired;
            }
        } else {
            return ExecutionOutcome::RejectedLeaseExpired;
        }

        // 2. INV-P11-09: Monotonic epoch fencing (anti-resurrection)
        let token_policy_epoch = token.epochs.as_ref().map_or(1, |e| e.policy_epoch);
        if token_policy_epoch < self.current_policy_epoch {
            return ExecutionOutcome::RejectedStalePolicyEpoch;
        }

        // 3. INV-P11-06: Anti-replay deduplication
        if let Some(nonce) = nonce_bytes {
            if self.seen_token_nonces.contains(nonce) {
                return ExecutionOutcome::RejectedNonceReplayed;
            }
        }

        // 4. INV-P11-01 & INV-P11-02: Partition Freeze
        if self.topology_state.must_freeze_high_impact() {
            if impact_tier.is_high_impact() {
                // High-impact actions (E3–E5) are strictly frozen under partition.
                return ExecutionOutcome::SafeHold;
            } else {
                // Low-impact safe-hold actions (E0–E2) remain available for local protection.
                if let Some(nonce) = nonce_bytes {
                    self.seen_token_nonces.insert(*nonce);
                }
                return ExecutionOutcome::AdmittedAndEnforced;
            }
        }

        // Nominal admission
        if let Some(nonce) = nonce_bytes {
            self.seen_token_nonces.insert(*nonce);
        }
        ExecutionOutcome::AdmittedAndEnforced
    }

    /// Records a network flap event and resets the dwell stability timer.
    pub fn record_flap(&mut self, current_boottime_ns: u64) {
        self.topology_state = PartitionTopologyState::Flapping;
        self.state_entered_boottime_ns = current_boottime_ns;
    }

    /// Attempts to reconnect and transition to Healthy after partition or flapping.
    /// Enforces stability dwell tau_dwell >= 5.0s (INV-P11-10).
    pub fn attempt_reconnect(
        &mut self,
        current_boottime_ns: u64,
    ) -> Result<(), ReconnectDwellSuppressed> {
        let elapsed_ns = current_boottime_ns.saturating_sub(self.state_entered_boottime_ns);
        if elapsed_ns < self.min_stability_dwell_ns {
            return Err(ReconnectDwellSuppressed {
                elapsed_ns,
                required_ns: self.min_stability_dwell_ns,
            });
        }

        self.topology_state = PartitionTopologyState::Healthy;
        self.state_entered_boottime_ns = current_boottime_ns;
        Ok(())
    }

    /// Records a paraconsistent contradictory observation without wiping or discarding history (INV-P11-10, INV-P11-11).
    pub fn record_contradiction(
        &mut self,
        observation_id: impl Into<String>,
        recorded_at_ns: u64,
        local_claim: impl Into<String>,
        peer_claim: Option<String>,
    ) {
        self.paraconsistent_log.push(ParaconsistentObservation {
            observation_id: observation_id.into(),
            recorded_at_ns,
            local_claim: local_claim.into(),
            peer_claim,
            epistemic_status: "DEGRADED".to_string(),
        });
    }

    pub fn contradictions_count(&self) -> usize {
        self.paraconsistent_log.len()
    }

    /// Merges incoming history records from a reconnected partition into the local append-only ledger.
    /// Conforms to INV-P11-10, INV-P11-11, INV-P11-12:
    /// - Never wipes or truncates existing history.
    /// - Appends all unrecorded events with unbroken cryptographic hash continuity.
    /// - Retains paraconsistent contradictory observations.
    pub fn merge_healed_history(
        &mut self,
        incoming_records: &[HistoryRecord],
    ) -> MergedHistorySummary {
        let pre_count = self.history_records.len();
        let mut new_records = Vec::new();

        let existing_hashes: HashSet<_> = self
            .history_records
            .iter()
            .filter_map(|r| r.current_record_hash.clone())
            .collect();

        for r in incoming_records {
            if let Some(ref h) = r.current_record_hash {
                if !existing_hashes.contains(h) {
                    new_records.push(r.clone());
                }
            } else {
                new_records.push(r.clone());
            }
        }

        let incoming_count = new_records.len();

        // Recompute hash chain for appended records
        for mut r in new_records {
            let line_num = self.history_records.len() as u64 + 1;
            r.line_number = line_num;
            let prev_hash = self
                .history_records
                .last()
                .and_then(|last| last.current_record_hash.clone())
                .unwrap_or_else(|| HistoryLedgerRecorder::GENESIS_HASH.to_string());
            r.prev_record_hash = Some(prev_hash.clone());

            let payload_hash = HistoryLedgerRecorder::compute_payload_hash(&r);
            let combined = format!("{}:{}", prev_hash, payload_hash);
            let current_hash = kargus_common::history::bytes_to_hex(
                &kargus_common::history::sha256_bytes(combined.as_bytes()),
            );
            r.current_record_hash = Some(current_hash);

            self.history_records.push(r);
        }

        let post_count = self.history_records.len();
        let hash_chain_valid = self.verify_hash_chain();

        MergedHistorySummary {
            pre_merge_record_count: pre_count,
            incoming_record_count: incoming_count,
            post_merge_record_count: post_count,
            contradictions_retained: self.paraconsistent_log.len(),
            hash_chain_valid,
        }
    }

    /// Verifies that the cryptographic hash chain is unbroken across all stored records (INV-P11-12).
    pub fn verify_hash_chain(&self) -> bool {
        if self.history_records.is_empty() {
            return true;
        }

        if let Some(first) = self.history_records.first() {
            if let Some(ref prev) = first.prev_record_hash {
                if prev != HistoryLedgerRecorder::GENESIS_HASH {
                    return false;
                }
            }
        }

        self.history_records.windows(2).all(|w| {
            if let (Some(curr), Some(next_prev)) = (
                w[0].current_record_hash.as_deref(),
                w[1].prev_record_hash.as_deref(),
            ) {
                curr == next_prev
            } else {
                false
            }
        })
    }

    pub fn history_records(&self) -> &[HistoryRecord] {
        &self.history_records
    }
}
