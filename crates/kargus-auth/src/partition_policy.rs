//! # partition_policy.rs
//! Partition Authority Policy Controller, Bounded Authority Leases, and Degraded Containment Mode.
//! Conforms to Problem 11 (INV-P11-01, INV-P11-02, INV-P11-05), REQ-FAIL-001, and ADR-0026.

use kargus_common::{ContainmentActionType, NodePartitionState};

pub const DEFAULT_MAX_STALE_LEASE_NS: u64 = 500_000_000; // 500ms hard ceiling (tau_st <= 500ms, INV-P11-05)
pub const DEFAULT_RECOVERY_DWELL_NS: u64 = 5_000_000_000; // 5,000ms anti-flapping dwell timer (ADR-0026)
pub const CLOCK_SKEW_TOLERANCE_NS: u64 = 100_000_000; // 100ms clock dispersion tolerance (P5.5-11, INV-AUTH-11)

/// Authorization verdict evaluated under partition, degraded mode, or crash recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationOutcome {
    /// Full authority granted in healthy cluster state
    Permitted,
    /// Low-blast-radius action (E0–E2) permitted with degraded mode marker
    DegradedLocalPermitted,
    /// High-impact action (E3–E5) or unspecified action frozen due to active partition
    FrozenPartitionRejected { action_type: ContainmentActionType },
    /// Token lease exceeded maximum allowable stale validity window (tau_st <= 500ms)
    ExpiredLeaseRejected,
    /// Token belongs to outdated monotonic epoch (Theorem 11.2, INV-P11-09)
    StaleEpochRejected { token_epoch: u64, node_epoch: u64 },
}

/// Controller governing authorization concessions and freezing invariants during network partitions.
#[derive(Debug, Clone)]
pub struct PartitionPolicyController {
    node_epoch: u64,
    partition_state: NodePartitionState,
    partition_entered_at_ns: u64,
    recovery_entered_at_ns: u64,
    max_stale_lease_ns: u64,
    recovery_dwell_ns: u64,
}

impl PartitionPolicyController {
    pub fn new(node_epoch: u64, max_stale_lease_ns: u64) -> Self {
        Self {
            node_epoch,
            partition_state: NodePartitionState::Healthy,
            partition_entered_at_ns: 0,
            recovery_entered_at_ns: 0,
            max_stale_lease_ns,
            recovery_dwell_ns: DEFAULT_RECOVERY_DWELL_NS,
        }
    }

    pub fn with_dwell(node_epoch: u64, max_stale_lease_ns: u64, recovery_dwell_ns: u64) -> Self {
        Self {
            node_epoch,
            partition_state: NodePartitionState::Healthy,
            partition_entered_at_ns: 0,
            recovery_entered_at_ns: 0,
            max_stale_lease_ns,
            recovery_dwell_ns,
        }
    }

    #[inline(always)]
    pub fn node_epoch(&self) -> u64 {
        self.node_epoch
    }

    pub fn set_node_epoch(&mut self, epoch: u64) {
        self.node_epoch = epoch;
    }

    #[inline(always)]
    pub fn partition_state(&self) -> NodePartitionState {
        self.partition_state
    }

    pub fn set_partition_state(&mut self, state: NodePartitionState, timestamp_ns: u64) {
        if state == NodePartitionState::Partitioned {
            self.partition_entered_at_ns = timestamp_ns;
        } else if state == NodePartitionState::Recovering {
            self.recovery_entered_at_ns = timestamp_ns;
        }
        self.partition_state = state;
    }

    /// Evaluates a cross-host token using its signed UTC issuance time. The target's
    /// monotonic sample is used only for local partition/recovery dwell state.
    pub fn evaluate_containment_request(
        &self,
        token_epoch: u64,
        action_type: ContainmentActionType,
        token_issued_wall_unix_ns: u64,
        current_wall_unix_ns: u64,
        current_monotonic_ns: u64,
    ) -> AuthorizationOutcome {
        if action_type == ContainmentActionType::ActionTypeUnspecified {
            return AuthorizationOutcome::FrozenPartitionRejected { action_type };
        }
        if token_issued_wall_unix_ns == 0 || current_wall_unix_ns == 0 {
            return AuthorizationOutcome::ExpiredLeaseRejected;
        }
        if current_monotonic_ns == 0 {
            return AuthorizationOutcome::ExpiredLeaseRejected;
        }

        // Signed issuance time is UTC and comparable across hosts. Do not compare
        // it directly with this host's CLOCK_MONOTONIC epoch. The bounded wall-clock
        // discipline assumption is shared with target-side capability admission.
        if token_issued_wall_unix_ns > current_wall_unix_ns.saturating_add(CLOCK_SKEW_TOLERANCE_NS)
            || current_wall_unix_ns
                > token_issued_wall_unix_ns.saturating_add(self.max_stale_lease_ns)
        {
            return AuthorizationOutcome::ExpiredLeaseRejected;
        }

        // The cross-host age has already been checked in UTC. Pass a same-instant
        // local monotonic pair to the common state/epoch gate so recovery dwell
        // remains monotonic and the lease check is not repeated in a different domain.
        self.evaluate_local_monotonic_containment_request(
            token_epoch,
            action_type,
            current_monotonic_ns,
            current_monotonic_ns,
        )
    }

    /// Evaluates local-only monotonic issuance timestamps. Never pass a signed
    /// cross-host ValidityWindow timestamp here; use `evaluate_containment_request`.
    pub fn evaluate_local_monotonic_containment_request(
        &self,
        token_epoch: u64,
        action_type: ContainmentActionType,
        token_issued_monotonic_ns: u64,
        current_monotonic_ns: u64,
    ) -> AuthorizationOutcome {
        // Universal fail-closed rejection of uninitialized or unspecified actions
        if action_type == ContainmentActionType::ActionTypeUnspecified {
            return AuthorizationOutcome::FrozenPartitionRejected { action_type };
        }

        // Enforce Theorem 11.2 & INV-P11-09: Stale epoch tokens cannot be resurrected
        if token_epoch != self.node_epoch {
            return AuthorizationOutcome::StaleEpochRejected {
                token_epoch,
                node_epoch: self.node_epoch,
            };
        }

        // Enforce INV-P11-05 & P5.5-11: Reject future token beyond clock dispersion
        if token_issued_monotonic_ns > current_monotonic_ns.saturating_add(CLOCK_SKEW_TOLERANCE_NS)
        {
            return AuthorizationOutcome::ExpiredLeaseRejected;
        }

        // Enforce INV-P11-05: Check hard token lease expiry (tau_st <= 500ms)
        if current_monotonic_ns > token_issued_monotonic_ns.saturating_add(self.max_stale_lease_ns)
        {
            return AuthorizationOutcome::ExpiredLeaseRejected;
        }

        match self.partition_state {
            NodePartitionState::Healthy => AuthorizationOutcome::Permitted,

            NodePartitionState::Suspect | NodePartitionState::Partitioned => {
                match action_type {
                    // Tiers E0, E1, E2 continue autonomously with degraded-mode marker
                    ContainmentActionType::ActionTypeSafeHold
                    | ContainmentActionType::ActionTypeCgroupFreeze
                    | ContainmentActionType::ActionTypeBpfLsmBlock => {
                        AuthorizationOutcome::DegradedLocalPermitted
                    }
                    // Tiers E3, E4, E5 strictly freeze during partition (INV-P11-02)
                    ContainmentActionType::ActionTypeNetworkIsolate
                    | ContainmentActionType::ActionTypeNetworkRelease
                    | ContainmentActionType::ActionTypeBpfLsmRelease
                    | ContainmentActionType::ActionTypeCgroupThaw
                    | ContainmentActionType::ActionTypeProcessTerminate
                    | ContainmentActionType::ActionTypeNodeDrain => {
                        AuthorizationOutcome::FrozenPartitionRejected { action_type }
                    }
                    ContainmentActionType::ActionTypeUnspecified => {
                        AuthorizationOutcome::FrozenPartitionRejected { action_type }
                    }
                }
            }

            NodePartitionState::Recovering => {
                // If anti-flapping dwell timer has elapsed, steady state is restored (ADR-0026)
                if current_monotonic_ns
                    >= self
                        .recovery_entered_at_ns
                        .saturating_add(self.recovery_dwell_ns)
                {
                    AuthorizationOutcome::Permitted
                } else {
                    // While in recovery dwell window, high-impact actions remain frozen
                    match action_type {
                        ContainmentActionType::ActionTypeSafeHold
                        | ContainmentActionType::ActionTypeCgroupFreeze
                        | ContainmentActionType::ActionTypeBpfLsmBlock => {
                            AuthorizationOutcome::DegradedLocalPermitted
                        }
                        _ => AuthorizationOutcome::FrozenPartitionRejected { action_type },
                    }
                }
            }

            NodePartitionState::Unspecified => {
                AuthorizationOutcome::FrozenPartitionRejected { action_type }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unspecified_action_rejected_fail_closed() {
        let ctrl = PartitionPolicyController::new(1, DEFAULT_MAX_STALE_LEASE_NS);
        let outcome = ctrl.evaluate_local_monotonic_containment_request(
            1,
            ContainmentActionType::ActionTypeUnspecified,
            1_000,
            1_100,
        );
        assert_eq!(
            outcome,
            AuthorizationOutcome::FrozenPartitionRejected {
                action_type: ContainmentActionType::ActionTypeUnspecified
            }
        );
    }

    #[test]
    fn test_stale_epoch_rejected_inv_p11_09() {
        let ctrl = PartitionPolicyController::new(2, DEFAULT_MAX_STALE_LEASE_NS);
        let outcome = ctrl.evaluate_local_monotonic_containment_request(
            1, // Stale epoch 1 != node epoch 2
            ContainmentActionType::ActionTypeCgroupFreeze,
            1_000,
            1_100,
        );
        assert_eq!(
            outcome,
            AuthorizationOutcome::StaleEpochRejected {
                token_epoch: 1,
                node_epoch: 2
            }
        );
    }

    #[test]
    fn test_expired_lease_rejected_inv_p11_05() {
        let ctrl = PartitionPolicyController::new(1, 500_000_000); // 500ms
        let issued_ns = 1_000_000_000;
        let current_ns = issued_ns + 500_000_001; // 500ms + 1ns expired

        let outcome = ctrl.evaluate_local_monotonic_containment_request(
            1,
            ContainmentActionType::ActionTypeCgroupFreeze,
            issued_ns,
            current_ns,
        );
        assert_eq!(outcome, AuthorizationOutcome::ExpiredLeaseRejected);
    }

    #[test]
    fn test_healthy_state_allows_all_tiers() {
        let ctrl = PartitionPolicyController::new(1, DEFAULT_MAX_STALE_LEASE_NS);
        assert_eq!(
            ctrl.evaluate_local_monotonic_containment_request(
                1,
                ContainmentActionType::ActionTypeCgroupFreeze,
                1000,
                1100
            ),
            AuthorizationOutcome::Permitted
        );
        assert_eq!(
            ctrl.evaluate_local_monotonic_containment_request(
                1,
                ContainmentActionType::ActionTypeNetworkIsolate,
                1000,
                1100
            ),
            AuthorizationOutcome::Permitted
        );
        assert_eq!(
            ctrl.evaluate_local_monotonic_containment_request(
                1,
                ContainmentActionType::ActionTypeProcessTerminate,
                1000,
                1100
            ),
            AuthorizationOutcome::Permitted
        );
    }

    #[test]
    fn test_partitioned_state_freezes_e3_e5_and_permits_e0_e2() {
        let mut ctrl = PartitionPolicyController::new(1, DEFAULT_MAX_STALE_LEASE_NS);
        ctrl.set_partition_state(NodePartitionState::Partitioned, 10_000);

        // Low-impact tiers continue autonomously (DegradedLocalPermitted)
        assert_eq!(
            ctrl.evaluate_local_monotonic_containment_request(
                1,
                ContainmentActionType::ActionTypeSafeHold,
                1000,
                1100
            ),
            AuthorizationOutcome::DegradedLocalPermitted
        );
        assert_eq!(
            ctrl.evaluate_local_monotonic_containment_request(
                1,
                ContainmentActionType::ActionTypeCgroupFreeze,
                1000,
                1100
            ),
            AuthorizationOutcome::DegradedLocalPermitted
        );
        assert_eq!(
            ctrl.evaluate_local_monotonic_containment_request(
                1,
                ContainmentActionType::ActionTypeBpfLsmBlock,
                1000,
                1100
            ),
            AuthorizationOutcome::DegradedLocalPermitted
        );

        // High-impact tiers strictly freeze (INV-P11-02)
        assert_eq!(
            ctrl.evaluate_local_monotonic_containment_request(
                1,
                ContainmentActionType::ActionTypeNetworkIsolate,
                1000,
                1100
            ),
            AuthorizationOutcome::FrozenPartitionRejected {
                action_type: ContainmentActionType::ActionTypeNetworkIsolate
            }
        );
        assert_eq!(
            ctrl.evaluate_local_monotonic_containment_request(
                1,
                ContainmentActionType::ActionTypeProcessTerminate,
                1000,
                1100
            ),
            AuthorizationOutcome::FrozenPartitionRejected {
                action_type: ContainmentActionType::ActionTypeProcessTerminate
            }
        );
        assert_eq!(
            ctrl.evaluate_local_monotonic_containment_request(
                1,
                ContainmentActionType::ActionTypeNodeDrain,
                1000,
                1100
            ),
            AuthorizationOutcome::FrozenPartitionRejected {
                action_type: ContainmentActionType::ActionTypeNodeDrain
            }
        );
    }

    #[test]
    fn test_recovery_dwell_window_behavior() {
        let mut ctrl =
            PartitionPolicyController::with_dwell(1, DEFAULT_MAX_STALE_LEASE_NS, 5_000_000_000);
        let recovery_start = 10_000_000_000u64;
        ctrl.set_partition_state(NodePartitionState::Recovering, recovery_start);

        // At 2 seconds into recovery (dwell active), E3 is still frozen
        let during_dwell = recovery_start + 2_000_000_000;
        assert_eq!(
            ctrl.evaluate_local_monotonic_containment_request(
                1,
                ContainmentActionType::ActionTypeNetworkIsolate,
                during_dwell - 100,
                during_dwell
            ),
            AuthorizationOutcome::FrozenPartitionRejected {
                action_type: ContainmentActionType::ActionTypeNetworkIsolate
            }
        );
        assert_eq!(
            ctrl.evaluate_local_monotonic_containment_request(
                1,
                ContainmentActionType::ActionTypeCgroupFreeze,
                during_dwell - 100,
                during_dwell
            ),
            AuthorizationOutcome::DegradedLocalPermitted
        );

        // At 5.1 seconds into recovery (dwell elapsed), E3 is permitted
        let after_dwell = recovery_start + 5_100_000_000;
        assert_eq!(
            ctrl.evaluate_local_monotonic_containment_request(
                1,
                ContainmentActionType::ActionTypeNetworkIsolate,
                after_dwell - 100,
                after_dwell
            ),
            AuthorizationOutcome::Permitted
        );
    }

    #[test]
    fn test_future_token_clock_skew_tolerance_and_rejection() {
        let ctrl = PartitionPolicyController::new(1, DEFAULT_MAX_STALE_LEASE_NS);
        let current_ns = 1_000_000_000u64;

        // Issued within 100ms tolerance in future: accepted
        let within_skew = current_ns + 50_000_000;
        assert_eq!(
            ctrl.evaluate_local_monotonic_containment_request(
                1,
                ContainmentActionType::ActionTypeCgroupFreeze,
                within_skew,
                current_ns
            ),
            AuthorizationOutcome::Permitted
        );

        // Issued at exact boundary (100ms in future): accepted
        let exact_skew = current_ns + CLOCK_SKEW_TOLERANCE_NS;
        assert_eq!(
            ctrl.evaluate_local_monotonic_containment_request(
                1,
                ContainmentActionType::ActionTypeCgroupFreeze,
                exact_skew,
                current_ns
            ),
            AuthorizationOutcome::Permitted
        );

        // Issued 100ms + 1ns in future: rejected (ExpiredLeaseRejected)
        let beyond_skew = current_ns + CLOCK_SKEW_TOLERANCE_NS + 1;
        assert_eq!(
            ctrl.evaluate_local_monotonic_containment_request(
                1,
                ContainmentActionType::ActionTypeCgroupFreeze,
                beyond_skew,
                current_ns
            ),
            AuthorizationOutcome::ExpiredLeaseRejected
        );
    }
}
