// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # enforcement.rs
//! Typed Containment Instruction Set Architecture (ISA), Risk Tiers (E0–E5),
//! and Immutable Action Contracts.
//! Conforms to ADR-0004, ADR-0024, Problem 5 §7, and Invariants P5.7-01..P5.7-16.

use serde::{Deserialize, Serialize};

/// Constrained semantic vocabulary of primitive containment operations (P5.7-01).
/// Arbitrary shell execution ("sh -c ...") is strictly forbidden in the type system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum ContainmentInstruction {
    /// E1: Suspend execution of all threads in container hierarchy (Reversible).
    Freeze = 1,
    /// E1: Resume execution of frozen container hierarchy (Rollback / Compensating).
    Thaw = 2,
    /// E2: Sever network ingress/egress while leaving processes running (Reversible).
    Isolate = 3,
    /// E2: Restore normal network ingress/egress policy (Compensating).
    Release = 4,
    /// E3: Gracefully terminate workload with bounded drain window (Irreversible).
    Terminate = 5,
    /// E4: Immediately kill workload hierarchy via cgroup.kill (Destructive).
    ForceTerminate = 6,
    /// E2: Re-provision workload following isolated incident (Compensating Deployment).
    Restore = 7,
    /// E2: Apply a reversible BPF LSM denial policy to the exact cgroup scope.
    BpfBlock = 8,
    /// E2: Remove the separately authorized BPF LSM denial policy for the exact cgroup.
    BpfRelease = 9,
}

impl ContainmentInstruction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Freeze => "FREEZE",
            Self::Thaw => "THAW",
            Self::Isolate => "ISOLATE",
            Self::Release => "RELEASE",
            Self::Terminate => "TERMINATE",
            Self::ForceTerminate => "FORCE_TERMINATE",
            Self::Restore => "RESTORE",
            Self::BpfBlock => "BPF_BLOCK",
            Self::BpfRelease => "BPF_RELEASE",
        }
    }

    pub fn is_reversible(&self) -> bool {
        matches!(self, Self::Freeze | Self::Isolate | Self::BpfBlock)
    }

    pub fn is_destructive(&self) -> bool {
        matches!(self, Self::Terminate | Self::ForceTerminate)
    }

    pub fn from_u32(val: u32) -> Option<Self> {
        match val {
            1 => Some(Self::Freeze),
            2 => Some(Self::Thaw),
            3 => Some(Self::Isolate),
            4 => Some(Self::Release),
            5 => Some(Self::Terminate),
            6 => Some(Self::ForceTerminate),
            7 => Some(Self::Restore),
            8 => Some(Self::BpfBlock),
            9 => Some(Self::BpfRelease),
            _ => None,
        }
    }
}

/// Containment Risk Tier Hierarchy (DOC-04 §16, P5.7-15).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u32)]
pub enum ContainmentTier {
    /// E0: Passive observation / safe hold (zero mutation).
    E0Observe = 0,
    /// E1: Low-impact reversible (cgroup.freeze, zero data loss, < 2 ms recovery).
    E1ReversibleFreeze = 1,
    /// E2: Managed workload containment (network throttle / isolation).
    E2ManagedWorkload = 2,
    /// E3: Targeted process termination (pidfd SIGTERM).
    E3TargetedKill = 3,
    /// E4: Host-wide workload destruction (cgroup.kill atomic SIGKILL).
    E4WorkloadDestruction = 4,
    /// E5: Host-level network partition / kernel-level action (gated, human quorum).
    E5HostPartition = 5,
}

impl ContainmentTier {
    pub fn is_destructive(&self) -> bool {
        *self >= Self::E3TargetedKill
    }

    pub fn requires_escalated_consensus(&self) -> bool {
        *self >= Self::E4WorkloadDestruction
    }
}

/// Idempotency Classification (P5.7-06).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum IdempotencyClass {
    /// Class I: Natural declarative idempotence (e.g. cgroup.freeze = 1).
    ClassI = 1,
    /// Class II: Execution-key deduplicated (dedup by execution ID).
    ClassII = 2,
    /// Class III: Strictly non-idempotent (single-shot execution).
    ClassIII = 3,
}

/// Four-Level Epistemic Confirmation Hierarchy (P5.7-04, P5.6-09).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u32)]
pub enum EpistemicConfirmationLevel {
    /// Level 0: Target PEP admission gate validated Phi_admit to TRUE.
    Level0Accepted = 0,
    /// Level 1: Actuator invoked kernel primitive; syscall returned 0.
    Level1Committed = 1,
    /// Level 2: Independent observation probe verified physical telemetry.
    Level2Observed = 2,
    /// Level 3: Threat disturbance removed from causal DAG.
    Level3Outcome = 3,
}

/// Immutable Action Contract (P5.7-02).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionContract {
    pub instruction: ContainmentInstruction,
    pub tier: ContainmentTier,
    pub idempotency: IdempotencyClass,
    pub timeout_ms: u64,
    pub max_blast_radius: u32,
    pub conflict_domain: String,
    pub undo_saga_instruction: Option<ContainmentInstruction>,
    pub undo_saga_id: Option<String>,
    pub lease_timeout_ms: u64,
    pub autonomous_thaw_on_lease_timeout: bool,
}

impl ActionContract {
    /// Constructs canonical contract for a given containment instruction and target scope.
    pub fn for_instruction(instruction: ContainmentInstruction, target_scope: &str) -> Self {
        match instruction {
            ContainmentInstruction::Freeze => Self {
                instruction,
                tier: ContainmentTier::E1ReversibleFreeze,
                idempotency: IdempotencyClass::ClassI,
                timeout_ms: 2_000,
                max_blast_radius: 1,
                conflict_domain: format!("cgroup:{}", target_scope),
                undo_saga_instruction: Some(ContainmentInstruction::Thaw),
                undo_saga_id: Some(format!("saga:thaw:{}", target_scope)),
                lease_timeout_ms: 10_000,
                autonomous_thaw_on_lease_timeout: true,
            },
            ContainmentInstruction::Thaw => Self {
                instruction,
                tier: ContainmentTier::E1ReversibleFreeze,
                idempotency: IdempotencyClass::ClassI,
                timeout_ms: 2_000,
                max_blast_radius: 1,
                conflict_domain: format!("cgroup:{}", target_scope),
                undo_saga_instruction: None,
                undo_saga_id: None,
                lease_timeout_ms: 0,
                autonomous_thaw_on_lease_timeout: false,
            },
            ContainmentInstruction::Isolate => Self {
                instruction,
                tier: ContainmentTier::E2ManagedWorkload,
                idempotency: IdempotencyClass::ClassI,
                timeout_ms: 1_000,
                max_blast_radius: 1,
                conflict_domain: format!("netns:{}", target_scope),
                undo_saga_instruction: Some(ContainmentInstruction::Release),
                undo_saga_id: Some(format!("saga:release:{}", target_scope)),
                lease_timeout_ms: 10_000,
                autonomous_thaw_on_lease_timeout: false,
            },
            ContainmentInstruction::Release => Self {
                instruction,
                tier: ContainmentTier::E2ManagedWorkload,
                idempotency: IdempotencyClass::ClassI,
                timeout_ms: 1_000,
                max_blast_radius: 1,
                conflict_domain: format!("netns:{}", target_scope),
                undo_saga_instruction: None,
                undo_saga_id: None,
                lease_timeout_ms: 0,
                autonomous_thaw_on_lease_timeout: false,
            },
            ContainmentInstruction::BpfBlock => Self {
                instruction,
                tier: ContainmentTier::E2ManagedWorkload,
                idempotency: IdempotencyClass::ClassI,
                timeout_ms: 1_000,
                max_blast_radius: 1,
                conflict_domain: format!("cgroup:{}", target_scope),
                undo_saga_instruction: Some(ContainmentInstruction::BpfRelease),
                undo_saga_id: Some(format!("saga:bpf-release:{}", target_scope)),
                lease_timeout_ms: 10_000,
                autonomous_thaw_on_lease_timeout: false,
            },
            ContainmentInstruction::BpfRelease => Self {
                instruction,
                tier: ContainmentTier::E2ManagedWorkload,
                idempotency: IdempotencyClass::ClassI,
                timeout_ms: 1_000,
                max_blast_radius: 1,
                conflict_domain: format!("cgroup:{}", target_scope),
                undo_saga_instruction: None,
                undo_saga_id: None,
                lease_timeout_ms: 0,
                autonomous_thaw_on_lease_timeout: false,
            },
            ContainmentInstruction::Terminate => Self {
                instruction,
                tier: ContainmentTier::E3TargetedKill,
                idempotency: IdempotencyClass::ClassII,
                timeout_ms: 5_000,
                max_blast_radius: 1,
                conflict_domain: format!("process:{}", target_scope),
                undo_saga_instruction: None,
                undo_saga_id: None,
                lease_timeout_ms: 0,
                autonomous_thaw_on_lease_timeout: false,
            },
            ContainmentInstruction::ForceTerminate => Self {
                instruction,
                tier: ContainmentTier::E4WorkloadDestruction,
                idempotency: IdempotencyClass::ClassI,
                timeout_ms: 2_000,
                max_blast_radius: 5,
                conflict_domain: format!("cgroup:{}", target_scope),
                undo_saga_instruction: None,
                undo_saga_id: None,
                lease_timeout_ms: 0,
                autonomous_thaw_on_lease_timeout: false,
            },
            ContainmentInstruction::Restore => Self {
                instruction,
                tier: ContainmentTier::E2ManagedWorkload,
                idempotency: IdempotencyClass::ClassIII,
                timeout_ms: 10_000,
                max_blast_radius: 1,
                conflict_domain: format!("workload:{}", target_scope),
                undo_saga_instruction: None,
                undo_saga_id: None,
                lease_timeout_ms: 0,
                autonomous_thaw_on_lease_timeout: false,
            },
        }
    }

    /// Returns true if this contract specifies an autonomous thaw on lease expiration.
    pub fn triggers_autonomous_thaw_on_lease_timeout(&self) -> bool {
        self.autonomous_thaw_on_lease_timeout
            && self.tier == ContainmentTier::E1ReversibleFreeze
            && self.undo_saga_instruction == Some(ContainmentInstruction::Thaw)
    }

    /// Returns the autonomous undo saga ID if configured.
    pub fn undo_saga_id(&self) -> Option<&str> {
        self.undo_saga_id.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_instruction_properties() {
        assert!(ContainmentInstruction::Freeze.is_reversible());
        assert!(!ContainmentInstruction::Freeze.is_destructive());
        assert_eq!(ContainmentInstruction::Freeze.as_str(), "FREEZE");

        assert!(ContainmentInstruction::Isolate.is_reversible());
        assert!(!ContainmentInstruction::Isolate.is_destructive());

        assert!(!ContainmentInstruction::Terminate.is_reversible());
        assert!(ContainmentInstruction::Terminate.is_destructive());

        assert!(!ContainmentInstruction::ForceTerminate.is_reversible());
        assert!(ContainmentInstruction::ForceTerminate.is_destructive());
    }

    #[test]
    fn test_tier_ordering() {
        assert!(ContainmentTier::E0Observe < ContainmentTier::E1ReversibleFreeze);
        assert!(ContainmentTier::E1ReversibleFreeze < ContainmentTier::E2ManagedWorkload);
        assert!(ContainmentTier::E2ManagedWorkload < ContainmentTier::E3TargetedKill);
        assert!(ContainmentTier::E3TargetedKill < ContainmentTier::E4WorkloadDestruction);
        assert!(ContainmentTier::E4WorkloadDestruction < ContainmentTier::E5HostPartition);

        assert!(!ContainmentTier::E1ReversibleFreeze.is_destructive());
        assert!(ContainmentTier::E3TargetedKill.is_destructive());
        assert!(ContainmentTier::E4WorkloadDestruction.requires_escalated_consensus());
    }

    #[test]
    fn test_action_contracts() {
        let freeze_contract =
            ActionContract::for_instruction(ContainmentInstruction::Freeze, "test-container");
        assert_eq!(freeze_contract.tier, ContainmentTier::E1ReversibleFreeze);
        assert_eq!(freeze_contract.idempotency, IdempotencyClass::ClassI);
        assert_eq!(
            freeze_contract.undo_saga_instruction,
            Some(ContainmentInstruction::Thaw)
        );
        assert_eq!(
            freeze_contract.undo_saga_id(),
            Some("saga:thaw:test-container")
        );
        assert_eq!(freeze_contract.lease_timeout_ms, 10_000);
        assert!(freeze_contract.triggers_autonomous_thaw_on_lease_timeout());
        assert_eq!(freeze_contract.conflict_domain, "cgroup:test-container");

        let isolate_contract =
            ActionContract::for_instruction(ContainmentInstruction::Isolate, "test-pod");
        assert_eq!(
            isolate_contract.undo_saga_instruction,
            Some(ContainmentInstruction::Release)
        );
        assert_eq!(
            isolate_contract.undo_saga_id(),
            Some("saga:release:test-pod")
        );
        assert_eq!(isolate_contract.lease_timeout_ms, 10_000);
        assert!(!isolate_contract.triggers_autonomous_thaw_on_lease_timeout());

        let force_kill =
            ActionContract::for_instruction(ContainmentInstruction::ForceTerminate, "rogue-cgroup");
        assert_eq!(force_kill.tier, ContainmentTier::E4WorkloadDestruction);
        assert_eq!(force_kill.undo_saga_instruction, None);
        assert_eq!(force_kill.undo_saga_id(), None);
        assert_eq!(force_kill.lease_timeout_ms, 0);
        assert!(!force_kill.triggers_autonomous_thaw_on_lease_timeout());
    }

    #[test]
    fn test_confirmation_hierarchy() {
        assert!(
            EpistemicConfirmationLevel::Level0Accepted
                < EpistemicConfirmationLevel::Level1Committed
        );
        assert!(
            EpistemicConfirmationLevel::Level1Committed
                < EpistemicConfirmationLevel::Level2Observed
        );
        assert!(
            EpistemicConfirmationLevel::Level2Observed < EpistemicConfirmationLevel::Level3Outcome
        );
    }

    #[test]
    fn test_serde_roundtrip() {
        let contract =
            ActionContract::for_instruction(ContainmentInstruction::Freeze, "workload-1");
        let serialized = serde_json::to_string(&contract).unwrap();
        let deserialized: ActionContract = serde_json::from_str(&serialized).unwrap();
        assert_eq!(contract, deserialized);
    }
}
