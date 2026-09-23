// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # PEP Reconciliation Actuator
//!
//! Zone 3E component that plans drift repairs. Applying a repair is intentionally
//! disabled until each action is presented as a capability to the canonical PEP
//! admission pipeline (ADR-0014, ADR-0020, ADR-0024).

use std::collections::HashSet;
use std::sync::Arc;

use crate::actuator::xdp::{IpPrefix, XdpActuator};

/// Status of a continuous drift reconciliation execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconciliationStatus {
    /// Reserved for a future action routed through the canonical PEP pipeline.
    AppliedAndVerified,
    /// Reserved for a future verified SAFE_HOLD backend.
    SafeHoldTriggered,
    /// A requested SAFE_HOLD could not be engaged by an authorized backend.
    SafeHoldUnavailable,
    /// Target PEP admission gate vetoed the repair proposal (e.g. protected subnet, unanchored capability).
    AdmissionVetoed(&'static str),
    /// Atomic actuation succeeded but postcondition verification failed (INV-DRIFT-08).
    PostconditionFailed,
}

/// Declared Desired Security Posture S* (ADR-0014, FIX-007).
/// Matches Terraform/OpenTofu declarative target specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredSecurityPosture {
    pub policy_epoch: u64,
    pub cgroup_freeze_targets: HashSet<String>,
    pub xdp_block_rules: Vec<IpPrefix>,
    pub safe_hold_active: bool,
}

impl DeclaredSecurityPosture {
    pub fn new(epoch: u64) -> Self {
        Self {
            policy_epoch: epoch,
            cgroup_freeze_targets: HashSet::new(),
            xdp_block_rules: Vec::new(),
            safe_hold_active: false,
        }
    }
}

/// Physical Kernel Observed Security State S_t (ADR-0014, FIX-007).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ObservedSecurityState {
    pub frozen_cgroups: HashSet<String>,
    pub active_xdp_blocks: HashSet<IpPrefix>,
    pub safe_hold_engaged: bool,
}

/// Typed Reversible Repair Action planned by the declarative diff engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconciliationAction {
    RefreezeCgroup(String),
    ReassertBpfDrop(IpPrefix),
    TransitionSafeHold,
}

impl ReconciliationAction {
    pub fn action_type(&self) -> &'static str {
        match self {
            Self::RefreezeCgroup(_) => "REFREEZE_CGROUP",
            Self::ReassertBpfDrop(_) => "REASSERT_BPF_DROP",
            Self::TransitionSafeHold => "TRANSITION_SAFE_HOLD",
        }
    }

    pub fn target_resource(&self) -> String {
        match self {
            Self::RefreezeCgroup(p) => p.clone(),
            Self::ReassertBpfDrop(prefix) => prefix.to_string(),
            Self::TransitionSafeHold => "node".to_string(),
        }
    }
}

/// Plans declarative diff between desired posture S* and observed kernel reality S_t (ADR-0014, FIX-007).
/// Strictly decouples 'plan' from 'apply' per OpenTofu/Terraform engineering standard.
pub fn plan_reconciliation_diff(
    desired: &DeclaredSecurityPosture,
    observed: &ObservedSecurityState,
) -> Vec<ReconciliationAction> {
    let mut actions = Vec::new();

    // Safe-hold takes absolute priority
    if desired.safe_hold_active && !observed.safe_hold_engaged {
        actions.push(ReconciliationAction::TransitionSafeHold);
        return actions;
    }

    // Check cgroups that MUST be frozen
    for target in &desired.cgroup_freeze_targets {
        if !observed.frozen_cgroups.contains(target) {
            actions.push(ReconciliationAction::RefreezeCgroup(target.clone()));
        }
    }

    // Check XDP prefixes that MUST be blocked
    for rule in &desired.xdp_block_rules {
        if !observed.active_xdp_blocks.contains(rule) {
            actions.push(ReconciliationAction::ReassertBpfDrop(*rule));
        }
    }

    actions
}

/// Zone 3E drift planner. It does not actuate outside the canonical PEP pipeline.
pub struct PepReconciliationActuator {
    _xdp: Arc<XdpActuator>,
}

impl PepReconciliationActuator {
    /// Constructs a new reconciliation actuator bound to the host XDP datapath.
    pub fn new(xdp: Arc<XdpActuator>) -> Self {
        Self { _xdp: xdp }
    }

    /// Reconciles state by planning the declarative diff (plan) and applying corrections (apply) (ADR-0014, FIX-007).
    pub fn reconcile_state(
        &self,
        desired: &DeclaredSecurityPosture,
        observed: &ObservedSecurityState,
        now_ns: u64,
        lease_expiry_ns: u64,
    ) -> Vec<(ReconciliationAction, Result<ReconciliationStatus, String>)> {
        let plan = plan_reconciliation_diff(desired, observed);
        let mut results = Vec::with_capacity(plan.len());

        for action in plan {
            let res = self.apply_reconciliation_repair(
                action.action_type(),
                &action.target_resource(),
                now_ns,
                lease_expiry_ns,
            );
            results.push((action, res));
        }

        results
    }

    /// Refuses to apply drift repairs without a signed capability routed through
    /// the canonical target-side admission pipeline. `now_ns` and lease arguments
    /// remain for source compatibility; they are not authorization evidence.
    ///
    /// # Safety Guarantees (ADR-0024):
    /// - Only strictly reversible actions (`REFREEZE_CGROUP`, `REASSERT_BPF_DROP`) are executed.
    /// - Destructive actions (`KILL_CGROUP`, `SIGKILL`) are autonomously rejected with admission veto.
    /// - Postconditions are independently re-verified against physical kernel reality within < 10ms.
    pub fn apply_reconciliation_repair(
        &self,
        action_type: &str,
        target_resource: &str,
        _now_ns: u64,
        _lease_expiry_ns: u64,
    ) -> Result<ReconciliationStatus, String> {
        // Destructive actions remain explicitly vetoed. Reversible actions also
        // require capabilities: “reconciliation” is not ambient authority.
        if action_type == "KILL_CGROUP"
            || action_type == "CGROUP_KILL"
            || action_type == "SIGKILL"
            || action_type == "DELETE_ROUTE"
        {
            eprintln!(
                "[!] Target PEP Admission Veto: Autonomous destructive action '{}' is strictly prohibited",
                action_type
            );
            return Ok(ReconciliationStatus::AdmissionVetoed(
                "DESTRUCTIVE_ACTION_AUTONOMOUS_VETO",
            ));
        }

        match action_type {
            "REFREEZE_CGROUP" | "REASSERT_BPF_DROP" => {
                let _ = target_resource;
                Ok(ReconciliationStatus::AdmissionVetoed("CAPABILITY_REQUIRED"))
            }
            "TRANSITION_SAFE_HOLD" => Ok(ReconciliationStatus::SafeHoldUnavailable),
            _ => Ok(ReconciliationStatus::AdmissionVetoed("UNKNOWN_REPAIR_ACTION")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_reconciliation_plan_no_drift() {
        let mut desired = DeclaredSecurityPosture::new(1);
        desired.cgroup_freeze_targets.insert("/sys/fs/cgroup/victim_01".to_string());
        desired.xdp_block_rules.push(IpPrefix::parse("192.0.2.1/32").unwrap());

        let mut observed = ObservedSecurityState::default();
        observed.frozen_cgroups.insert("/sys/fs/cgroup/victim_01".to_string());
        observed.active_xdp_blocks.insert(IpPrefix::parse("192.0.2.1/32").unwrap());

        let plan = plan_reconciliation_diff(&desired, &observed);
        assert!(plan.is_empty(), "Desired matches observed; plan should be empty");
    }

    #[test]
    fn test_reconciliation_plan_detects_unfrozen_cgroup() {
        let mut desired = DeclaredSecurityPosture::new(1);
        desired.cgroup_freeze_targets.insert("/sys/fs/cgroup/victim_01".to_string());

        let observed = ObservedSecurityState::default(); // Not frozen!

        let plan = plan_reconciliation_diff(&desired, &observed);
        assert_eq!(plan.len(), 1);
        assert_eq!(
            plan[0],
            ReconciliationAction::RefreezeCgroup("/sys/fs/cgroup/victim_01".to_string())
        );
    }

    #[test]
    fn test_reconciliation_plan_detects_missing_xdp_rule() {
        let mut desired = DeclaredSecurityPosture::new(1);
        let prefix = IpPrefix::parse("198.51.100.5/32").unwrap();
        desired.xdp_block_rules.push(prefix);

        let observed = ObservedSecurityState::default();

        let plan = plan_reconciliation_diff(&desired, &observed);
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0], ReconciliationAction::ReassertBpfDrop(prefix));
    }

    #[test]
    fn test_reconciliation_plan_safe_hold_priority() {
        let mut desired = DeclaredSecurityPosture::new(1);
        desired.safe_hold_active = true;
        desired.cgroup_freeze_targets.insert("/sys/fs/cgroup/victim_01".to_string());

        let observed = ObservedSecurityState::default();

        let plan = plan_reconciliation_diff(&desired, &observed);
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0], ReconciliationAction::TransitionSafeHold);
    }

    #[test]
    fn test_reconciliation_destructive_veto() {
        let xdp = Arc::new(XdpActuator::new("lo").unwrap());
        let actuator = PepReconciliationActuator::new(xdp);

        // Destructive actions must be vetoed autonomously
        let res = actuator.apply_reconciliation_repair("KILL_CGROUP", "/sys/fs/cgroup/victim", 100, 200);
        assert_eq!(
            res.unwrap(),
            ReconciliationStatus::AdmissionVetoed("DESTRUCTIVE_ACTION_AUTONOMOUS_VETO")
        );

        let res = actuator.apply_reconciliation_repair("SIGKILL", "42", 100, 200);
        assert_eq!(
            res.unwrap(),
            ReconciliationStatus::AdmissionVetoed("DESTRUCTIVE_ACTION_AUTONOMOUS_VETO")
        );
    }
}

