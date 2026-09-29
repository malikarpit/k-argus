// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # PEP Reconciliation Actuator
//!
//! Zone 3E component that plans drift repairs. Applying a repair is intentionally
//! disabled until each action is presented as a capability to the canonical PEP
//! admission pipeline (ADR-0014, ADR-0020, ADR-0024).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use kargus_common::{
    CapabilityEnvelope, CapabilityToken, CgroupDescriptorResolver,
};
use crate::actuator::bpf::BpfLsmActuator;
use crate::actuator::cgroup::CgroupFreezerActuator;
use crate::actuator::xdp::{IpPrefix, XdpActuator};
use crate::oracle::{ObservationOracle, OracleObservation};

/// Status of a continuous drift reconciliation execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconciliationStatus {
    /// Atomic repair was executed and independently verified against physical kernel reality (INV-DRIFT-08).
    AppliedAndVerified,
    /// Verified SAFE_HOLD posture was engaged across network and workload scopes (ADR-0024).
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

/// Execution authorization context for declarative reconciliation repairs (ADR-0014, ADR-0020, ADR-0024).
/// These fields are input material only, not proof that target-side admission has
/// succeeded. The reconciliation path must remain fail-closed until it is wired
/// through the canonical admission gate with trusted clock and replay state.
#[derive(Debug, Clone)]
pub struct ReconciliationAuthContext<'a> {
    pub token: &'a CapabilityToken,
    pub envelope: &'a CapabilityEnvelope,
    pub presenter_pubkey: Option<&'a [u8; 32]>,
    pub proof_of_possession_sig: Option<&'a [u8]>,
}

impl<'a> ReconciliationAuthContext<'a> {
    pub fn new(
        token: &'a CapabilityToken,
        envelope: &'a CapabilityEnvelope,
        presenter_pubkey: Option<&'a [u8; 32]>,
        proof_of_possession_sig: Option<&'a [u8]>,
    ) -> Self {
        Self {
            token,
            envelope,
            presenter_pubkey,
            proof_of_possession_sig,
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

/// Zone 3E drift reconciler and declarative state actuator (ADR-0014, ADR-0020, ADR-0024).
/// Connects declarative drift planning to physical in-kernel enforcement backends:
/// XDP fast-path LPM trie packet filter, BPF LSM hook containment, and descriptor-pinned cgroup v2.
pub struct PepReconciliationActuator {
    xdp: Arc<XdpActuator>,
    bpf_lsm: Option<Arc<BpfLsmActuator>>,
    cgroup_resolver: Option<Arc<CgroupDescriptorResolver>>,
}

impl PepReconciliationActuator {
    /// Constructs a new reconciliation actuator bound to the host XDP datapath.
    pub fn new(xdp: Arc<XdpActuator>) -> Self {
        Self {
            xdp,
            bpf_lsm: None,
            cgroup_resolver: None,
        }
    }

    /// Constructs a fully bound reconciliation actuator with all physical kernel backends.
    pub fn with_backends(
        xdp: Arc<XdpActuator>,
        bpf_lsm: Option<Arc<BpfLsmActuator>>,
        cgroup_resolver: Option<Arc<CgroupDescriptorResolver>>,
    ) -> Self {
        Self {
            xdp,
            bpf_lsm,
            cgroup_resolver,
        }
    }

    pub fn xdp(&self) -> &Arc<XdpActuator> {
        &self.xdp
    }

    pub fn bpf_lsm(&self) -> Option<&Arc<BpfLsmActuator>> {
        self.bpf_lsm.as_ref()
    }

    pub fn cgroup_resolver(&self) -> Option<&Arc<CgroupDescriptorResolver>> {
        self.cgroup_resolver.as_ref()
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

    /// Reconciles state using authorized capabilities for planned actions (ADR-0014, FIX-007).
    pub fn reconcile_authorized_state(
        &self,
        desired: &DeclaredSecurityPosture,
        observed: &ObservedSecurityState,
        authorizations: &HashMap<String, ReconciliationAuthContext<'_>>,
        now_ns: u64,
        lease_expiry_ns: u64,
    ) -> Vec<(ReconciliationAction, Result<ReconciliationStatus, String>)> {
        let plan = plan_reconciliation_diff(desired, observed);
        let mut results = Vec::with_capacity(plan.len());

        for action in plan {
            let res = if let Some(auth) = authorizations.get(&action.target_resource()) {
                self.apply_authorized_repair(&action, auth, now_ns, lease_expiry_ns)
            } else {
                self.apply_reconciliation_repair(
                    action.action_type(),
                    &action.target_resource(),
                    now_ns,
                    lease_expiry_ns,
                )
            };
            results.push((action, res));
        }

        results
    }

    /// Rejects the repair until its evidence is evaluated by the canonical PEP
    /// admission gate. A token/envelope pair is not itself an admission result.
    ///
    /// This remains deliberately unavailable because this API does not carry the
    /// canonical admission context, durable replay state, or separate UTC and
    /// monotonic clock samples required to authorize mutation safely.
    pub fn apply_authorized_repair(
        &self,
        action: &ReconciliationAction,
        auth: &ReconciliationAuthContext<'_>,
        now_ns: u64,
        lease_expiry_ns: u64,
    ) -> Result<ReconciliationStatus, String> {
        let _ = (self, action, auth, now_ns, lease_expiry_ns);
        Ok(ReconciliationStatus::AdmissionVetoed(
            "CANONICAL_ADMISSION_CONTEXT_REQUIRED",
        ))
    }

    /// Dormant low-level helper. It must remain unreachable until an in-module
    /// caller has completed canonical capability admission and action binding.
    #[allow(dead_code)]
    fn apply_authorized_refreeze(
        &self,
        target_path: &str,
        auth: &ReconciliationAuthContext<'_>,
    ) -> Result<ReconciliationStatus, String> {
        let resolver = match &self.cgroup_resolver {
            Some(r) => r,
            None => return Ok(ReconciliationStatus::AdmissionVetoed("RESOLVER_UNAVAILABLE")),
        };

        // Extract expected cgroup ID from token target process anchor
        let expected_cgroup_id = if let Some(ref target) = auth.token.target_process {
            if let Some(id) = kargus_common::parse_cgroup_id(&target.cgroup_uuid) {
                id
            } else {
                return Ok(ReconciliationStatus::AdmissionVetoed("MALFORMED_CGROUP_IDENTITY"));
            }
        } else {
            return Ok(ReconciliationStatus::AdmissionVetoed("UNANCHORED_CAPABILITY"));
        };

        // Pin directory via openat2 with inode revalidation
        let pinned_handle = match resolver.resolve_and_verify(target_path, expected_cgroup_id) {
            Ok(handle) => handle,
            Err(e) => {
                eprintln!("[!] Cgroup resolution error during reconciliation: {}", e);
                return Ok(ReconciliationStatus::AdmissionVetoed("TARGET_RESOLUTION_FAILED"));
            }
        };

        // Actuate freeze via pinned descriptor
        if let Err(e) = CgroupFreezerActuator::freeze_pinned(&pinned_handle) {
            eprintln!("[!] In-kernel freeze write failed: {}", e);
            return Ok(ReconciliationStatus::PostconditionFailed);
        }

        // Postcondition verification: Poll cgroup.events via ObservationOracle (< 10ms SLA)
        let timeout = Duration::from_millis(
            auth.token.parameter_bounds.as_ref().map_or(200, |p| p.max_duration_ms.min(500)),
        );
        match ObservationOracle::verify_frozen_postcondition_handle(&pinned_handle, timeout) {
            Ok(OracleObservation::EffectObserved { .. }) => {
                Ok(ReconciliationStatus::AppliedAndVerified)
            }
            Ok(OracleObservation::TimeoutOrUnknown) | Err(_) => {
                Ok(ReconciliationStatus::PostconditionFailed)
            }
        }
    }

    /// Dormant low-level helper. It must remain unreachable until an in-module
    /// caller has completed canonical capability admission and action binding.
    #[allow(dead_code)]
    fn apply_authorized_xdp_reassert(
        &self,
        prefix: IpPrefix,
        now_ns: u64,
        lease_expiry_ns: u64,
    ) -> Result<ReconciliationStatus, String> {
        // Enforce loopback / management network protection (ADR-0020, NEG-DRIFT-15)
        if prefix.ip().is_loopback() {
            return Ok(ReconciliationStatus::AdmissionVetoed("PROTECTED_MANAGEMENT_SUBNET"));
        }

        if lease_expiry_ns <= now_ns {
            return Ok(ReconciliationStatus::AdmissionVetoed("INVALID_OR_EXPIRED_XDP_LEASE"));
        }
        let expiry_ns = lease_expiry_ns;

        if let Err(e) = self.xdp.block_ip(prefix, expiry_ns, now_ns) {
            eprintln!("[!] XDP map mutation failed during reconciliation: {}", e);
            return Ok(ReconciliationStatus::PostconditionFailed);
        }

        // Re-verify that rule is physically present and unexpired
        if self.xdp.is_blocked(prefix, now_ns) {
            Ok(ReconciliationStatus::AppliedAndVerified)
        } else {
            Ok(ReconciliationStatus::PostconditionFailed)
        }
    }

    /// Dormant low-level helper. It must remain unreachable until an in-module
    /// caller has completed canonical capability admission and action binding.
    #[allow(dead_code)]
    fn apply_authorized_bpf_reassert(
        &self,
        cgroup_id: u64,
        flags: u32,
    ) -> Result<ReconciliationStatus, String> {
        let bpf_lsm = match &self.bpf_lsm {
            Some(b) => b,
            None => return Ok(ReconciliationStatus::AdmissionVetoed("BPF_BACKEND_UNAVAILABLE")),
        };

        if let Err(e) = bpf_lsm.set_containment_flags(cgroup_id, flags) {
            eprintln!("[!] BPF LSM map update failed during reconciliation: {}", e);
            return Ok(ReconciliationStatus::PostconditionFailed);
        }

        // Verify that flags are active in kernel
        match bpf_lsm.get_containment_flags(cgroup_id) {
            Ok(active_flags) if (active_flags & flags) == flags => {
                Ok(ReconciliationStatus::AppliedAndVerified)
            }
            _ => Ok(ReconciliationStatus::PostconditionFailed),
        }
    }

    /// No verified SAFE_HOLD backend exists; never report the posture as active.
    #[allow(dead_code)]
    fn apply_authorized_safe_hold(&self) -> Result<ReconciliationStatus, String> {
        // Attachment alone does not prove a management-safe drop policy is active.
        Ok(ReconciliationStatus::SafeHoldUnavailable)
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

    #[test]
    fn test_reconciliation_rejects_unvalidated_xdp_authorization() {
        let xdp = Arc::new(XdpActuator::new("lo").unwrap());
        let actuator = PepReconciliationActuator::new(xdp);

        let prefix = IpPrefix::parse("198.51.100.10/32").unwrap();
        let action = ReconciliationAction::ReassertBpfDrop(prefix);

        let token = CapabilityToken::default();
        let envelope = CapabilityEnvelope::default();
        let auth = ReconciliationAuthContext::new(&token, &envelope, None, None);

        let res = actuator.apply_authorized_repair(&action, &auth, 1_000, 2_000).unwrap();
        assert_eq!(
            res,
            ReconciliationStatus::AdmissionVetoed("CANONICAL_ADMISSION_CONTEXT_REQUIRED")
        );
        assert!(!actuator.xdp().is_blocked(prefix, 1_000));
    }

    #[test]
    fn test_reconciliation_rejects_unvalidated_protected_subnet_request() {
        let xdp = Arc::new(XdpActuator::new("lo").unwrap());
        let actuator = PepReconciliationActuator::new(xdp);

        let prefix = IpPrefix::parse("127.0.0.1/32").unwrap();
        let action = ReconciliationAction::ReassertBpfDrop(prefix);

        let token = CapabilityToken::default();
        let envelope = CapabilityEnvelope::default();
        let auth = ReconciliationAuthContext::new(&token, &envelope, None, None);

        let res = actuator.apply_authorized_repair(&action, &auth, 1_000, 2_000).unwrap();
        assert_eq!(
            res,
            ReconciliationStatus::AdmissionVetoed("CANONICAL_ADMISSION_CONTEXT_REQUIRED")
        );
    }

    #[test]
    fn test_reconciliation_does_not_claim_unimplemented_safe_hold() {
        let xdp = Arc::new(XdpActuator::new("lo").unwrap());
        let actuator = PepReconciliationActuator::new(xdp);

        let action = ReconciliationAction::TransitionSafeHold;
        let token = CapabilityToken::default();
        let envelope = CapabilityEnvelope::default();
        let auth = ReconciliationAuthContext::new(&token, &envelope, None, None);

        let res = actuator.apply_authorized_repair(&action, &auth, 1_000, 2_000).unwrap();
        assert_eq!(
            res,
            ReconciliationStatus::AdmissionVetoed("CANONICAL_ADMISSION_CONTEXT_REQUIRED")
        );
    }

    #[test]
    fn test_reconciliation_rejects_unvalidated_refreeze_request() {
        let xdp = Arc::new(XdpActuator::new("lo").unwrap());
        // Actuator created without cgroup_resolver backend
        let actuator = PepReconciliationActuator::new(xdp);

        let action = ReconciliationAction::RefreezeCgroup("test/victim".to_string());
        let token = CapabilityToken::default();
        let envelope = CapabilityEnvelope::default();
        let auth = ReconciliationAuthContext::new(&token, &envelope, None, None);

        let res = actuator.apply_authorized_repair(&action, &auth, 1_000, 2_000).unwrap();
        assert_eq!(
            res,
            ReconciliationStatus::AdmissionVetoed("CANONICAL_ADMISSION_CONTEXT_REQUIRED")
        );
    }
}
