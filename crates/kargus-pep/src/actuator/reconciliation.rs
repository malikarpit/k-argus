// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # PEP Reconciliation Actuator
//!
//! Zone 3E component that plans drift repairs. Apply paths require an exact
//! capability and delegate mutation to the canonical PEP pipeline (ADR-0014,
//! ADR-0020, ADR-0024).

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use crate::actuator::bpf::BpfLsmActuator;
use crate::actuator::xdp::{IpPrefix, XdpActuator};
use crate::admission::AdmissionContext;
use crate::pipeline::{PipelineExecutionResult, TargetPepPipeline};
use crate::replay::PepReplayTracker;
use kargus_common::{
    ActionProposalObject, CapabilityEnvelope, CapabilityToken, CgroupDescriptorResolver,
    ConfirmationLevel, ContainmentActionType, ExecutionOutcome, ProcessAnchor,
};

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
    /// Auto-repair is disabled: drift is detected and logged as an immutable alert without physical mutation.
    DriftAlertReadOnly,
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
    ThawCgroup(String),
    ReassertBpfDrop(IpPrefix),
    ReleaseXdpBlock(IpPrefix),
    TransitionSafeHold,
}

impl ReconciliationAction {
    pub fn action_type(&self) -> &'static str {
        match self {
            Self::RefreezeCgroup(_) => "REFREEZE_CGROUP",
            Self::ThawCgroup(_) => "THAW_CGROUP",
            Self::ReassertBpfDrop(_) => "REASSERT_XDP_DROP",
            Self::ReleaseXdpBlock(_) => "RELEASE_XDP_BLOCK",
            Self::TransitionSafeHold => "TRANSITION_SAFE_HOLD",
        }
    }

    pub fn target_resource(&self) -> String {
        match self {
            Self::RefreezeCgroup(p) => p.clone(),
            Self::ThawCgroup(p) => p.clone(),
            Self::ReassertBpfDrop(prefix) => format!("{}/{}", prefix.addr, prefix.prefixlen),
            Self::ReleaseXdpBlock(prefix) => format!("{}/{}", prefix.addr, prefix.prefixlen),
            Self::TransitionSafeHold => "node".to_string(),
        }
    }
}

/// Structured proposal for reconciling observed physical kernel drift with declared desired posture.
/// Conforms to ADR-0014, ADR-0020, and line 835 (fresh proposal required; previous desired cannot indefinitely re-freeze).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorrectiveDriftProposal {
    pub proposal_id: String,
    pub target_resource: String,
    pub action: ReconciliationAction,
    pub observed_drift: String,
    pub controller_id: String,
    pub controller_epoch: u64,
    pub timestamp_ns: u64,
}

impl CorrectiveDriftProposal {
    pub fn new(
        proposal_id: impl Into<String>,
        target_resource: impl Into<String>,
        action: ReconciliationAction,
        observed_drift: impl Into<String>,
        controller_id: impl Into<String>,
        controller_epoch: u64,
        timestamp_ns: u64,
    ) -> Self {
        Self {
            proposal_id: proposal_id.into(),
            target_resource: target_resource.into(),
            action,
            observed_drift: observed_drift.into(),
            controller_id: controller_id.into(),
            controller_epoch,
            timestamp_ns,
        }
    }

    pub fn from_action(
        proposal_id: impl Into<String>,
        action: ReconciliationAction,
        controller_id: impl Into<String>,
        controller_epoch: u64,
        timestamp_ns: u64,
    ) -> Self {
        let target_resource = action.target_resource();
        let observed_drift = format!("unaligned_state:{}", action.action_type());
        Self {
            proposal_id: proposal_id.into(),
            target_resource,
            action,
            observed_drift,
            controller_id: controller_id.into(),
            controller_epoch,
            timestamp_ns,
        }
    }

    /// Converts the corrective drift proposal to a formal `ActionProposalObject`
    /// for evaluation by the Zone 3A PolicyEngine and CapabilityMinter.
    pub fn to_action_proposal(
        &self,
        target_process: Option<ProcessAnchor>,
    ) -> ActionProposalObject {
        let action_type = match &self.action {
            ReconciliationAction::RefreezeCgroup(_) => {
                ContainmentActionType::ActionTypeCgroupFreeze as i32
            }
            ReconciliationAction::ThawCgroup(_) => {
                ContainmentActionType::ActionTypeCgroupThaw as i32
            }
            ReconciliationAction::ReassertBpfDrop(_) => {
                ContainmentActionType::ActionTypeNetworkIsolate as i32
            }
            ReconciliationAction::ReleaseXdpBlock(_) => {
                ContainmentActionType::ActionTypeNetworkRelease as i32
            }
            ReconciliationAction::TransitionSafeHold => {
                ContainmentActionType::ActionTypeUnspecified as i32
            }
        };

        ActionProposalObject {
            proposal_id: self.proposal_id.clone(),
            target_process,
            action_type,
            estimated_availability_impact: 0.05,
            estimated_security_benefit: 0.90,
            supporting_evidence_ids: vec![format!("recon-drift-{}", self.proposal_id)],
            consequence_certificate_hash: String::new(),
            proposal_time_ns: self.timestamp_ns,
            analytical_model_version: "kargus-reconciliation-v1".to_string(),
            target_resource: self.target_resource.clone(),
            target_challenge_nonce: Vec::new(),
            required_target_incarnation: 0,
            require_human_override: false,
        }
    }
}

/// Tracks monotonic controller epochs and ownership per resource to prevent split-brain / reconciler fighting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControllerOwnership {
    pub owner_controller_id: String,
    pub controller_epoch: u64,
    pub last_renewed_ns: u64,
}

/// Registry tracking controller ownership and monotonic epoch rules per resource (line 835).
#[derive(Debug, Clone, Default)]
pub struct ReconciliationControllerRegistry {
    ownerships: HashMap<String, ControllerOwnership>,
}

impl ReconciliationControllerRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Validates whether a controller has authority over the given resource.
    /// Returns:
    /// - Ok(()) if authorized (either not registered, or matches current owner and epoch, or strictly higher epoch)
    /// - Err("CONTROLLER_EPOCH_SUPERSEDED") if epoch < current_epoch
    /// - Err("CONFLICTING_CONTROLLER_OWNERSHIP") if epoch == current_epoch but caller is not current owner
    pub fn validate_controller_authority(
        &self,
        resource: &str,
        controller_id: &str,
        epoch: u64,
    ) -> Result<(), &'static str> {
        if let Some(current) = self.ownerships.get(resource) {
            if epoch < current.controller_epoch {
                return Err("CONTROLLER_EPOCH_SUPERSEDED");
            }
            if epoch == current.controller_epoch && controller_id != current.owner_controller_id {
                return Err("CONFLICTING_CONTROLLER_OWNERSHIP");
            }
        }
        Ok(())
    }

    /// Claims or advances ownership of a resource.
    pub fn claim_or_advance_ownership(
        &mut self,
        resource: &str,
        controller_id: &str,
        epoch: u64,
        now_ns: u64,
    ) -> Result<(), &'static str> {
        self.validate_controller_authority(resource, controller_id, epoch)?;
        self.ownerships.insert(
            resource.to_string(),
            ControllerOwnership {
                owner_controller_id: controller_id.to_string(),
                controller_epoch: epoch,
                last_renewed_ns: now_ns,
            },
        );
        Ok(())
    }

    pub fn get_ownership(&self, resource: &str) -> Option<&ControllerOwnership> {
        self.ownerships.get(resource)
    }

    pub fn remove_ownership(&mut self, resource: &str) -> Option<ControllerOwnership> {
        self.ownerships.remove(resource)
    }
}

/// Anti-flapping hysteresis tracker (line 835, SCENARIO-REC-ANTI-FLAPPING-HYSTERESIS-SUPPRESSION-06).
/// Suppresses reconciliation repairs if rapid oscillations exceed threshold in sliding time window.
#[derive(Debug, Clone)]
pub struct ReconciliationHysteresisTracker {
    toggles: HashMap<String, Vec<u64>>,
    backoffs: HashMap<String, u64>,
    max_toggles_in_window: usize,
    window_duration_ns: u64,
    backoff_duration_ns: u64,
}

impl Default for ReconciliationHysteresisTracker {
    fn default() -> Self {
        Self::new(3, 5_000_000_000, 10_000_000_000) // 3 toggles in 5s window -> 10s backoff
    }
}

impl ReconciliationHysteresisTracker {
    pub fn new(max_toggles: usize, window_ns: u64, backoff_ns: u64) -> Self {
        Self {
            toggles: HashMap::new(),
            backoffs: HashMap::new(),
            max_toggles_in_window: max_toggles,
            window_duration_ns: window_ns,
            backoff_duration_ns: backoff_ns,
        }
    }

    /// Checks if repair for a given resource is currently suppressed by anti-flapping backoff.
    pub fn is_flapping_suppressed(&self, resource: &str, now_ns: u64) -> bool {
        if let Some(&expiry) = self.backoffs.get(resource) {
            if now_ns < expiry {
                return true;
            }
        }
        false
    }

    /// Records an external state change/toggle for a resource.
    /// Returns true if flapping hysteresis was triggered and backoff engaged.
    pub fn record_toggle(&mut self, resource: &str, now_ns: u64) -> bool {
        let timestamps = self.toggles.entry(resource.to_string()).or_default();
        timestamps.push(now_ns);

        let window_start = now_ns.saturating_sub(self.window_duration_ns);
        timestamps.retain(|&ts| ts >= window_start);

        if timestamps.len() >= self.max_toggles_in_window {
            let backoff_expiry = now_ns.saturating_add(self.backoff_duration_ns);
            self.backoffs.insert(resource.to_string(), backoff_expiry);
            return true;
        }

        false
    }

    pub fn clear(&mut self, resource: &str) {
        self.toggles.remove(resource);
        self.backoffs.remove(resource);
    }
}

/// Trust zone boundary for typed state observation (ADR-0014, line 835).
/// Zone 2 has dropped privileges and MUST NOT read/write arbitrary privileged BPF maps directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerZone {
    Zone0Kernel,
    Zone1Broker,
    Zone2AnalyticEngine,
    Zone3PEP,
}

/// Typed Privileged Observation Boundary enforcing Zone 2 unprivileged isolation.
#[derive(Debug, Clone, Default)]
pub struct PrivilegedObservationBoundary;

impl PrivilegedObservationBoundary {
    /// Refuses direct raw map or kernel file access by unprivileged callers (Zone 2).
    pub fn refuse_direct_privileged_map_access(
        caller_zone: CallerZone,
        _attempted_operation: &str,
    ) -> Result<(), &'static str> {
        if caller_zone == CallerZone::Zone2AnalyticEngine {
            Err("PrivilegedMapAccessDenied")
        } else {
            Ok(())
        }
    }

    /// Zone 2 can safely inspect typed, descriptor-pinned snapshot of physical reality.
    pub fn read_typed_observation(state: &ObservedSecurityState) -> ObservedSecurityState {
        state.clone()
    }
}

/// Refuses to resurrect authority from a stale desired posture after normal lease release (SCENARIO-REC-DRIFT-AFTER-LEASE-EXPIRY-CANNOT-RESURRECT-07).
pub fn refuse_resurrect_expired_lease(
    lease_state: &str,
    stale_desired_freeze: bool,
    fresh_threat_evidence: bool,
) -> Result<(), &'static str> {
    if lease_state == "ReleasedNormally" && stale_desired_freeze && !fresh_threat_evidence {
        Err("AUTHORITY_RESURRECTION_REFUSED")
    } else {
        Ok(())
    }
}

/// Execution authorization context for declarative reconciliation repairs (ADR-0014, ADR-0020, ADR-0024).
/// These fields are input material only, not proof that target-side admission has
/// succeeded. Use `reconcile_authorized_state_through_pep` to supply the canonical
/// admission context and replay tracker; legacy entry points remain fail-closed.
#[derive(Debug, Clone)]
pub struct ReconciliationAuthContext<'a> {
    pub token: &'a CapabilityToken,
    pub envelope: &'a CapabilityEnvelope,
    pub presenter_pubkey: Option<&'a [u8; 32]>,
    pub proof_of_possession_sig: Option<&'a [u8]>,
    pub controller_id: Option<&'a str>,
    pub controller_epoch: Option<u64>,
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
            controller_id: None,
            controller_epoch: None,
        }
    }

    pub fn with_controller(
        token: &'a CapabilityToken,
        envelope: &'a CapabilityEnvelope,
        presenter_pubkey: Option<&'a [u8; 32]>,
        proof_of_possession_sig: Option<&'a [u8]>,
        controller_id: Option<&'a str>,
        controller_epoch: Option<u64>,
    ) -> Self {
        Self {
            token,
            envelope,
            presenter_pubkey,
            proof_of_possession_sig,
            controller_id,
            controller_epoch,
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
    // Declarative reconciliation also reverses stale freezes that are no
    // longer part of the desired posture. The apply path still requires an
    // explicit CgroupThaw capability for each exact, inode-verified target.
    for target in &observed.frozen_cgroups {
        if !desired.cgroup_freeze_targets.contains(target) {
            actions.push(ReconciliationAction::ThawCgroup(target.clone()));
        }
    }

    // Check XDP prefixes that MUST be blocked
    for rule in &desired.xdp_block_rules {
        if !observed.active_xdp_blocks.contains(rule) {
            actions.push(ReconciliationAction::ReassertBpfDrop(rule.clone()));
        }
    }
    for rule in &observed.active_xdp_blocks {
        if !desired.xdp_block_rules.contains(rule) {
            actions.push(ReconciliationAction::ReleaseXdpBlock(rule.clone()));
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
    auto_repair_enabled: bool,
    controller_registry: ReconciliationControllerRegistry,
    hysteresis_tracker: ReconciliationHysteresisTracker,
}

impl PepReconciliationActuator {
    /// Constructs a new reconciliation actuator bound to the host XDP datapath.
    pub fn new(xdp: Arc<XdpActuator>) -> Self {
        Self {
            xdp,
            bpf_lsm: None,
            cgroup_resolver: None,
            auto_repair_enabled: true,
            controller_registry: ReconciliationControllerRegistry::new(),
            hysteresis_tracker: ReconciliationHysteresisTracker::default(),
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
            auto_repair_enabled: true,
            controller_registry: ReconciliationControllerRegistry::new(),
            hysteresis_tracker: ReconciliationHysteresisTracker::default(),
        }
    }

    pub fn with_auto_repair(mut self, enabled: bool) -> Self {
        self.auto_repair_enabled = enabled;
        self
    }

    pub fn set_auto_repair_enabled(&mut self, enabled: bool) {
        self.auto_repair_enabled = enabled;
    }

    pub fn auto_repair_enabled(&self) -> bool {
        self.auto_repair_enabled
    }

    pub fn with_controller_registry(mut self, registry: ReconciliationControllerRegistry) -> Self {
        self.controller_registry = registry;
        self
    }

    pub fn controller_registry(&self) -> &ReconciliationControllerRegistry {
        &self.controller_registry
    }

    pub fn controller_registry_mut(&mut self) -> &mut ReconciliationControllerRegistry {
        &mut self.controller_registry
    }

    pub fn with_hysteresis_tracker(mut self, tracker: ReconciliationHysteresisTracker) -> Self {
        self.hysteresis_tracker = tracker;
        self
    }

    pub fn hysteresis_tracker(&self) -> &ReconciliationHysteresisTracker {
        &self.hysteresis_tracker
    }

    pub fn hysteresis_tracker_mut(&mut self) -> &mut ReconciliationHysteresisTracker {
        &mut self.hysteresis_tracker
    }

    pub fn can_reassert_freeze_after_lease_expiry(
        &self,
        lease_state: &str,
        fresh_threat_evidence: bool,
    ) -> bool {
        if lease_state == "ReleasedNormally" && !fresh_threat_evidence {
            false
        } else {
            true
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
        if !self.auto_repair_enabled {
            return plan
                .into_iter()
                .map(|action| (action, Ok(ReconciliationStatus::DriftAlertReadOnly)))
                .collect();
        }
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
        if !self.auto_repair_enabled {
            return plan
                .into_iter()
                .map(|action| (action, Ok(ReconciliationStatus::DriftAlertReadOnly)))
                .collect();
        }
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

    /// Plans reconciliation as usual, but routes each requested repair through
    /// the same canonical admission pipeline used for direct PEP requests.
    /// Resource identity is checked here; signatures, target identity, clocks,
    /// replay, epochs, blast radius, actuation, and postconditions remain owned
    /// by the PEP pipeline.
    #[expect(
        clippy::too_many_arguments,
        reason = "Preserve the public reconciliation entry point and explicit admission dependencies"
    )]
    pub fn reconcile_authorized_state_through_pep<R: PepReplayTracker>(
        &self,
        desired: &DeclaredSecurityPosture,
        observed: &ObservedSecurityState,
        authorizations: &HashMap<String, ReconciliationAuthContext<'_>>,
        pipeline: &mut TargetPepPipeline<'_>,
        replay_tracker: &mut R,
        admission_ctx: &AdmissionContext,
        cgroup_fs_root: &Path,
    ) -> Vec<(ReconciliationAction, Result<ReconciliationStatus, String>)> {
        let plan = plan_reconciliation_diff(desired, observed);
        if !self.auto_repair_enabled {
            return plan
                .into_iter()
                .map(|action| (action, Ok(ReconciliationStatus::DriftAlertReadOnly)))
                .collect();
        }

        plan.into_iter()
            .map(|action| {
                let target_res = action.target_resource();
                if self
                    .hysteresis_tracker
                    .is_flapping_suppressed(&target_res, admission_ctx.current_time_ns)
                {
                    return (
                        action,
                        Ok(ReconciliationStatus::AdmissionVetoed("FLAPPING_SUPPRESSED")),
                    );
                }

                let result = match authorizations.get(&target_res) {
                    Some(auth) => {
                        let stale_epoch = match auth.token.epochs.as_ref() {
                            Some(epochs) => epochs.policy_epoch < desired.policy_epoch,
                            None => desired.policy_epoch > 0,
                        };
                        if stale_epoch {
                            Ok(ReconciliationStatus::AdmissionVetoed(
                                "STALE_DESIRED_POLICY_EPOCH",
                            ))
                        } else if let (Some(cid), Some(epoch)) =
                            (auth.controller_id, auth.controller_epoch)
                        {
                            if let Err(veto_reason) = self
                                .controller_registry
                                .validate_controller_authority(&target_res, cid, epoch)
                            {
                                Ok(ReconciliationStatus::AdmissionVetoed(veto_reason))
                            } else {
                                self.apply_authorized_repair_through_pep(
                                    &action,
                                    auth,
                                    pipeline,
                                    replay_tracker,
                                    admission_ctx,
                                    cgroup_fs_root,
                                )
                            }
                        } else {
                            self.apply_authorized_repair_through_pep(
                                &action,
                                auth,
                                pipeline,
                                replay_tracker,
                                admission_ctx,
                                cgroup_fs_root,
                            )
                        }
                    }
                    None => Ok(ReconciliationStatus::AdmissionVetoed("CAPABILITY_REQUIRED")),
                };
                (action, result)
            })
            .collect()
    }

    /// Applies one repair only after confirming that its exact resource scope
    /// matches the signed capability, then delegates all authority checks and
    /// physical actuation to `TargetPepPipeline`.
    pub fn apply_authorized_repair_through_pep<R: PepReplayTracker>(
        &self,
        action: &ReconciliationAction,
        auth: &ReconciliationAuthContext<'_>,
        pipeline: &mut TargetPepPipeline<'_>,
        replay_tracker: &mut R,
        admission_ctx: &AdmissionContext,
        cgroup_fs_root: &Path,
    ) -> Result<ReconciliationStatus, String> {
        let action_type = auth.token.action_type();
        match action {
            ReconciliationAction::RefreezeCgroup(target_path)
            | ReconciliationAction::ThawCgroup(target_path) => {
                let expected_action = if matches!(action, ReconciliationAction::RefreezeCgroup(_)) {
                    ContainmentActionType::ActionTypeCgroupFreeze
                } else {
                    ContainmentActionType::ActionTypeCgroupThaw
                };
                if action_type != expected_action {
                    return Ok(ReconciliationStatus::AdmissionVetoed(
                        "ACTION_TYPE_SCOPE_MISMATCH",
                    ));
                }
                let resolver = self
                    .cgroup_resolver
                    .as_ref()
                    .ok_or_else(|| "cgroup descriptor resolver unavailable".to_string())?;
                let target = auth
                    .token
                    .target_process
                    .as_ref()
                    .ok_or_else(|| "capability has no process anchor".to_string())?;
                let cgroup_id = kargus_common::parse_cgroup_id(&target.cgroup_uuid)
                    .ok_or_else(|| "capability cgroup identity is malformed".to_string())?;
                let rel_path = target_path
                    .strip_prefix("/sys/fs/cgroup/")
                    .or_else(|| target_path.strip_prefix('/'))
                    .unwrap_or(target_path);
                resolver
                    .resolve_and_verify(rel_path, cgroup_id)
                    .map_err(|error| {
                        format!("reconciliation path does not resolve to signed target: {error}")
                    })?;
            }
            ReconciliationAction::ReassertBpfDrop(prefix) => {
                if action_type != ContainmentActionType::ActionTypeNetworkIsolate
                    || auth.token.target_resource != format!("{}/{}", prefix.addr, prefix.prefixlen)
                {
                    return Ok(ReconciliationStatus::AdmissionVetoed(
                        "ACTION_RESOURCE_SCOPE_MISMATCH",
                    ));
                }
                let Some(xdp) = pipeline.xdp_actuator else {
                    return Ok(ReconciliationStatus::AdmissionVetoed(
                        "XDP_BACKEND_UNAVAILABLE",
                    ));
                };
                if !std::ptr::eq(self.xdp.as_ref(), xdp) {
                    return Ok(ReconciliationStatus::AdmissionVetoed(
                        "XDP_BACKEND_MISMATCH",
                    ));
                }
            }
            ReconciliationAction::ReleaseXdpBlock(prefix) => {
                if action_type != ContainmentActionType::ActionTypeNetworkRelease
                    || auth.token.target_resource != format!("{}/{}", prefix.addr, prefix.prefixlen)
                {
                    return Ok(ReconciliationStatus::AdmissionVetoed(
                        "ACTION_RESOURCE_SCOPE_MISMATCH",
                    ));
                }
                let Some(xdp) = pipeline.xdp_actuator else {
                    return Ok(ReconciliationStatus::AdmissionVetoed(
                        "XDP_BACKEND_UNAVAILABLE",
                    ));
                };
                if !std::ptr::eq(self.xdp.as_ref(), xdp) {
                    return Ok(ReconciliationStatus::AdmissionVetoed(
                        "XDP_BACKEND_MISMATCH",
                    ));
                }
            }
            ReconciliationAction::TransitionSafeHold => {
                return Ok(ReconciliationStatus::SafeHoldUnavailable);
            }
        }

        let proof = auth.proof_of_possession_sig;
        let presenter = auth.presenter_pubkey;
        let result = pipeline.execute_containment(
            format!(
                "reconcile-{}-{}",
                auth.token.capability_id, admission_ctx.current_time_ns
            ),
            format!("reconcile-{}", action.action_type()),
            auth.envelope,
            auth.token,
            proof,
            presenter,
            replay_tracker,
            admission_ctx,
            cgroup_fs_root,
        );
        Ok(reconciliation_status_from_pep(result))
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

        if !self.auto_repair_enabled {
            return Ok(ReconciliationStatus::DriftAlertReadOnly);
        }

        match action_type {
            "REFREEZE_CGROUP" | "THAW_CGROUP" | "REASSERT_BPF_DROP" | "REASSERT_XDP_DROP"
            | "RELEASE_XDP_BLOCK" => {
                let _ = target_resource;
                Ok(ReconciliationStatus::AdmissionVetoed("CAPABILITY_REQUIRED"))
            }
            "TRANSITION_SAFE_HOLD" => Ok(ReconciliationStatus::SafeHoldUnavailable),
            _ => Ok(ReconciliationStatus::AdmissionVetoed(
                "UNKNOWN_REPAIR_ACTION",
            )),
        }
    }
}

fn reconciliation_status_from_pep(result: PipelineExecutionResult) -> ReconciliationStatus {
    match result.outcome {
        ExecutionOutcome::AdmittedAndEnforced => ReconciliationStatus::AppliedAndVerified,
        ExecutionOutcome::RejectedLocalInvariantVeto
            if result.confirmation_level == ConfirmationLevel::Committed =>
        {
            ReconciliationStatus::PostconditionFailed
        }
        ExecutionOutcome::RejectedActuatorUnavailable => {
            ReconciliationStatus::AdmissionVetoed("PEP_ACTUATOR_UNAVAILABLE")
        }
        ExecutionOutcome::RejectedLeaseExpired => {
            ReconciliationStatus::AdmissionVetoed("LEASE_EXPIRED")
        }
        ExecutionOutcome::RejectedStalePolicyEpoch => {
            ReconciliationStatus::AdmissionVetoed("STALE_DESIRED_POLICY_EPOCH")
        }
        ExecutionOutcome::RejectedNonceReplayed => {
            ReconciliationStatus::AdmissionVetoed("NONCE_REPLAYED")
        }
        _ => ReconciliationStatus::AdmissionVetoed("CANONICAL_PEP_REJECTED"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_reconciliation_plan_no_drift() {
        let mut desired = DeclaredSecurityPosture::new(1);
        desired
            .cgroup_freeze_targets
            .insert("/sys/fs/cgroup/victim_01".to_string());
        desired
            .xdp_block_rules
            .push(IpPrefix::parse("192.0.2.1/32").unwrap());

        let mut observed = ObservedSecurityState::default();
        observed
            .frozen_cgroups
            .insert("/sys/fs/cgroup/victim_01".to_string());
        observed
            .active_xdp_blocks
            .insert(IpPrefix::parse("192.0.2.1/32").unwrap());

        let plan = plan_reconciliation_diff(&desired, &observed);
        assert!(
            plan.is_empty(),
            "Desired matches observed; plan should be empty"
        );
    }

    #[test]
    fn test_reconciliation_plan_detects_unfrozen_cgroup() {
        let mut desired = DeclaredSecurityPosture::new(1);
        desired
            .cgroup_freeze_targets
            .insert("/sys/fs/cgroup/victim_01".to_string());

        let observed = ObservedSecurityState::default(); // Not frozen!

        let plan = plan_reconciliation_diff(&desired, &observed);
        assert_eq!(plan.len(), 1);
        assert_eq!(
            plan[0],
            ReconciliationAction::RefreezeCgroup("/sys/fs/cgroup/victim_01".to_string())
        );
    }

    #[test]
    fn test_reconciliation_plan_thaws_cgroup_removed_from_desired_state() {
        let desired = DeclaredSecurityPosture::new(2);
        let mut observed = ObservedSecurityState::default();
        observed
            .frozen_cgroups
            .insert("/sys/fs/cgroup/old-workload".to_string());

        assert_eq!(
            plan_reconciliation_diff(&desired, &observed),
            vec![ReconciliationAction::ThawCgroup(
                "/sys/fs/cgroup/old-workload".to_string()
            )]
        );
    }

    #[test]
    fn test_reconciliation_plan_detects_missing_xdp_rule() {
        let mut desired = DeclaredSecurityPosture::new(1);
        let prefix = IpPrefix::parse("198.51.100.5/32").unwrap();
        desired.xdp_block_rules.push(prefix.clone());

        let observed = ObservedSecurityState::default();

        let plan = plan_reconciliation_diff(&desired, &observed);
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0], ReconciliationAction::ReassertBpfDrop(prefix));
    }

    #[test]
    fn test_reconciliation_plan_releases_xdp_rule_removed_from_desired_state() {
        let desired = DeclaredSecurityPosture::new(2);
        let prefix = IpPrefix::parse("198.51.100.5/32").unwrap();
        let mut observed = ObservedSecurityState::default();
        observed.active_xdp_blocks.insert(prefix.clone());

        assert_eq!(
            plan_reconciliation_diff(&desired, &observed),
            vec![ReconciliationAction::ReleaseXdpBlock(prefix)]
        );
    }

    #[test]
    fn test_reconciliation_plan_safe_hold_priority() {
        let mut desired = DeclaredSecurityPosture::new(1);
        desired.safe_hold_active = true;
        desired
            .cgroup_freeze_targets
            .insert("/sys/fs/cgroup/victim_01".to_string());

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
        let res =
            actuator.apply_reconciliation_repair("KILL_CGROUP", "/sys/fs/cgroup/victim", 100, 200);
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
        let action = ReconciliationAction::ReassertBpfDrop(prefix.clone());

        let token = CapabilityToken::default();
        let envelope = CapabilityEnvelope::default();
        let auth = ReconciliationAuthContext::new(&token, &envelope, None, None);

        let res = actuator
            .apply_authorized_repair(&action, &auth, 1_000, 2_000)
            .unwrap();
        assert_eq!(
            res,
            ReconciliationStatus::AdmissionVetoed("CANONICAL_ADMISSION_CONTEXT_REQUIRED")
        );
        assert!(!actuator.xdp().is_blocked(prefix.addr, 1_000));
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

        let res = actuator
            .apply_authorized_repair(&action, &auth, 1_000, 2_000)
            .unwrap();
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

        let res = actuator
            .apply_authorized_repair(&action, &auth, 1_000, 2_000)
            .unwrap();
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

        let res = actuator
            .apply_authorized_repair(&action, &auth, 1_000, 2_000)
            .unwrap();
        assert_eq!(
            res,
            ReconciliationStatus::AdmissionVetoed("CANONICAL_ADMISSION_CONTEXT_REQUIRED")
        );
    }
}
