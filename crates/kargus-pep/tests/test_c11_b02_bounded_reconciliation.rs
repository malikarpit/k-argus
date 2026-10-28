// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # test_c11_b02_bounded_reconciliation.rs
//! Integration and verification suite for Roadmap Milestone C11-B02:
//! "Make desired-state reconciliation capability-bounded."
//!
//! Conforms to:
//! - Roadmap Contract C11-B02:
//!   "Make desired-state reconciliation capability-bounded.
//!   Do not let a previous desired state authorize indefinite re-freeze,
//!   do not have Zone 2 read/write arbitrary privileged maps,
//!   and do not allow controllers to fight without ownership/epoch rules."
//! - ADR-0014, ADR-0017, ADR-0020, ADR-0023, ADR-0024, ADR-0026
//! - Invariants INV-AUTH-01, INV-AUTH-03, INV-AUTH-05, INV-AUTH-07, INV-ACT-10,
//!   INV-P11-01, INV-P11-02, P5.7-04, P5.7-06, SEC-PRIV-02, SEC-TOCTOU-04

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use ed25519_dalek::{Signer, SigningKey};
use kargus_auth::policy::{compute_consequence_certificate_hash, PolicyEngine, PolicyRuleSet};
use kargus_auth::CapabilityMinter;
use kargus_common::{ActionProposalObject, ContainmentActionType, ExecutionOutcome, ProcessAnchor};
use kargus_pep::actuator::xdp::{IpPrefix, XdpActuator, XdpAttachmentMode};
use kargus_pep::actuator::{
    plan_reconciliation_diff, refuse_resurrect_expired_lease, BpfLsmActuator, CallerZone,
    CorrectiveDriftProposal, DeclaredSecurityPosture, ObservedSecurityState,
    PepReconciliationActuator, PrivilegedObservationBoundary, ReconciliationAction,
    ReconciliationAuthContext, ReconciliationControllerRegistry, ReconciliationHysteresisTracker,
    ReconciliationStatus,
};
use kargus_pep::admission::AdmissionContext;
use kargus_pep::audit::AuditLogger;
use kargus_pep::conflict::ConflictDomainLockTable;
use kargus_pep::dedup::DeduplicationStore;
use kargus_pep::pipeline::TargetPepPipeline;
use kargus_pep::replay::SlidingBitmaskReplayTracker;
use serde_json::Value;

static TEST_COUNTER: AtomicU32 = AtomicU32::new(1);

fn unique_test_dir(prefix: &str) -> PathBuf {
    let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!("{}_{}_{}", prefix, std::process::id(), id));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).expect("Failed to create test dir");
    path
}

const TEST_BOOT_BYTES: [u8; 16] = [0x11; 16];
const TEST_BOOT_UUID: &str = "11111111-1111-1111-1111-111111111111";
const TEST_CGROUP_UUID: &str = "24576";

fn test_cgroup_bytes() -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&24_576u64.to_ne_bytes());
    bytes
}

fn setup_test_rig() -> (
    SigningKey,
    [u8; 32],
    SigningKey,
    [u8; 32],
    CapabilityMinter,
    SlidingBitmaskReplayTracker,
) {
    let auth_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let auth_pubkey = auth_key.verifying_key().to_bytes();

    let pres_key = SigningKey::from_bytes(&[0x77u8; 32]);
    let pres_pubkey = pres_key.verifying_key().to_bytes();

    let minter = CapabilityMinter::new(
        "auth-authority-primary".to_string(),
        &auth_key.to_bytes(),
        "key-auth-2026".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let tracker = SlidingBitmaskReplayTracker::new(1);
    (
        auth_key,
        auth_pubkey,
        pres_key,
        pres_pubkey,
        minter,
        tracker,
    )
}

fn sign_dpop(pres_key: &SigningKey, payload: &[u8], t_exec: u64) -> Vec<u8> {
    let mut msg = blake3::hash(payload).as_bytes().to_vec();
    msg.extend_from_slice(&t_exec.to_be_bytes());
    pres_key.sign(&msg).to_vec()
}

fn standard_context<'a>(auth_pubkey: &'a [u8; 32]) -> AdmissionContext<'a> {
    AdmissionContext {
        local_boot_uuid: TEST_BOOT_BYTES,
        local_cgroup_uuid: test_cgroup_bytes(),
        local_pidfd_birth_nsec: 1_000_000,
        local_host_pid: 42,
        local_mnt_ns_id: 4026531840,
        min_policy_epoch: 1,
        current_topology_epoch: 1,
        current_time_ns: 1_000_000_500,
        presenter_execution_time_ns: Some(1_000_000_500),
        current_wall_time_unix_ns: 1_000_000_500,
        key_lifecycle_time_unix_sec: 1,
        authority_public_key: auth_pubkey,
        key_ring: None,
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
    }
}

// =============================================================================
// Golden Matrix Fixture Verification
// =============================================================================

#[test]
fn test_golden_bounded_reconciliation_matrix_fixture_loads() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("contracts/fixtures/capability_bounded_reconciliation_matrix.json");

    assert!(path.exists(), "Matrix fixture must exist at: {:?}", path);

    let content = fs::read_to_string(&path).expect("Failed to read matrix fixture");
    let v: Value = serde_json::from_str(&content).expect("Invalid JSON in matrix fixture");

    assert_eq!(
        v["schema_version"], "kargus.bounded.reconciliation.v1",
        "Schema version mismatch"
    );
    assert_eq!(v["batch_id"], "C11-B02", "Batch ID mismatch");

    let scenarios = v["scenarios"]
        .as_array()
        .expect("Scenarios must be an array");
    assert_eq!(scenarios.len(), 10, "Expected 10 golden scenarios");

    let expected_ids = [
        "SCENARIO-REC-DECLARATIVE-DIFF-FRESH-PROPOSAL-01",
        "SCENARIO-REC-PREVIOUS-DESIRED-CANNOT-INDEFINITELY-REFREEZE-02",
        "SCENARIO-REC-ZONE2-PRIVILEGED-MAP-ACCESS-REFUSED-03",
        "SCENARIO-REC-CONTROLLER-EPOCH-SUPERSEDED-VETO-04",
        "SCENARIO-REC-OVERLAPPING-REPAIR-CONFLICT-VETO-05",
        "SCENARIO-REC-ANTI-FLAPPING-HYSTERESIS-SUPPRESSION-06",
        "SCENARIO-REC-DRIFT-AFTER-LEASE-EXPIRY-CANNOT-RESURRECT-07",
        "SCENARIO-REC-POLICY-REVOCATION-REJECTS-STALE-DESIRED-08",
        "SCENARIO-REC-AUTO-REPAIR-DISABLED-READONLY-ALERTS-09",
        "SCENARIO-REC-CONVERGED-STATE-ZERO-PROPOSALS-10",
    ];

    for (i, expected_id) in expected_ids.iter().enumerate() {
        assert_eq!(
            scenarios[i]["id"], *expected_id,
            "Scenario at index {} has mismatched ID",
            i
        );
    }
}

// =============================================================================
// SCENARIO 1: Declarative Diff & Fresh Proposal Required (No Ambient Authority)
// =============================================================================

#[test]
fn test_rec_01_declarative_diff_fresh_proposal() {
    let (_, auth_pubkey, pres_key, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let xdp =
        Arc::new(XdpActuator::with_options("lo", XdpAttachmentMode::GenericSkb, 1024).unwrap());
    let reconciler = PepReconciliationActuator::new(Arc::clone(&xdp));

    let prefix = IpPrefix::parse("198.51.100.77/32").unwrap();
    let mut desired = DeclaredSecurityPosture::new(1);
    desired.xdp_block_rules.push(prefix.clone());

    let observed = ObservedSecurityState::default();

    // 1. Plan diff detects drift
    let plan = plan_reconciliation_diff(&desired, &observed);
    assert_eq!(plan.len(), 1);
    assert_eq!(
        plan[0],
        ReconciliationAction::ReassertBpfDrop(prefix.clone())
    );

    // 2. Fresh CorrectiveDriftProposal must be generated
    let proposal = CorrectiveDriftProposal::from_action(
        "prop-recon-01",
        plan[0].clone(),
        "controller-alpha",
        1,
        1_000_000_000,
    );
    assert_eq!(proposal.target_resource, "198.51.100.77/32");
    assert_eq!(proposal.controller_id, "controller-alpha");
    assert_eq!(proposal.controller_epoch, 1);

    let target_anchor = Some(ProcessAnchor {
        host_boot_uuid: TEST_BOOT_UUID.to_string(),
        cgroup_uuid: TEST_CGROUP_UUID.to_string(),
        pidfd_birth_nsec: 1_000_000,
        host_pid: 42,
        mnt_ns_id: 4026531840,
    });

    // 3. Convert to ActionProposalObject and compute consequence certificate
    let mut proto_proposal = proposal.to_action_proposal(target_anchor);
    proto_proposal.consequence_certificate_hash =
        compute_consequence_certificate_hash(&proto_proposal);

    // 4. Minter signs capability token
    let now_ns = 1_000_000_500;
    let (token, envelope) = minter
        .mint_capability(
            &proto_proposal,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-0000000000c1",
            now_ns,
            10_000,
        )
        .expect("Minting succeeds");

    let dpop = sign_dpop(&pres_key, &envelope.payload, now_ns);
    let ctx = standard_context(&auth_pubkey);

    // Gate A: Target PEP admission gate admits the fresh proposal
    let admission_outcome = kargus_pep::evaluate_admission(
        &envelope,
        &token,
        Some(&dpop),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(
        admission_outcome,
        ExecutionOutcome::AdmittedAndEnforced,
        "Fresh proposal token must pass Target PEP admission"
    );

    let auth_context = ReconciliationAuthContext::with_controller(
        &token,
        &envelope,
        Some(&pres_pubkey),
        Some(&dpop),
        Some("controller-alpha"),
        Some(1),
    );

    let mut authorizations = HashMap::new();
    authorizations.insert(plan[0].target_resource(), auth_context);

    let conflict_table = ConflictDomainLockTable::new();
    let dedup_store = DeduplicationStore::new(1024);
    let mut audit_logger = AuditLogger::new("pep-test-node".to_string());
    let bpf_actuator = BpfLsmActuator::new();
    let mut pipeline = TargetPepPipeline::new(
        &conflict_table,
        &dedup_store,
        &mut audit_logger,
        &bpf_actuator,
    )
    .with_xdp_actuator(&xdp);

    let cgroup_root = unique_test_dir("kargus_c11_b02_rec01");

    // 5. Execute through PEP pipeline
    let mut recon_tracker = SlidingBitmaskReplayTracker::new(1);
    let results = reconciler.reconcile_authorized_state_through_pep(
        &desired,
        &observed,
        &authorizations,
        &mut pipeline,
        &mut recon_tracker,
        &ctx,
        &cgroup_root,
    );

    assert_eq!(results.len(), 1);
    if xdp.is_attached() {
        assert_eq!(
            results[0].1.as_ref().unwrap(),
            &ReconciliationStatus::AppliedAndVerified
        );
        assert!(xdp.is_blocked(prefix.addr, now_ns));
    } else {
        // Without verified kernel XDP attachment, target PEP pipeline fails closed with actuator unavailable
        assert_eq!(
            results[0].1.as_ref().unwrap(),
            &ReconciliationStatus::AdmissionVetoed("PEP_ACTUATOR_UNAVAILABLE")
        );
    }

    let _ = fs::remove_dir_all(&cgroup_root);
}

// =============================================================================
// SCENARIO 2: Previous Desired Cannot Indefinitely Re-freeze (Lease Expiry)
// =============================================================================

#[test]
fn test_rec_02_previous_desired_cannot_indefinitely_refreeze() {
    let (_, auth_pubkey, pres_key, pres_pubkey, minter, mut tracker) = setup_test_rig();

    let mut proposal = ActionProposalObject {
        proposal_id: "prop-expired-02".to_string(),
        target_process: Some(ProcessAnchor {
            host_boot_uuid: TEST_BOOT_UUID.to_string(),
            cgroup_uuid: TEST_CGROUP_UUID.to_string(),
            pidfd_birth_nsec: 1_000_000,
            host_pid: 42,
            mnt_ns_id: 4026531840,
        }),
        action_type: ContainmentActionType::ActionTypeNetworkIsolate as i32,
        estimated_availability_impact: 0.05,
        estimated_security_benefit: 0.90,
        supporting_evidence_ids: vec!["ev-c11-002".to_string()],
        consequence_certificate_hash: String::new(),
        proposal_time_ns: 1_000_000_000,
        analytical_model_version: "T1-v2.1.0".to_string(),
        target_resource: "198.51.100.99/32".to_string(),
        target_challenge_nonce: Vec::new(),
        required_target_incarnation: 0,
        require_human_override: false,
    };
    proposal.consequence_certificate_hash = compute_consequence_certificate_hash(&proposal);

    // Mint token with short 100ms lease
    let issue_time = 1_000_000_000;
    let lease_duration_ms = 100;
    let (token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-0000000000c2",
            issue_time,
            lease_duration_ms,
        )
        .expect("Minting succeeds");

    // Evaluation occurs 10 seconds later (well past 100ms lease + clock tolerance)
    let expired_eval_time = issue_time + 10_000_000_000;
    let mut ctx = standard_context(&auth_pubkey);
    ctx.current_time_ns = expired_eval_time;
    ctx.current_wall_time_unix_ns = expired_eval_time;
    ctx.presenter_execution_time_ns = Some(expired_eval_time);
    let dpop = sign_dpop(&pres_key, &envelope.payload, expired_eval_time);

    let outcome = kargus_pep::evaluate_admission(
        &envelope,
        &token,
        Some(&dpop),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );

    // Must fail closed with RejectedLeaseExpired
    assert_eq!(
        outcome,
        ExecutionOutcome::RejectedLeaseExpired,
        "Expired capability cannot authorize indefinite re-freeze"
    );
}

// =============================================================================
// SCENARIO 3: Zone 2 Privileged Map Access Refused (Observation Boundary)
// =============================================================================

#[test]
fn test_rec_03_zone2_privileged_map_access_refused() {
    // 1. Direct mutation attempt by Zone 2 is refused
    let res = PrivilegedObservationBoundary::refuse_direct_privileged_map_access(
        CallerZone::Zone2AnalyticEngine,
        "direct_bpf_map_write",
    );
    assert_eq!(res, Err("PrivilegedMapAccessDenied"));

    // 2. Zone 3 PEP access is permitted
    let res_pep = PrivilegedObservationBoundary::refuse_direct_privileged_map_access(
        CallerZone::Zone3PEP,
        "direct_bpf_map_write",
    );
    assert!(res_pep.is_ok());

    // 3. Zone 2 reading typed, descriptor-pinned snapshot is safe
    let mut state = ObservedSecurityState::default();
    state
        .frozen_cgroups
        .insert("/sys/fs/cgroup/kargus_safe".to_string());
    let typed_snapshot = PrivilegedObservationBoundary::read_typed_observation(&state);
    assert_eq!(typed_snapshot, state);
}

// =============================================================================
// SCENARIO 4: Monotonic Controller Epoch Rules (Superseded Epoch Veto)
// =============================================================================

#[test]
fn test_rec_04_controller_epoch_superseded_veto() {
    let mut registry = ReconciliationControllerRegistry::new();
    let resource = "cgroup:12345";

    // Controller B establishes ownership at epoch 2
    assert!(registry
        .claim_or_advance_ownership(resource, "controller-beta", 2, 1_000_000_000)
        .is_ok());

    // Controller A presenting stale epoch 1 is vetoed
    let auth_check = registry.validate_controller_authority(resource, "controller-alpha", 1);
    assert_eq!(auth_check, Err("CONTROLLER_EPOCH_SUPERSEDED"));

    // Wiring into PepReconciliationActuator
    let xdp =
        Arc::new(XdpActuator::with_options("lo", XdpAttachmentMode::GenericSkb, 1024).unwrap());
    let reconciler = PepReconciliationActuator::new(xdp).with_controller_registry(registry);

    let check = reconciler
        .controller_registry()
        .validate_controller_authority(resource, "controller-alpha", 1);
    assert_eq!(check, Err("CONTROLLER_EPOCH_SUPERSEDED"));
}

// =============================================================================
// SCENARIO 5: Overlapping Repair Conflict Veto (Ownership Dispute)
// =============================================================================

#[test]
fn test_rec_05_overlapping_repair_conflict_veto() {
    let mut registry = ReconciliationControllerRegistry::new();
    let resource = "cgroup:12345";

    // Controller Alpha registers ownership at epoch 1
    assert!(registry
        .claim_or_advance_ownership(resource, "controller-alpha", 1, 1_000_000_000)
        .is_ok());

    // Competing Controller Beta submits overlapping repair at epoch 1 without epoch bump
    let conflict_check = registry.validate_controller_authority(resource, "controller-beta", 1);
    assert_eq!(conflict_check, Err("CONFLICTING_CONTROLLER_OWNERSHIP"));

    // Controller Beta advancing to epoch 2 succeeds
    let advance_check =
        registry.claim_or_advance_ownership(resource, "controller-beta", 2, 2_000_000_000);
    assert!(advance_check.is_ok());
    assert_eq!(
        registry
            .get_ownership(resource)
            .unwrap()
            .owner_controller_id,
        "controller-beta"
    );
}

// =============================================================================
// SCENARIO 6: Anti-Flapping Hysteresis Suppression
// =============================================================================

#[test]
fn test_rec_06_anti_flapping_hysteresis_suppression() {
    // 3 toggles within 5s window -> 10s backoff
    let mut tracker = ReconciliationHysteresisTracker::new(3, 5_000_000_000, 10_000_000_000);
    let resource = "cgroup:12345";

    let t0 = 10_000_000_000u64;
    assert!(!tracker.record_toggle(resource, t0));
    assert!(!tracker.is_flapping_suppressed(resource, t0));

    let t1 = t0 + 250_000_000;
    assert!(!tracker.record_toggle(resource, t1));
    assert!(!tracker.is_flapping_suppressed(resource, t1));

    // Third toggle within window engages backoff
    let t2 = t1 + 250_000_000;
    assert!(tracker.record_toggle(resource, t2));
    assert!(tracker.is_flapping_suppressed(resource, t2));

    // During backoff (e.g. 5 seconds later), repairs remain suppressed
    let t_during = t2 + 5_000_000_000;
    assert!(tracker.is_flapping_suppressed(resource, t_during));

    // After backoff duration (10s past t2), suppression lifts
    let t_after = t2 + 10_000_000_001;
    assert!(!tracker.is_flapping_suppressed(resource, t_after));
}

// =============================================================================
// SCENARIO 7: Drift After Lease Expiry Cannot Resurrect Authority
// =============================================================================

#[test]
fn test_rec_07_drift_after_lease_expiry_cannot_resurrect() {
    let xdp =
        Arc::new(XdpActuator::with_options("lo", XdpAttachmentMode::GenericSkb, 1024).unwrap());
    let reconciler = PepReconciliationActuator::new(xdp);

    // 1. Lease released normally without fresh threat evidence
    let res = refuse_resurrect_expired_lease("ReleasedNormally", true, false);
    assert_eq!(res, Err("AUTHORITY_RESURRECTION_REFUSED"));

    // 2. Actuator helper refuses authority resurrection
    assert!(!reconciler.can_reassert_freeze_after_lease_expiry("ReleasedNormally", false));

    // 3. Fresh threat evidence authorizes new containment
    assert!(reconciler.can_reassert_freeze_after_lease_expiry("ReleasedNormally", true));
}

// =============================================================================
// SCENARIO 8: Policy Revocation Rejects Stale Desired Posture
// =============================================================================

#[test]
fn test_rec_08_policy_revocation_rejects_stale_desired() {
    let (auth_key, auth_pubkey, pres_key, pres_pubkey, _, mut tracker) = setup_test_rig();
    let xdp =
        Arc::new(XdpActuator::with_options("lo", XdpAttachmentMode::GenericSkb, 1024).unwrap());
    let reconciler = PepReconciliationActuator::new(Arc::clone(&xdp));

    let prefix = IpPrefix::parse("198.51.100.88/32").unwrap();
    // System min policy epoch advanced to 5
    let mut desired = DeclaredSecurityPosture::new(5);
    desired.xdp_block_rules.push(prefix.clone());

    let observed = ObservedSecurityState::default();

    // Proposal for XDP drop with valid process anchor
    let mut proposal = ActionProposalObject {
        proposal_id: "prop-stale-epoch-08".to_string(),
        target_process: Some(ProcessAnchor {
            host_boot_uuid: TEST_BOOT_UUID.to_string(),
            cgroup_uuid: TEST_CGROUP_UUID.to_string(),
            pidfd_birth_nsec: 1_000_000,
            host_pid: 42,
            mnt_ns_id: 4026531840,
        }),
        action_type: ContainmentActionType::ActionTypeNetworkIsolate as i32,
        estimated_availability_impact: 0.05,
        estimated_security_benefit: 0.90,
        supporting_evidence_ids: vec!["ev-c11-008".to_string()],
        consequence_certificate_hash: String::new(),
        proposal_time_ns: 1_000_000_000,
        analytical_model_version: "T1-v2.1.0".to_string(),
        target_resource: "198.51.100.88/32".to_string(),
        target_challenge_nonce: Vec::new(),
        required_target_incarnation: 0,
        require_human_override: false,
    };
    proposal.consequence_certificate_hash = compute_consequence_certificate_hash(&proposal);

    // Minter configured at policy epoch 4 (revoked by desired epoch 5)
    let rules = PolicyRuleSet {
        min_policy_epoch: 4,
        ..Default::default()
    };
    let minter = CapabilityMinter::new(
        "auth-authority-primary".to_string(),
        &auth_key.to_bytes(),
        "key-auth-2026".to_string(),
        PolicyEngine::new(rules),
    );

    let (token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-0000000000c8",
            1_000_000_500,
            10_000,
        )
        .expect("Minting succeeds");

    let now_ns = 1_000_000_500;
    let dpop = sign_dpop(&pres_key, &envelope.payload, now_ns);
    let mut ctx = standard_context(&auth_pubkey);
    ctx.min_policy_epoch = 5;

    let auth_context = ReconciliationAuthContext::with_controller(
        &token,
        &envelope,
        Some(&pres_pubkey),
        Some(&dpop),
        Some("controller-alpha"),
        Some(1),
    );

    let mut authorizations = HashMap::new();
    authorizations.insert(
        format!("{}/{}", prefix.addr, prefix.prefixlen),
        auth_context,
    );

    let conflict_table = ConflictDomainLockTable::new();
    let dedup_store = DeduplicationStore::new(1024);
    let mut audit_logger = AuditLogger::new("pep-test-node".to_string());
    let bpf_actuator = BpfLsmActuator::new();
    let mut pipeline = TargetPepPipeline::new(
        &conflict_table,
        &dedup_store,
        &mut audit_logger,
        &bpf_actuator,
    )
    .with_xdp_actuator(&xdp);

    let cgroup_root = unique_test_dir("kargus_c11_b02_rec08");

    let results = reconciler.reconcile_authorized_state_through_pep(
        &desired,
        &observed,
        &authorizations,
        &mut pipeline,
        &mut tracker,
        &ctx,
        &cgroup_root,
    );

    assert_eq!(results.len(), 1);
    assert_eq!(
        results[0].1.as_ref().unwrap(),
        &ReconciliationStatus::AdmissionVetoed("STALE_DESIRED_POLICY_EPOCH")
    );

    let _ = fs::remove_dir_all(&cgroup_root);
}

// =============================================================================
// SCENARIO 9: Auto-Repair Disabled Yields Read-Only Alerts
// =============================================================================

#[test]
fn test_rec_09_auto_repair_disabled_readonly_alerts() {
    let xdp =
        Arc::new(XdpActuator::with_options("lo", XdpAttachmentMode::GenericSkb, 1024).unwrap());
    let reconciler = PepReconciliationActuator::new(Arc::clone(&xdp)).with_auto_repair(false);
    assert!(!reconciler.auto_repair_enabled());

    let prefix = IpPrefix::parse("198.51.100.99/32").unwrap();
    let mut desired = DeclaredSecurityPosture::new(1);
    desired.xdp_block_rules.push(prefix.clone());

    let observed = ObservedSecurityState::default(); // Drift present!

    // In auto_repair_enabled = false mode, drift is reported as DriftAlertReadOnly
    let results = reconciler.reconcile_state(&desired, &observed, 1_000_000_000, 5_000_000_000);
    assert_eq!(results.len(), 1);
    assert_eq!(
        results[0].1.as_ref().unwrap(),
        &ReconciliationStatus::DriftAlertReadOnly
    );

    // Physical kernel actuators remain completely untouched
    assert!(!xdp.is_blocked(prefix.addr, 1_000_000_000));
}

// =============================================================================
// SCENARIO 10: Converged State Yields Zero Proposals and Zero Mutations
// =============================================================================

#[test]
fn test_rec_10_converged_state_zero_proposals() {
    let xdp =
        Arc::new(XdpActuator::with_options("lo", XdpAttachmentMode::GenericSkb, 1024).unwrap());
    let reconciler = PepReconciliationActuator::new(xdp);

    let prefix = IpPrefix::parse("198.51.100.100/32").unwrap();
    let mut desired = DeclaredSecurityPosture::new(1);
    desired.xdp_block_rules.push(prefix.clone());
    desired
        .cgroup_freeze_targets
        .insert("/sys/fs/cgroup/workload_alpha".to_string());

    let mut observed = ObservedSecurityState::default();
    observed.active_xdp_blocks.insert(prefix);
    observed
        .frozen_cgroups
        .insert("/sys/fs/cgroup/workload_alpha".to_string());

    // Physical reality perfectly matches desired safe posture
    let plan = plan_reconciliation_diff(&desired, &observed);
    assert!(
        plan.is_empty(),
        "Converged state must yield 0 repair actions"
    );

    let results = reconciler.reconcile_state(&desired, &observed, 1_000_000_000, 5_000_000_000);
    assert!(
        results.is_empty(),
        "Converged state must execute 0 mutations"
    );
}
