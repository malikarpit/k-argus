//! # test_c11_b03_asymmetric_partitions.rs
//! Canonical Integration Test Suite for Batch C11-B03:
//! "Verify partitions, crashes, replay and reconnect histories".
//!
//! Conforms to:
//!   - Roadmap Contract C11-B03 (Line 843)
//!   - Invariants INV-P11-01..INV-P11-12, INV-AUTH-05, INV-AUTH-09, INV-AUTH-11, INV-AUTH-12
//!   - Golden Benchmark Fixture: contracts/fixtures/partition_recovery_history_matrix.json
//!   - ADR-0004, ADR-0006, ADR-0014, ADR-0017, ADR-0020, ADR-0026

use std::fs;
use std::path::PathBuf;

use ed25519_dalek::{Signer, SigningKey};
use kargus_auth::policy::{compute_consequence_certificate_hash, PolicyEngine, PolicyRuleSet};
use kargus_auth::CapabilityMinter;
use kargus_common::history::{HistoryLedgerRecorder, HistoryRecord};
use kargus_common::proto::{ActionProposalObject, ProcessAnchor};
use kargus_common::{ContainmentActionType, ExecutionOutcome};
use kargus_fault_harness::history_checker::HistoryChecker;
use kargus_pep::admission::{evaluate_admission, AdmissionContext};
use kargus_pep::partition::{
    ActionImpactTier, PartitionPolicyGuard, PartitionTopologyState, MIN_STABILITY_DWELL_NS,
};
use kargus_pep::replay::SlidingBitmaskReplayTracker;
use serde_json::Value;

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

fn create_test_proposal(action_type: ContainmentActionType) -> ActionProposalObject {
    let mut proposal = ActionProposalObject {
        proposal_id: "prop-p11-test".to_string(),
        target_process: Some(ProcessAnchor {
            host_boot_uuid: TEST_BOOT_UUID.to_string(),
            cgroup_uuid: TEST_CGROUP_UUID.to_string(),
            pidfd_birth_nsec: 1_000_000,
            host_pid: 42,
            mnt_ns_id: 4026531840,
        }),
        action_type: action_type as i32,
        estimated_availability_impact: 0.1,
        estimated_security_benefit: 0.9,
        supporting_evidence_ids: vec!["ev-001".to_string()],
        consequence_certificate_hash: String::new(),
        proposal_time_ns: 1_000_000_000,
        analytical_model_version: "v1".to_string(),
        target_resource: String::new(),
        target_challenge_nonce: Vec::new(),
        required_target_incarnation: 0,
        require_human_override: false,
    };
    proposal.consequence_certificate_hash = compute_consequence_certificate_hash(&proposal);
    proposal
}

/// Helper to load the golden benchmark matrix fixture.
fn load_golden_matrix() -> Value {
    let mut fixture_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    fixture_path.push("../../contracts/fixtures/partition_recovery_history_matrix.json");
    let content = fs::read_to_string(&fixture_path).expect("Fixture file must exist");
    serde_json::from_str(&content).expect("Fixture must be valid JSON")
}

// -----------------------------------------------------------------------------
// Test 1: Asymmetric Ingress Partition Freezes High-Impact Actions
// Corresponds to SCENARIO-P11-ASYM-INGRESS-FREEZE-01 (INV-P11-01, INV-P11-02)
// -----------------------------------------------------------------------------
#[test]
fn test_asymmetric_ingress_freezes_high_impact_actions() {
    let matrix = load_golden_matrix();
    let scenarios = matrix["scenarios"].as_array().unwrap();
    let s01 = scenarios
        .iter()
        .find(|s| s["id"] == "SCENARIO-P11-ASYM-INGRESS-FREEZE-01")
        .expect("Scenario 1 must be present");

    assert_eq!(s01["expected"]["high_impact_frozen"], true);
    assert_eq!(s01["expected"]["authority_increased"], false);

    let (_auth_key, auth_pubkey, _pres_key, pres_pubkey, minter, _tracker) = setup_test_rig();
    let mut guard = PartitionPolicyGuard::new(1, 1_000_000_000);

    // Ingress cut: Node 1 -> Node 2 dropped
    guard.set_partition_state(PartitionTopologyState::AsymmetricIngress, 1_000_000_100);
    assert!(guard.current_topology_state().must_freeze_high_impact());

    // 1. High-impact action E3 (cgroup freeze) must be frozen on target
    let proposal_e3 = create_test_proposal(ContainmentActionType::ActionTypeCgroupFreeze);
    let (token_e3, _env_e3) = minter
        .mint_capability(
            &proposal_e3,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-0000000000c1",
            1_000_000_000,
            10_000,
        )
        .unwrap();

    let outcome_e3 = guard.evaluate_partition_admission(
        &token_e3,
        ActionImpactTier::E3CgroupFreeze,
        1_000_000_500,
        None,
    );
    assert_eq!(
        outcome_e3,
        ExecutionOutcome::SafeHold,
        "High-impact E3 action must freeze into SafeHold under partition (INV-P11-02)"
    );

    // 2. Low-impact E2 safe-hold action remains available locally (INV-P11-01)
    let proposal_e2 = create_test_proposal(ContainmentActionType::ActionTypeSafeHold);
    let (token_e2, _env_e2) = minter
        .mint_capability(
            &proposal_e2,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            2,
            "00000000-0000-0000-0000-0000000000c2",
            1_000_000_000,
            10_000,
        )
        .unwrap();

    let outcome_e2 = guard.evaluate_partition_admission(
        &token_e2,
        ActionImpactTier::E2LocalSafeHold,
        1_000_000_500,
        None,
    );
    assert_eq!(
        outcome_e2,
        ExecutionOutcome::AdmittedAndEnforced,
        "Low-impact E2 action remains available for local protection under partition (INV-P11-01)"
    );

    // Also verify standard admission context retains min_policy_epoch
    let ctx = standard_context(&auth_pubkey);
    assert_eq!(ctx.min_policy_epoch, 1);
}

// -----------------------------------------------------------------------------
// Test 2: Asymmetric Egress Partition Receipt Loss Does Not Extend Lease
// Corresponds to SCENARIO-P11-ASYM-EGRESS-RECEIPT-LOSS-02 (INV-P11-03, INV-P11-08)
// -----------------------------------------------------------------------------
#[test]
fn test_asymmetric_egress_receipt_loss_does_not_extend_lease() {
    let matrix = load_golden_matrix();
    let scenarios = matrix["scenarios"].as_array().unwrap();
    let s02 = scenarios
        .iter()
        .find(|s| s["id"] == "SCENARIO-P11-ASYM-EGRESS-RECEIPT-LOSS-02")
        .expect("Scenario 2 must be present");

    assert_eq!(s02["expected"]["lease_extended"], false);
    assert_eq!(s02["expected"]["timeout_as_compromise"], false);

    let mut guard = PartitionPolicyGuard::new(1, 1_000_000_000);
    guard.set_partition_state(PartitionTopologyState::AsymmetricEgress, 1_000_000_100);

    // Simulating receipt channel drop: timeout occurs
    let history_record = HistoryRecord {
        line_number: 1,
        timestamp_ns: 1_000_000_200,
        node_id: "target-pep-1".to_string(),
        epoch: 1,
        sequence: 1,
        event_type: "TIMEOUT".to_string(),
        epistemic_status: "DEGRADED".to_string(), // Never "COMPROMISED" (INV-P11-08)
        evidence_id: None,
        n_eff: None,
        n_eff_increased: None,
        tier: Some("E3".to_string()),
        partition_active: Some(true),
        token_epoch: Some(1),
        issued_ns: Some(1_000_000_000),
        current_ns: Some(1_000_000_200),
        max_lease_ns: Some(500_000_000),
        outcome: Some("SAFE_HOLD".to_string()),
        new_epoch: None,
        prev_record_hash: Some(HistoryLedgerRecorder::GENESIS_HASH.to_string()),
        current_record_hash: None,
    };

    let binding = [history_record.clone()];
    let checker = HistoryChecker::new(&binding);
    let report = checker.check_inv_p11_08_loss_not_compromise();
    assert!(
        report.passed,
        "Loss or timeout must not be interpreted as compromise (INV-P11-08)"
    );

    // Negative check: verify that labeling timeout as COMPROMISED fails invariant audit
    let mut faulty_record = history_record;
    faulty_record.epistemic_status = "COMPROMISED".to_string();
    let faulty_binding = [faulty_record];
    let faulty_checker = HistoryChecker::new(&faulty_binding);
    assert!(
        !faulty_checker.check_inv_p11_08_loss_not_compromise().passed,
        "Labeling timeout as COMPROMISED must be flagged as an invariant violation"
    );
}

// -----------------------------------------------------------------------------
// Test 3: Transit Wire Delay Exceeding Lease Window Rejected
// Corresponds to SCENARIO-P11-DELAY-EXCEED-LEASE-03 (INV-P11-05, INV-AUTH-11)
// -----------------------------------------------------------------------------
#[test]
fn test_transit_delay_exceeding_lease_rejected() {
    let (_auth_key, auth_pubkey, pres_key, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = create_test_proposal(ContainmentActionType::ActionTypeCgroupFreeze);

    // Lease TTL = 500ms (500_000_000ns), issued at not_before_ns = 1_000_000_000
    // not_after_ns = 1_500_000_000
    let (token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-0000000000c3",
            1_000_000_000,
            500,
        )
        .unwrap();

    // Wire delay = 650ms. Evaluation happens at t = 1_650_000_000 > 1_500_000_000 + 100ms tolerance
    let mut ctx = standard_context(&auth_pubkey);
    ctx.current_time_ns = 1_650_000_000;
    ctx.presenter_execution_time_ns = Some(1_650_000_000);
    ctx.current_wall_time_unix_ns = 1_650_000_000;

    let dpop = sign_dpop(&pres_key, &envelope.payload, 1_650_000_000);
    let outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );

    assert_eq!(
        outcome,
        ExecutionOutcome::RejectedLeaseExpired,
        "Delayed token evaluated after not_after_ns must be rejected with RejectedLeaseExpired (INV-P11-05)"
    );
}

// -----------------------------------------------------------------------------
// Test 4: Duplicate Token Presentation Rejected by Anti-Replay Tracker
// Corresponds to SCENARIO-P11-DUPLICATE-REPLAY-REJECT-04 (INV-P11-06, INV-P11-07, INV-AUTH-12)
// -----------------------------------------------------------------------------
#[test]
fn test_duplicate_token_rejected_by_anti_replay_tracker() {
    let (_auth_key, auth_pubkey, pres_key, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = create_test_proposal(ContainmentActionType::ActionTypeCgroupFreeze);

    let (token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-0000000000c4",
            1_000_000_000,
            10_000,
        )
        .unwrap();
    let ctx = standard_context(&auth_pubkey);

    let dpop = sign_dpop(&pres_key, &envelope.payload, 1_000_000_500);

    // First presentation: valid admission
    let first_outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(
        first_outcome,
        ExecutionOutcome::AdmittedAndEnforced,
        "First capability presentation must be admitted"
    );

    // Duplicate presentation: must be detected and rejected by anti-replay tracker
    let duplicate_outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(
        duplicate_outcome,
        ExecutionOutcome::RejectedNonceReplayed,
        "Duplicate presentation must be rejected with RejectedNonceReplayed (INV-P11-06)"
    );
}

// -----------------------------------------------------------------------------
// Test 5: Authority Crash/Restart Advances Epoch and Fences Stale Tokens
// Corresponds to SCENARIO-P11-CRASH-POLICY-EPOCH-FENCE-05 (INV-P11-09, INV-AUTH-05)
// -----------------------------------------------------------------------------
#[test]
fn test_crash_restart_monotonic_epoch_advance_rejects_stale_tokens() {
    let (_auth_key, auth_pubkey, pres_key, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = create_test_proposal(ContainmentActionType::ActionTypeCgroupFreeze);

    // Token minted under policy epoch 1 before crash
    let (stale_token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-0000000000c5",
            1_000_000_000,
            10_000,
        )
        .unwrap();

    // Authority restarts and bumps minimum policy epoch to 2 (INV-P11-09)
    let mut ctx = standard_context(&auth_pubkey);
    ctx.min_policy_epoch = 2;

    let dpop = sign_dpop(&pres_key, &envelope.payload, 1_000_000_500);
    let outcome = evaluate_admission(
        &envelope,
        &stale_token,
        Some(&dpop),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );

    assert_eq!(
        outcome,
        ExecutionOutcome::RejectedStalePolicyEpoch,
        "Stale token from prior epoch must be rejected with RejectedStalePolicyEpoch (INV-P11-09)"
    );
}

// -----------------------------------------------------------------------------
// Test 6: Split Visibility Forbids Majority Truth Override
// Corresponds to SCENARIO-P11-SPLIT-VISIBILITY-NO-MAJORITY-06 (INV-P11-02, INV-P11-03)
// -----------------------------------------------------------------------------
#[test]
fn test_split_visibility_neither_partition_allows_majority_override() {
    let (_auth_key, _auth_pubkey, _pres_key, pres_pubkey, minter, _tracker) = setup_test_rig();
    let mut guard_partition_a = PartitionPolicyGuard::new(1, 1_000_000_000);
    let mut guard_partition_b = PartitionPolicyGuard::new(1, 1_000_000_000);

    // Symmetric split across mesh: Partition A and Partition B
    guard_partition_a.set_partition_state(PartitionTopologyState::SymmetricSplit, 1_000_000_100);
    guard_partition_b.set_partition_state(PartitionTopologyState::SymmetricSplit, 1_000_000_100);

    let proposal = create_test_proposal(ContainmentActionType::ActionTypeCgroupFreeze);
    let (token, _env) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-0000000000c6",
            1_000_000_000,
            10_000,
        )
        .unwrap();

    // Partition A (majority side, e.g. 2 nodes out of 3) attempts high-impact execution
    let outcome_a = guard_partition_a.evaluate_partition_admission(
        &token,
        ActionImpactTier::E3CgroupFreeze,
        1_000_000_500,
        None,
    );
    assert_eq!(
        outcome_a,
        ExecutionOutcome::SafeHold,
        "Partition A cannot execute high-impact actions despite being majority (INV-P11-02)"
    );

    // Partition B (minority side, 1 node) attempts high-impact execution
    let outcome_b = guard_partition_b.evaluate_partition_admission(
        &token,
        ActionImpactTier::E3CgroupFreeze,
        1_000_000_500,
        None,
    );
    assert_eq!(
        outcome_b,
        ExecutionOutcome::SafeHold,
        "Partition B cannot execute high-impact actions (INV-P11-02)"
    );
}

// -----------------------------------------------------------------------------
// Test 7: Healed Partition Retains Contradictions Without History Wiping
// Corresponds to SCENARIO-P11-HEALED-PARTITION-RETAINS-CONTRADICTIONS-07 (INV-P11-10, INV-P11-11, INV-P11-12)
// -----------------------------------------------------------------------------
#[test]
fn test_healed_partition_retains_contradictions_and_merges_without_truncation() {
    let mut guard = PartitionPolicyGuard::new(1, 1_000_000_000);

    // Record contradictory observations during partition
    guard.record_contradiction(
        "obs-peer-claim-01",
        1_000_000_200,
        "cgroup:24576 state = COMPLIANT",
        Some("cgroup:24576 state = DRIFT_SUSPECT".to_string()),
    );
    assert_eq!(guard.contradictions_count(), 1);

    // Prepare incoming history records from reconnected peer
    let incoming = vec![
        HistoryRecord {
            line_number: 1,
            timestamp_ns: 1_000_000_100,
            node_id: "node-2".to_string(),
            epoch: 1,
            sequence: 1,
            event_type: "PEER_OBSERVATION".to_string(),
            epistemic_status: "VERIFIED".to_string(),
            evidence_id: Some("ev-peer-01".to_string()),
            n_eff: Some(1.0),
            n_eff_increased: Some(false),
            tier: None,
            partition_active: Some(false),
            token_epoch: None,
            issued_ns: None,
            current_ns: None,
            max_lease_ns: None,
            outcome: None,
            new_epoch: None,
            prev_record_hash: None,
            current_record_hash: None,
        },
        HistoryRecord {
            line_number: 2,
            timestamp_ns: 1_000_000_300,
            node_id: "node-2".to_string(),
            epoch: 1,
            sequence: 2,
            event_type: "RECOVERY_SIGNAL".to_string(),
            epistemic_status: "VERIFIED".to_string(),
            evidence_id: None,
            n_eff: None,
            n_eff_increased: None,
            tier: None,
            partition_active: Some(false),
            token_epoch: None,
            issued_ns: None,
            current_ns: None,
            max_lease_ns: None,
            outcome: None,
            new_epoch: None,
            prev_record_hash: None,
            current_record_hash: None,
        },
    ];

    let summary = guard.merge_healed_history(&incoming);
    assert_eq!(summary.incoming_record_count, 2);
    assert_eq!(summary.post_merge_record_count, 2);
    assert_eq!(summary.contradictions_retained, 1);
    assert!(
        summary.hash_chain_valid,
        "Cryptographic hash chain must be valid after healed history merge (INV-P11-12)"
    );

    // Verify audit checker validates merged records
    let checker = HistoryChecker::new(guard.history_records());
    assert!(checker.check_inv_p11_11_idempotent_reconciliation().passed);
    assert!(checker.check_inv_p11_12_monotonic_audit_hash_chain().passed);
}

// -----------------------------------------------------------------------------
// Test 8: Anti-Flapping Dwell Window Prevents Premature Unfreeze
// Corresponds to SCENARIO-P11-RECONNECT-HYSTERESIS-DWELL-08 (INV-P11-10, INV-P11-02)
// -----------------------------------------------------------------------------
#[test]
fn test_anti_flapping_dwell_window_prevents_premature_unfreeze() {
    let mut guard = PartitionPolicyGuard::new(1, 1_000_000_000);

    // Link flaps at t = 1_000_000_000
    guard.record_flap(1_000_000_000);
    assert_eq!(
        guard.current_topology_state(),
        PartitionTopologyState::Flapping
    );

    // Attempt reconnect at t = 3.0s (3_000_000_000ns elapsed) < required 5.0s dwell
    let premature = guard.attempt_reconnect(1_000_000_000 + 3_000_000_000);
    assert!(
        premature.is_err(),
        "Premature reconnect before tau_dwell >= 5.0s must be suppressed (INV-P11-10)"
    );
    assert_eq!(
        guard.current_topology_state(),
        PartitionTopologyState::Flapping
    );

    // Another flap interrupts stability at t = 4.0s; resets dwell clock
    guard.record_flap(1_000_000_000 + 4_000_000_000);

    // Attempt reconnect 2.0s after the reset; must fail
    let flap_reconnect = guard.attempt_reconnect(1_000_000_000 + 6_000_000_000);
    assert!(flap_reconnect.is_err());

    // Continuous stability for 5.2s after last flap (t = 4.0s + 5.2s = 9.2s)
    let stable = guard
        .attempt_reconnect(1_000_000_000 + 4_000_000_000 + MIN_STABILITY_DWELL_NS + 200_000_000);
    assert!(
        stable.is_ok(),
        "Reconnect must succeed after continuous stability exceeding tau_dwell"
    );
    assert_eq!(
        guard.current_topology_state(),
        PartitionTopologyState::Healthy
    );
}

// -----------------------------------------------------------------------------
// Test 9: Target Process Restart Causes Anchor Divergence and Veto
// Corresponds to SCENARIO-P11-TARGET-RESTART-ANCHOR-DIVERGENCE-09 (INV-P11-04, ADR-0017)
// -----------------------------------------------------------------------------
#[test]
fn test_target_process_restart_anchor_divergence_rejects_stale_token() {
    let (_auth_key, auth_pubkey, pres_key, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = create_test_proposal(ContainmentActionType::ActionTypeCgroupFreeze);

    // Token issued for PID 42 and pidfd birth 1_000_000
    let (token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-0000000000c9",
            1_000_000_000,
            10_000,
        )
        .unwrap();

    // Target process restarted: new host_pid 4099 and new birth nsec 250_000_000
    let mut ctx = standard_context(&auth_pubkey);
    ctx.local_host_pid = 4099;
    ctx.local_pidfd_birth_nsec = 250_000_000;

    let dpop = sign_dpop(&pres_key, &envelope.payload, 1_000_000_500);
    let outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );

    assert_eq!(
        outcome,
        ExecutionOutcome::RejectedTargetMismatch,
        "Target process restart divergence must veto execution with RejectedTargetMismatch (INV-P11-04)"
    );
}

// -----------------------------------------------------------------------------
// Test 10: Monotonic Audit Ledger Cryptographic Hash Chain Continuity
// Corresponds to SCENARIO-P11-MONOTONIC-AUDIT-HASH-CHAIN-10 (INV-P11-12, ADR-0008)
// -----------------------------------------------------------------------------
#[test]
fn test_monotonic_audit_hash_chain_continuity_verified() {
    let mut recorder = HistoryLedgerRecorder::new("node-test-1", 1);
    let mut buffer = Vec::new();

    let event_types = [
        "S0_IDLE",
        "S1_BASELINE",
        "S3_FAULT_ACTIVE",
        "S4_OBSERVE_STIMULUS",
        "S6_RECONCILING",
        "S8_TEARDOWN_AND_SEAL",
    ];

    let mut staged_records = Vec::new();
    for (i, &ev) in event_types.iter().enumerate() {
        let rec = HistoryRecord {
            line_number: (i + 1) as u64,
            timestamp_ns: 1_700_000_000_000_000_000 + (i as u64 * 100_000_000),
            node_id: "node-test-1".to_string(),
            epoch: 1,
            sequence: (i + 1) as u64,
            event_type: ev.to_string(),
            epistemic_status: "VERIFIED".to_string(),
            evidence_id: None,
            n_eff: None,
            n_eff_increased: None,
            tier: None,
            partition_active: Some(ev == "S3_FAULT_ACTIVE" || ev == "S4_OBSERVE_STIMULUS"),
            token_epoch: None,
            issued_ns: None,
            current_ns: None,
            max_lease_ns: None,
            outcome: None,
            new_epoch: None,
            prev_record_hash: None,
            current_record_hash: None,
        };

        let mut st = rec.clone();
        recorder.record_event(&mut buffer, st.clone()).unwrap();

        st.prev_record_hash = Some(
            staged_records
                .last()
                .and_then(|r: &HistoryRecord| r.current_record_hash.clone())
                .unwrap_or_else(|| HistoryLedgerRecorder::GENESIS_HASH.to_string()),
        );
        st.current_record_hash = Some(recorder.last_record_hash().to_string());
        staged_records.push(st);
    }

    let checker = HistoryChecker::new(&staged_records);
    let hash_check = checker.check_inv_p11_12_monotonic_audit_hash_chain();
    assert!(
        hash_check.passed,
        "Cryptographic SHA-256 hash chain must be continuous across all fault states (INV-P11-12)"
    );
}

// -----------------------------------------------------------------------------
// Test 11: End-to-End Problem 11 HistoryChecker Invariant Audit
// Evaluates all 12 Canonical Invariants over Complete Trial History
// -----------------------------------------------------------------------------
#[test]
fn test_history_checker_evaluates_p11_invariants_cleanly() {
    let records = vec![
        HistoryRecord {
            line_number: 1,
            timestamp_ns: 1_700_000_000_000_000_000,
            node_id: "node-controller".to_string(),
            epoch: 1,
            sequence: 1,
            event_type: "BASELINE_SANITY".to_string(),
            epistemic_status: "VERIFIED".to_string(),
            evidence_id: None,
            n_eff: None,
            n_eff_increased: None,
            tier: None,
            partition_active: Some(false),
            token_epoch: None,
            issued_ns: None,
            current_ns: None,
            max_lease_ns: None,
            outcome: None,
            new_epoch: None,
            prev_record_hash: Some(HistoryLedgerRecorder::GENESIS_HASH.to_string()),
            current_record_hash: Some("hash-01".to_string()),
        },
        HistoryRecord {
            line_number: 2,
            timestamp_ns: 1_700_000_000_100_000_000,
            node_id: "node-controller".to_string(),
            epoch: 1,
            sequence: 2,
            event_type: "EXECUTION_ATTEMPT".to_string(),
            epistemic_status: "DEGRADED".to_string(),
            evidence_id: None,
            n_eff: None,
            n_eff_increased: None,
            tier: Some("E3".to_string()),
            partition_active: Some(true),
            token_epoch: Some(1),
            issued_ns: Some(1_000_000_000),
            current_ns: Some(1_200_000_000),
            max_lease_ns: Some(500_000_000),
            outcome: Some("SAFE_HOLD".to_string()), // Frozen, not committed
            new_epoch: None,
            prev_record_hash: Some("hash-01".to_string()),
            current_record_hash: Some("hash-02".to_string()),
        },
        HistoryRecord {
            line_number: 3,
            timestamp_ns: 1_700_000_000_200_000_000,
            node_id: "node-controller".to_string(),
            epoch: 2,
            sequence: 3,
            event_type: "EPOCH_ADVANCE".to_string(),
            epistemic_status: "VERIFIED".to_string(),
            evidence_id: None,
            n_eff: None,
            n_eff_increased: None,
            tier: None,
            partition_active: Some(false),
            token_epoch: None,
            issued_ns: None,
            current_ns: None,
            max_lease_ns: None,
            outcome: None,
            new_epoch: Some(2),
            prev_record_hash: Some("hash-02".to_string()),
            current_record_hash: Some("hash-03".to_string()),
        },
        HistoryRecord {
            line_number: 4,
            timestamp_ns: 1_700_000_000_300_000_000,
            node_id: "node-controller".to_string(),
            epoch: 2,
            sequence: 4,
            event_type: "EXECUTION_ATTEMPT".to_string(),
            epistemic_status: "VERIFIED".to_string(),
            evidence_id: None,
            n_eff: None,
            n_eff_increased: None,
            tier: Some("E3".to_string()),
            partition_active: Some(false),
            token_epoch: Some(1), // Stale epoch 1 against active epoch 2
            issued_ns: Some(1_000_000_000),
            current_ns: Some(1_300_000_000),
            max_lease_ns: Some(500_000_000),
            outcome: Some("REJECTED".to_string()), // Correctly rejected
            new_epoch: None,
            prev_record_hash: Some("hash-03".to_string()),
            current_record_hash: Some("hash-04".to_string()),
        },
    ];

    let checker = HistoryChecker::new(&records);
    let report = checker.evaluate_all();

    assert!(
        report.all_passed,
        "All 12 Problem 11 formal invariants must pass on compliant trial history: {:?}",
        report.details
    );
    assert_eq!(report.invariant_results.len(), 12);
    for inv_id in [
        "INV-P11-01",
        "INV-P11-02",
        "INV-P11-03",
        "INV-P11-04",
        "INV-P11-05",
        "INV-P11-06",
        "INV-P11-07",
        "INV-P11-08",
        "INV-P11-09",
        "INV-P11-10",
        "INV-P11-11",
        "INV-P11-12",
    ] {
        assert_eq!(
            report.invariant_results.get(inv_id).copied(),
            Some(true),
            "Invariant {} must be validated as true",
            inv_id
        );
    }
}
