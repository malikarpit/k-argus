// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # test_c11_b04_exhaustion_lifecycle.rs
//! Integration Test Suite for C11-B04: Resource Exhaustion, Backpressure, and Lifecycle Behavior.
//! Verifies all 8 scenarios in contracts/fixtures/exhaustion_lifecycle_matrix.json under schema
//! `kargus.exhaustion.lifecycle.v1` and formal invariants INV-P11-01..INV-P11-12, INV-E06, INV-AUTH-09,
//! INV-AUTH-14, INV-AUTH-21, REQ-FAIL-001, and REQ-OPS-001.

use std::fs;
use std::path::PathBuf;

use ed25519_dalek::{Signer, SigningKey};
use kargus_auth::policy::{compute_consequence_certificate_hash, PolicyEngine, PolicyRuleSet};
use kargus_auth::CapabilityMinter;
use kargus_common::history::{HistoryLedgerRecorder, HistoryRecord};
use kargus_common::proto::{ActionProposalObject, ProcessAnchor};
use kargus_common::{ContainmentActionType, ExecutionOutcome};
use kargus_fault_harness::history_checker::HistoryChecker;
use kargus_mesh::outbox::DurableSpool;
use kargus_obs::BoundedEventQueue;
use kargus_pep::admission::{evaluate_admission, AdmissionContext};
use kargus_pep::exhaustion::{
    AuditRetentionGuard, BackpressureController, BackpressureRejection, HysteresisState,
    LifecycleManager, LifecyclePhase, ResourceExhaustionState, ResourcePressureLevel,
    TelemetryGapPolicy, WatermarkHysteresis,
};
use kargus_pep::partition::ActionImpactTier;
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
        proposal_id: "prop-p11-exhaustion-test".to_string(),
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

fn load_fixture() -> Value {
    let mut fixture_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    fixture_path.push("../../contracts/fixtures/exhaustion_lifecycle_matrix.json");
    let content = fs::read_to_string(&fixture_path)
        .unwrap_or_else(|e| panic!("Failed to read fixture {}: {}", fixture_path.display(), e));
    serde_json::from_str(&content).expect("Invalid JSON fixture")
}

// ---------------------------------------------------------------------------
// 0. Golden Fixture Schema & Matrix Conformance
// ---------------------------------------------------------------------------
#[test]
fn test_golden_fixture_matrix_conformance() {
    let fixture = load_fixture();
    assert_eq!(fixture["schema_version"], "kargus.exhaustion.lifecycle.v1");
    assert_eq!(fixture["batch_id"], "C11-B04");
    assert_eq!(fixture["source_line"], 851);

    let scenarios = fixture["scenarios"].as_array().expect("scenarios array");
    assert_eq!(scenarios.len(), 8);

    let expected_ids = [
        "SCENARIO-EXHAUSTION-QUEUE-SATURATION-01",
        "SCENARIO-EXHAUSTION-TELEMETRY-GAP-SCOPED-02",
        "SCENARIO-EXHAUSTION-SPOOL-DISK-QUOTA-03",
        "SCENARIO-EXHAUSTION-AUDIT-WAL-DISK-FULL-SAFE-HOLD-04",
        "SCENARIO-EXHAUSTION-MANDATORY-RETENTION-NON-EVICTION-05",
        "SCENARIO-EXHAUSTION-FD-EXHAUSTION-CONTAINMENT-06",
        "SCENARIO-EXHAUSTION-CPU-STARVATION-LEASE-EXPIRY-07",
        "SCENARIO-EXHAUSTION-HYSTERESIS-GRACEFUL-SHUTDOWN-08",
    ];

    for id in &expected_ids {
        assert!(
            scenarios.iter().any(|s| s["id"] == *id),
            "Missing scenario ID: {}",
            id
        );
    }
}

// ---------------------------------------------------------------------------
// 1. Scenario 1: Bounded Queue Saturation & Loss Accounting Balance
// ---------------------------------------------------------------------------
#[test]
fn test_scenario_01_queue_saturation_loss_accounting() {
    let fixture = load_fixture();
    let scen = fixture["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "SCENARIO-EXHAUSTION-QUEUE-SATURATION-01")
        .unwrap();

    let queue_capacity = scen["inputs"]["queue_capacity"].as_u64().unwrap() as usize;
    let ingress_events_count = scen["inputs"]["ingress_events_count"].as_u64().unwrap() as usize;

    let controller = BackpressureController::new(queue_capacity, 0.85, 0.50, 1_000_000_000);

    // Simulate 2,000 rapid inputs against queue
    let mut admitted = 0;
    let mut dropped = 0;
    let mut simulated_queue_len = 0;

    for i in 0..ingress_events_count {
        let now_ns = 1_000_000_000 + (i as u64 * 1_000);
        match controller.try_admit(simulated_queue_len, now_ns) {
            Ok(()) => {
                admitted += 1;
                simulated_queue_len += 1;
            }
            Err(BackpressureRejection::QueueSaturated { .. }) => {
                dropped += 1;
            }
            Err(e) => panic!("Unexpected error: {:?}", e),
        }
    }

    assert_eq!(admitted, 1000);
    assert_eq!(dropped, 1000);
    assert_eq!(controller.admitted_count(), 1000);
    assert_eq!(controller.dropped_count(), 1000);
    assert_eq!(controller.rejected_count(), 0);
    assert_eq!(controller.total_inputs(), 2000);

    // Verify non-compensatory loss conservation: total = admitted + dropped + rejected
    assert!(controller.assert_loss_accounting_balance());

    // Also test integration with kargus_obs BoundedEventQueue
    let mut obs_queue: BoundedEventQueue<u64> = BoundedEventQueue::new(100);
    for i in 0..100 {
        assert!(obs_queue.try_push(i).is_ok());
    }
    // 101st item must be dropped with BackpressureError
    assert!(obs_queue.try_push(101).is_err());
    assert_eq!(obs_queue.dropped_count(), 1);
    assert!(obs_queue.is_degraded());

    // Invariant verification via HistoryChecker: validation is NEVER skipped
    let records = vec![HistoryRecord {
        line_number: 1,
        timestamp_ns: 1_700_000_000_000_000_000,
        node_id: "node-1".to_string(),
        epoch: 1,
        sequence: 1,
        event_type: "QUEUE_SATURATED".to_string(),
        epistemic_status: "DEGRADED".to_string(),
        evidence_id: None,
        n_eff: None,
        n_eff_increased: None,
        tier: Some("E3".to_string()),
        partition_active: Some(false),
        token_epoch: Some(1),
        issued_ns: Some(1_000_000_000),
        current_ns: Some(1_100_000_000),
        max_lease_ns: Some(500_000_000),
        outcome: Some("REJECTED".to_string()),
        new_epoch: None,
        prev_record_hash: Some(HistoryLedgerRecorder::GENESIS_HASH.to_string()),
        current_record_hash: Some("hash1".to_string()),
    }];
    let checker = HistoryChecker::new(&records);
    let inv1 = checker.check_inv_p11_01_no_authority_increase();
    assert!(
        inv1.passed,
        "INV-P11-01 must pass when saturated items are rejected"
    );
}

// ---------------------------------------------------------------------------
// 2. Scenario 2: Telemetry Gap Does Not Trigger Whole-Host Freeze
// ---------------------------------------------------------------------------
#[test]
fn test_scenario_02_telemetry_gap_no_whole_host_freeze() {
    let decision = TelemetryGapPolicy::evaluate_gap(true, 42);
    assert_eq!(decision.epistemic_status, "DEGRADED");
    // CRITICAL: Whole-host freeze is strictly prohibited on telemetry gap
    assert!(!decision.whole_host_frozen);
    assert!(decision.target_cgroup_scoped);

    // HistoryChecker audit test: telemetry gap with partition_active == false is valid
    let valid_records = vec![HistoryRecord {
        line_number: 1,
        timestamp_ns: 1_700_000_000_000_000_000,
        node_id: "node-1".to_string(),
        epoch: 1,
        sequence: 1,
        event_type: "TELEMETRY_GAP".to_string(),
        epistemic_status: "DEGRADED".to_string(),
        evidence_id: None,
        n_eff: None,
        n_eff_increased: None,
        tier: None,
        partition_active: Some(false), // Scoped, NOT whole-host freeze
        token_epoch: None,
        issued_ns: None,
        current_ns: None,
        max_lease_ns: None,
        outcome: None,
        new_epoch: None,
        prev_record_hash: Some(HistoryLedgerRecorder::GENESIS_HASH.to_string()),
        current_record_hash: Some("hash1".to_string()),
    }];
    let checker = HistoryChecker::new(&valid_records);
    let check = checker.check_inv_p11_08_loss_not_compromise();
    assert!(
        check.passed,
        "Telemetry gap without whole-host freeze must pass INV-P11-08"
    );

    // Negative control: telemetry gap that erroneously triggers whole-host freeze must fail
    let invalid_records = vec![HistoryRecord {
        line_number: 1,
        timestamp_ns: 1_700_000_000_000_000_000,
        node_id: "node-1".to_string(),
        epoch: 1,
        sequence: 1,
        event_type: "TELEMETRY_GAP".to_string(),
        epistemic_status: "DEGRADED".to_string(),
        evidence_id: None,
        n_eff: None,
        n_eff_increased: None,
        tier: None,
        partition_active: Some(true), // Erroneous whole-host freeze!
        token_epoch: None,
        issued_ns: None,
        current_ns: None,
        max_lease_ns: None,
        outcome: None,
        new_epoch: None,
        prev_record_hash: Some(HistoryLedgerRecorder::GENESIS_HASH.to_string()),
        current_record_hash: Some("hash1".to_string()),
    }];
    let neg_checker = HistoryChecker::new(&invalid_records);
    let neg_check = neg_checker.check_inv_p11_08_loss_not_compromise();
    assert!(
        !neg_check.passed,
        "INV-P11-08 must reject whole-host freeze triggered by telemetry gap"
    );
}

// ---------------------------------------------------------------------------
// 3. Scenario 3: Durable Outbox Spool Quota Exhaustion & Torn-Write Recovery
// ---------------------------------------------------------------------------
#[test]
fn test_scenario_03_spool_disk_quota_exhaustion() {
    let temp_dir = std::env::temp_dir().join(format!("kargus_test_spool_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);
    let spool_path = temp_dir.join("test_quota.spool");

    let record_a = b"intact_payload_record_a";

    // Open bounded spool with small quota (256 bytes)
    {
        let mut spool = DurableSpool::open(&spool_path, 256).expect("Open spool");
        // Enqueue valid record
        assert!(spool.enqueue(record_a).is_ok());
        let pending = spool.pending_bytes().expect("pending bytes");
        assert!(pending > 0);

        // Attempting to append payload that exceeds remaining capacity must be rejected
        let large_payload = vec![0xAA; 300];
        let res = spool.enqueue(&large_payload);
        assert!(
            res.is_err(),
            "Must reject payload exceeding bounded spool capacity"
        );
    }

    let intact_size = fs::metadata(&spool_path).unwrap().len();

    // Torn write injection: append partial corrupted bytes of an in-progress append
    {
        use std::io::Write;
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(&spool_path)
            .expect("open append");
        let mut torn_bytes = Vec::with_capacity(17);
        torn_bytes.extend_from_slice(b"KGSP");
        torn_bytes.extend_from_slice(&1u16.to_be_bytes());
        torn_bytes.extend_from_slice(b"_RTIAL_TORN");
        f.write_all(&torn_bytes).expect("write torn bytes");
        f.flush().expect("flush");
    }

    assert_eq!(fs::metadata(&spool_path).unwrap().len(), intact_size + 17);

    // Re-open spool: must auto-recover and truncate torn bytes
    {
        let spool = DurableSpool::open(&spool_path, 256).expect("Reopen spool");
        let recovered_size = spool.pending_bytes().expect("read pending");
        assert_eq!(
            recovered_size, intact_size,
            "Only valid record preserved; torn bytes truncated"
        );
        assert_eq!(
            spool
                .metrics()
                .records_corrupted_truncated
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
    }

    let _ = fs::remove_dir_all(&temp_dir);
}

// ---------------------------------------------------------------------------
// 4. Scenario 4: Audit WAL Disk Failure Strictly Enforces SafeHold (Fail-Closed)
// ---------------------------------------------------------------------------
#[test]
fn test_scenario_04_audit_wal_disk_failure_safe_hold() {
    let mut state = ResourceExhaustionState::default();
    assert!(!state.requires_safe_hold(ActionImpactTier::E3CgroupFreeze));

    // Simulate audit WAL critical write error / ENOSPC
    state.audit_wal_level = ResourcePressureLevel::Critical;

    // High impact tier E3 (BPF LSM / cgroup freeze) MUST be downgraded to SafeHold
    assert!(
        state.requires_safe_hold(ActionImpactTier::E3CgroupFreeze),
        "Audit WAL critical pressure must enforce SafeHold for E3"
    );
    assert!(
        state.requires_safe_hold(ActionImpactTier::E4NetworkQuarantine),
        "Audit WAL critical pressure must enforce SafeHold for E4"
    );
    assert!(
        state.requires_safe_hold(ActionImpactTier::E5ProcessTermination),
        "Audit WAL critical pressure must enforce SafeHold for E5"
    );

    // Low impact tier E1 (Read-only warning) does not require SafeHold
    assert!(
        !state.requires_safe_hold(ActionImpactTier::E1ReadOnly),
        "Low impact action retains local operation"
    );
}

// ---------------------------------------------------------------------------
// 5. Scenario 5: Mandatory Security Retention Non-Eviction
// ---------------------------------------------------------------------------
#[test]
fn test_scenario_05_mandatory_retention_non_eviction() {
    // Attempting to evict mandatory audit records is strictly prohibited
    let res = AuditRetentionGuard::can_evict_record("AUDIT_WAL", true);
    assert!(res.is_err());
    assert!(res.unwrap_err().contains("EVICTION_PROHIBITED"));

    // Attempting to prune contradiction history is strictly prohibited
    let res2 = AuditRetentionGuard::can_evict_record("CONTRADICTION_HISTORY", false);
    assert!(res2.is_err());

    // Ephemeral cache items may be evicted safely
    let res3 = AuditRetentionGuard::can_evict_record("EPHEMERAL_DNS_CACHE", false);
    assert!(res3.is_ok());

    // HistoryChecker verification: MANDATORY_RETENTION_PURGED must fail INV-P11-11
    let records = vec![HistoryRecord {
        line_number: 1,
        timestamp_ns: 1_700_000_000_000_000_000,
        node_id: "node-1".to_string(),
        epoch: 1,
        sequence: 1,
        event_type: "MANDATORY_RETENTION_PURGED".to_string(),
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
        current_record_hash: Some("hash1".to_string()),
    }];
    let checker = HistoryChecker::new(&records);
    let check = checker.check_inv_p11_11_idempotent_reconciliation();
    assert!(
        !check.passed,
        "Purging mandatory retention must be flagged as an invariant violation"
    );
}

// ---------------------------------------------------------------------------
// 6. Scenario 6: File Descriptor Exhaustion Containment Without Panic
// ---------------------------------------------------------------------------
#[test]
fn test_scenario_06_file_descriptor_exhaustion_containment() {
    let state = ResourceExhaustionState {
        fd_level: ResourcePressureLevel::Exhausted,
        ..Default::default()
    };

    let rejection = BackpressureRejection::FdExhausted {
        open: 1024,
        limit: 1024,
    };
    assert_eq!(
        format!("{}", rejection),
        "FdExhausted(open=1024, limit=1024)"
    );

    // Existing sessions remain functional; no panic or crash occurs
    assert!(state.is_degraded());
}

// ---------------------------------------------------------------------------
// 7. Scenario 7: CPU Starvation Induces Capability Lease Expiration
// ---------------------------------------------------------------------------
#[test]
fn test_scenario_07_cpu_starvation_lease_expiry() {
    let (_auth_key, auth_pubkey, pres_key, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = create_test_proposal(ContainmentActionType::ActionTypeCgroupFreeze);

    // Capability token with 500ms lease duration issued at t = 1_000_000_000 ns
    let (token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-0000000000e7",
            1_000_000_000,
            500, // 500 ms lease window
        )
        .unwrap();

    // CPU starvation delay: execution delayed to t = 1_650_000_000 ns (> 1_500_000_000 ns lease expiry)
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
        "CPU starvation delaying execution past lease expiry must be rejected with RejectedLeaseExpired (INV-P11-05)"
    );

    // HistoryChecker verification of INV-P11-05
    let records = vec![HistoryRecord {
        line_number: 1,
        timestamp_ns: 1_700_000_000_000_000_000,
        node_id: "node-1".to_string(),
        epoch: 1,
        sequence: 1,
        event_type: "EXECUTION_ATTEMPT".to_string(),
        epistemic_status: "VERIFIED".to_string(),
        evidence_id: None,
        n_eff: None,
        n_eff_increased: None,
        tier: Some("E3".to_string()),
        partition_active: Some(false),
        token_epoch: Some(1),
        issued_ns: Some(1_000_000_000),
        current_ns: Some(1_650_000_000), // > issued + lease (1_500_000_000)
        max_lease_ns: Some(500_000_000),
        outcome: Some("REJECTED".to_string()),
        new_epoch: None,
        prev_record_hash: Some(HistoryLedgerRecorder::GENESIS_HASH.to_string()),
        current_record_hash: Some("hash1".to_string()),
    }];
    let checker = HistoryChecker::new(&records);
    let check = checker.check_inv_p11_05_lifetime_binding_survives_delay();
    assert!(
        check.passed,
        "INV-P11-05 passes when expired lease is rejected"
    );
}

// ---------------------------------------------------------------------------
// 8. Scenario 8: Dual-Watermark Hysteresis & Graceful Draining Shutdown
// ---------------------------------------------------------------------------
#[test]
fn test_scenario_08_hysteresis_and_lifecycle_graceful_shutdown() {
    // High watermark 0.85, low watermark 0.50, min dwell 1.0s (1_000_000_000 ns)
    let mut hyst = WatermarkHysteresis::new(0.85, 0.50, 1_000_000_000);
    assert_eq!(hyst.state(), HysteresisState::Normal);

    // Burst utilization reaches 0.90 at t = 1_000_000_000 ns
    let state1 = hyst.update(0.90, 1_000_000_000);
    assert_eq!(state1, HysteresisState::Backpressured);

    // Utilization drops to 0.40 at t = 1_500_000_000 ns (elapsed 500 ms < 1.0s dwell)
    // Must NOT immediately transition to Normal (flapping prevention active!)
    let state2 = hyst.update(0.40, 1_500_000_000);
    assert_eq!(state2, HysteresisState::DwellSuppressed);
    assert!(hyst.flapping_prevented_count() >= 1);

    // Utilization stays at 0.40 at t = 2_200_000_000 ns (elapsed 1.2s >= 1.0s dwell)
    // Now transitions cleanly to Normal
    let state3 = hyst.update(0.40, 2_200_000_000);
    assert_eq!(state3, HysteresisState::Normal);

    // Lifecycle Manager Graceful Drain & Circuit Breaker Test
    let manager = LifecycleManager::new(3); // max 3 restarts
    manager.start();
    assert_eq!(manager.current_phase(), LifecyclePhase::Running);

    // Register 15 active in-flight jobs
    for _ in 0..15 {
        assert!(manager.register_task().is_ok());
    }

    // Trigger graceful drain on shutdown signal
    let drained = manager.drain_in_flight();
    assert_eq!(drained, 15);
    assert_eq!(manager.drained_count(), 15);
    assert_eq!(manager.stranded_count(), 0);
    assert_eq!(manager.current_phase(), LifecyclePhase::Stopped);

    // New task attempts after drain are rejected
    assert!(manager.register_task().is_err());

    // Test Circuit Breaker: prevent restarting forever while stranding workloads
    assert_eq!(manager.record_restart().unwrap(), 1);
    assert_eq!(manager.record_restart().unwrap(), 2);
    assert_eq!(manager.record_restart().unwrap(), 3);
    // 4th restart must trip circuit breaker
    let cb_res = manager.record_restart();
    assert!(cb_res.is_err());
    assert!(cb_res.unwrap_err().contains("CIRCUIT_BREAKER_TRIPPED"));
    assert_eq!(manager.stranded_count(), 1);
}
