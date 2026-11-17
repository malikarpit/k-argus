// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # test_c10_b02_thaw_recovery.rs
//! Canonical integration test suite for Batch C10-B02:
//! Verify thaw, expiry and PEP-death recovery.
//!
//! Conforms to:
//! - ADR-0017 (Canonical 5-Tuple Process Anchor)
//! - ADR-0020 (Target PEP Sovereignty & Independent Revalidation)
//! - ADR-0024 (Autonomous Action Ceilings & Anti-Wildcard Discipline)
//! - Invariants INV-AUTH-01..25, INV-ACT-10, INV-TOCTOU-01, INV-TOCTOU-04,
//!   Problem 5 §7 (P5.7-05, P5.7-10, P5.7-11, P5.7-16, SEC-PRIV-02)
//! - Roadmap Contract C10-B02:
//!   "Write 0 through the admitted recovery scope, handle ancestor freeze/migration,
//!   and define which independently supervised component releases expired containment if the PEP crashes.
//!   Do not: assume cgroup.freeze auto-expires, thaw another actor's restriction or grant a generic unfreeze-all escape hatch.
//!   Done/oracle: crash/kill/reboot/ancestor-freeze tests restore only authorized owned state, never resurrect expired authority;
//!   failed recovery remains visible and bounded operational escalation is documented."

use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::OwnedFd;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use kargus_auth::minter::CapabilityMinter;
use kargus_auth::policy::{compute_consequence_certificate_hash, PolicyEngine, PolicyRuleSet};
use kargus_auth::presenter::sign_dpop;
use kargus_common::{
    ActionProposalObject, ContainmentActionType, ExecutionOutcome, PinnedCgroupHandle,
    ProcessAnchor,
};
use kargus_pep::actuator::cgroup::CgroupFreezerActuator;
use kargus_pep::actuator::recovery::{
    CgroupRecoverySupervisor, ContainmentLeaseRecord, DurableContainmentJournal, LeaseState,
    ThawOutcome,
};
use kargus_pep::admission::{evaluate_admission, AdmissionContext};
use kargus_pep::pipeline::AdmittedCgroupMutation;
use kargus_pep::replay::SlidingBitmaskReplayTracker;

const TEST_BOOT_UUID: &str = "00000000-0000-0000-0000-000000000001";
const TEST_BOOT_BYTES: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const TEST_CGROUP_UUID: &str = "0000000000000001";
const TEST_CGROUP_BYTES: [u8; 16] = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const TEST_PID: u32 = 42;
const TEST_PIDFD_BIRTH_NSEC: u64 = 1_000_000;
const TEST_MNT_NS_ID: u64 = 4026531840;

struct MockCgroupGuard {
    path: PathBuf,
}

impl MockCgroupGuard {
    fn new(prefix: &str, initial_frozen: bool) -> Self {
        let unique = format!(
            "kargus_c10_b02_{}_{}_{}",
            prefix,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let path = std::path::PathBuf::from("/tmp").join(unique);
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create mock cgroup directory");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .expect("set 0700 permissions");

        // Mock cgroup.freeze
        fs::write(
            path.join("cgroup.freeze"),
            if initial_frozen { "1\n" } else { "0\n" },
        )
        .expect("write cgroup.freeze");

        // Mock cgroup.events
        fs::write(
            path.join("cgroup.events"),
            format!(
                "populated 1\nfrozen {}\n",
                if initial_frozen { 1 } else { 0 }
            ),
        )
        .expect("write cgroup.events");

        // Mock cgroup.procs
        fs::write(path.join("cgroup.procs"), format!("{}\n", TEST_PID))
            .expect("write cgroup.procs");

        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn inode(&self) -> u64 {
        use std::os::unix::fs::MetadataExt;
        self.path
            .metadata()
            .expect("stat mock cgroup directory")
            .ino()
    }

    fn open_pinned_handle(&self, cgroup_id: u64) -> PinnedCgroupHandle {
        let file = File::open(&self.path).expect("open mock cgroup directory");
        PinnedCgroupHandle::new(OwnedFd::from(file), cgroup_id)
    }

    fn read_freeze(&self) -> String {
        fs::read_to_string(self.path.join("cgroup.freeze")).expect("read cgroup.freeze")
    }

    fn set_events_frozen(&self, frozen: bool) {
        Self::write_events_path(&self.path, frozen);
    }

    fn write_events_path(path: &Path, frozen: bool) {
        let content = format!("populated 1\nfrozen {}\n", if frozen { 1 } else { 0 });
        let temp = path.join(".cgroup.events.tmp");
        fs::write(&temp, &content).expect("write tmp events");
        fs::rename(&temp, path.join("cgroup.events")).expect("atomic rename events");
    }
}

impl Drop for MockCgroupGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn create_test_keys() -> (SigningKey, [u8; 32], SigningKey, [u8; 32]) {
    let auth_key = SigningKey::from_bytes(&[0x33u8; 32]);
    let auth_pub = auth_key.verifying_key().to_bytes();
    let pres_key = SigningKey::from_bytes(&[0x44u8; 32]);
    let pres_pub = pres_key.verifying_key().to_bytes();
    (auth_key, auth_pub, pres_key, pres_pub)
}

fn create_test_context<'a>(
    auth_pubkey: &'a [u8; 32],
    current_time_ns: u64,
) -> AdmissionContext<'a> {
    AdmissionContext {
        local_boot_uuid: TEST_BOOT_BYTES,
        local_cgroup_uuid: TEST_CGROUP_BYTES,
        local_pidfd_birth_nsec: TEST_PIDFD_BIRTH_NSEC,
        local_host_pid: TEST_PID,
        local_mnt_ns_id: TEST_MNT_NS_ID,
        min_policy_epoch: 1,
        current_topology_epoch: 1,
        current_time_ns,
        presenter_execution_time_ns: Some(current_time_ns),
        current_wall_time_unix_ns: 1_700_000_000_000_000_000,
        key_lifecycle_time_unix_sec: 1,
        authority_public_key: auth_pubkey,
        key_ring: None,
        dry_run_mode: false,
        actuator_ready: true,
        active_affected_nodes: 0,
        is_essential_service: false,
        allow_network_release: true,
        allow_bpf_release: true,
        allow_management_plane_override: false,
        clock_assessment: None,
        pending_challenge_nonce: None,
        challenge_issued_boottime_ns: None,
        challenge_ttl_ms: None,
        local_target_incarnation_epoch: 1,
        expected_consequence_cert_hash: None,
        require_consequence_certificate: false,
    }
}

// =============================================================================
// Test 1: Golden Fixture Loads and Matches Schema
// =============================================================================
#[test]
fn test_golden_thaw_recovery_matrix_fixture_loads() {
    let fixture_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../contracts/fixtures/thaw_recovery_matrix.json");
    let content = fs::read_to_string(&fixture_path).expect("read thaw_recovery_matrix.json");
    let json: serde_json::Value =
        serde_json::from_str(&content).expect("parse thaw_recovery_matrix.json");

    assert_eq!(
        json["schema_version"], "kargus.thaw.recovery.v1",
        "Schema version must be kargus.thaw.recovery.v1"
    );
    assert_eq!(json["batch_id"], "C10-B02", "Batch ID must be C10-B02");

    let scenarios = json["scenarios"].as_array().expect("scenarios array");
    assert_eq!(
        scenarios.len(),
        8,
        "Expected exactly 8 scenarios in fixture"
    );

    let expected_ids = [
        "SCENARIO-THAW-VALID-ADMITTED-COMMITTED-01",
        "SCENARIO-RECOVERY-LEASE-EXPIRED-AUTO-RELEASE-02",
        "SCENARIO-RECOVERY-PEP-DEATH-SUPERVISED-RESTORATION-03",
        "SCENARIO-RECOVERY-ANCESTOR-FREEZE-LEAF-RESTORED-04",
        "SCENARIO-RECOVERY-WORKLOAD-MIGRATED-OWNED-SCOPE-05",
        "SCENARIO-RECOVERY-VETO-GENERIC-UNFREEZE-ALL-06",
        "SCENARIO-RECOVERY-VETO-EXPIRED-AUTHORITY-RESURRECTION-07",
        "SCENARIO-RECOVERY-FAILED-VISIBILITY-ESCALATION-08",
    ];

    for exp_id in expected_ids {
        assert!(
            scenarios.iter().any(|s| s["id"] == exp_id),
            "Missing scenario: {}",
            exp_id
        );
    }
}

// =============================================================================
// Test 2: Scoped Thaw Writes 0 Through Admitted Handle and Observes frozen 0
// =============================================================================
#[test]
fn test_scoped_thaw_valid_admitted_write_and_observation() {
    let mock = MockCgroupGuard::new("thaw_valid", true);
    let handle = mock.open_pinned_handle(12345);

    let admission = AdmittedCgroupMutation::new_test_receipt(
        12345,
        false, // false = Thaw
        TEST_PID,
        Duration::from_secs(5),
    );

    // Simulate kernel transitioning cgroup.events to frozen 0
    let mock_path = mock.path().to_path_buf();
    let thread_handle = thread::spawn(move || {
        thread::sleep(Duration::from_millis(10));
        MockCgroupGuard::write_events_path(&mock_path, false);
    });

    let res = CgroupFreezerActuator::thaw_pinned_with_timeout(
        &handle,
        &admission,
        Duration::from_millis(200),
    );
    assert!(res.is_ok(), "Thaw must succeed: {:?}", res.err());
    thread_handle.join().expect("thread join");

    // 1. Verify that '0\n' was written to cgroup.freeze
    assert_eq!(mock.read_freeze().trim(), "0");

    // 2. Independently verify cgroup.events is frozen 0
    assert!(
        !handle.is_frozen().expect("is_frozen query"),
        "handle must report unfrozen (frozen 0)"
    );
}

// =============================================================================
// Test 3: Lease Expiry Triggers Scoped Thaw and Journal State Transition
// =============================================================================
#[test]
fn test_recovery_lease_expired_auto_release() {
    let journal_dir =
        std::path::PathBuf::from("/tmp").join(format!("kargus_jnl_test_{}", std::process::id()));
    let _ = fs::create_dir_all(&journal_dir);
    let journal_path = journal_dir.join("containment_leases.wal");
    let _ = fs::remove_file(&journal_path);

    let mut journal = DurableContainmentJournal::open(&journal_path).expect("open journal");

    let mock = MockCgroupGuard::new("expired_auto", true);
    let mock_path_buf = mock.path().to_path_buf();

    let lease = ContainmentLeaseRecord {
        lease_id: "lease-c10-b02-001".to_string(),
        cgroup_id: mock.inode(),
        cgroup_path: "kargus_test/leaf_42".to_string(),
        target_pid: TEST_PID,
        admitted_action: ContainmentActionType::ActionTypeCgroupFreeze as i32,
        authorized_undo_action: ContainmentActionType::ActionTypeCgroupThaw as i32,
        created_at_unix_ns: 1_000_000_000,
        lease_valid_until_unix_ns: 1_000_000_500, // Expired at current_time = 1_000_001_000
        pep_pid: std::process::id(),
        pep_incarnation_epoch: 1,
        state: LeaseState::Active,
        failure_reason: None,
    };

    journal.commit_lease(lease).expect("commit lease");
    assert_eq!(journal.active_leases().len(), 1);

    // Background thread simulates kernel events transition upon 0 write
    let thread_path = mock_path_buf.clone();
    let thread_handle = thread::spawn(move || {
        thread::sleep(Duration::from_millis(10));
        MockCgroupGuard::write_events_path(&thread_path, false);
    });

    let current_time_ns = 1_000_001_000; // Past expiry
    let results = CgroupRecoverySupervisor::recover_expired_leases(
        &mut journal,
        current_time_ns,
        |_path, cid| {
            let file = File::open(&mock_path_buf).expect("open mock");
            Ok(PinnedCgroupHandle::new(OwnedFd::from(file), cid))
        },
        Duration::from_millis(200),
    );

    thread_handle.join().expect("thread join");

    assert_eq!(results.len(), 1);
    assert_eq!(results[0].0, "lease-c10-b02-001");
    assert_eq!(results[0].1, ThawOutcome::FullyThawed);

    // Verify journal updated to RecoveredOnExpiry
    let updated_lease = journal.get_lease("lease-c10-b02-001").expect("get lease");
    assert_eq!(updated_lease.state, LeaseState::RecoveredOnExpiry);
    assert_eq!(journal.active_leases().len(), 0);

    // Verify cgroup.freeze was written 0
    assert_eq!(mock.read_freeze().trim(), "0");

    let _ = fs::remove_dir_all(&journal_dir);
}

// =============================================================================
// Test 4: PEP Death / Crash Recovery Releases Orphaned Leases
// =============================================================================
#[test]
fn test_recovery_pep_death_supervised_restoration() {
    let journal_dir =
        std::path::PathBuf::from("/tmp").join(format!("kargus_crash_test_{}", std::process::id()));
    let _ = fs::create_dir_all(&journal_dir);
    let journal_path = journal_dir.join("containment_leases.wal");
    let _ = fs::remove_file(&journal_path);

    let mut journal = DurableContainmentJournal::open(&journal_path).expect("open journal");

    let mock = MockCgroupGuard::new("pep_death", true);
    let mock_path_buf = mock.path().to_path_buf();

    // Lease was committed by former crashed PEP instance with PID 9999
    let dead_pep_pid = 9999;
    let lease = ContainmentLeaseRecord {
        lease_id: "lease-dead-pep-002".to_string(),
        cgroup_id: mock.inode(),
        cgroup_path: "kargus_test/orphaned_42".to_string(),
        target_pid: TEST_PID,
        admitted_action: ContainmentActionType::ActionTypeCgroupFreeze as i32,
        authorized_undo_action: ContainmentActionType::ActionTypeCgroupThaw as i32,
        created_at_unix_ns: 1_000_000_000,
        lease_valid_until_unix_ns: 5_000_000_000,
        pep_pid: dead_pep_pid,
        pep_incarnation_epoch: 1,
        state: LeaseState::Active,
        failure_reason: None,
    };

    journal.commit_lease(lease).expect("commit lease");

    // Thread sets frozen 0 when 0 is written
    let thread_path = mock_path_buf.clone();
    let thread_handle = thread::spawn(move || {
        thread::sleep(Duration::from_millis(10));
        MockCgroupGuard::write_events_path(&thread_path, false);
    });

    // Current supervisor process running with current PID (different from dead_pep_pid)
    let current_pep_pid = std::process::id();
    let results = CgroupRecoverySupervisor::recover_pep_crash(
        &mut journal,
        current_pep_pid,
        |_path, cid| {
            let file = File::open(&mock_path_buf).expect("open mock");
            Ok(PinnedCgroupHandle::new(OwnedFd::from(file), cid))
        },
        Duration::from_millis(200),
    );

    thread_handle.join().expect("thread join");

    assert_eq!(results.len(), 1);
    assert_eq!(results[0].0, "lease-dead-pep-002");
    assert_eq!(results[0].1, ThawOutcome::FullyThawed);

    let updated = journal.get_lease("lease-dead-pep-002").expect("get lease");
    assert_eq!(updated.state, LeaseState::RecoveredAfterCrash);

    let _ = fs::remove_dir_all(&journal_dir);
}

// =============================================================================
// Test 5: Ancestor Freeze Handling: Leaf is Restored, Unowned Ancestor NOT Thawed
// =============================================================================
#[test]
fn test_recovery_ancestor_freeze_leaf_restored_refuses_unowned_thaw() {
    let journal_dir = std::path::PathBuf::from("/tmp")
        .join(format!("kargus_ancestor_test_{}", std::process::id()));
    let _ = fs::create_dir_all(&journal_dir);
    let journal_path = journal_dir.join("containment_leases.wal");
    let _ = fs::remove_file(&journal_path);

    let mut journal = DurableContainmentJournal::open(&journal_path).expect("open journal");

    let mock = MockCgroupGuard::new("ancestor_frozen", true);
    // Keep events at frozen 1 permanently to simulate ancestor freeze
    mock.set_events_frozen(true);

    let mock_path_buf = mock.path().to_path_buf();

    let lease = ContainmentLeaseRecord {
        lease_id: "lease-ancestor-003".to_string(),
        cgroup_id: mock.inode(),
        cgroup_path: "kargus_test/leaf_ancestor".to_string(),
        target_pid: TEST_PID,
        admitted_action: ContainmentActionType::ActionTypeCgroupFreeze as i32,
        authorized_undo_action: ContainmentActionType::ActionTypeCgroupThaw as i32,
        created_at_unix_ns: 1_000_000_000,
        lease_valid_until_unix_ns: 1_000_000_500,
        pep_pid: std::process::id(),
        pep_incarnation_epoch: 1,
        state: LeaseState::Active,
        failure_reason: None,
    };

    journal.commit_lease(lease).expect("commit lease");

    let results = CgroupRecoverySupervisor::recover_expired_leases(
        &mut journal,
        1_000_001_000,
        |_path, cid| {
            let file = File::open(&mock_path_buf).expect("open mock");
            Ok(PinnedCgroupHandle::new(OwnedFd::from(file), cid))
        },
        Duration::from_millis(20), // short bounded deadline
    );

    assert_eq!(results.len(), 1);
    match &results[0].1 {
        ThawOutcome::LeafThawedAncestorFrozen { reason } => {
            assert!(
                reason.contains("refusing to thaw unowned ancestor"),
                "Outcome must document refusal to thaw unowned ancestor: {}",
                reason
            );
        }
        other => panic!("Expected LeafThawedAncestorFrozen, got {:?}", other),
    }

    // 1. Leaf cgroup.freeze was written 0
    assert_eq!(mock.read_freeze().trim(), "0");

    // 2. Journal documents AncestorFrozen state
    let updated = journal.get_lease("lease-ancestor-003").expect("get lease");
    assert_eq!(updated.state, LeaseState::AncestorFrozen);

    let _ = fs::remove_dir_all(&journal_dir);
}

// =============================================================================
// Test 6: Refuse Generic Unfreeze-All Escape Hatch (ADR-0024)
// =============================================================================
#[test]
fn test_recovery_veto_generic_unfreeze_all() {
    let res = CgroupRecoverySupervisor::refuse_generic_unfreeze_all();
    assert!(res.is_err());
    let err = res.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(
        err.to_string()
            .contains("generic unfreeze-all escape hatch is strictly forbidden"),
        "Must explain unfreeze-all prohibition: {}",
        err
    );
}

// =============================================================================
// Test 7: Expired Authority Rejection (Cannot Resurrect Authority)
// =============================================================================
#[test]
fn test_recovery_veto_expired_authority_resurrection() {
    let (auth_key, auth_pubkey, pres_key, pres_pubkey) = create_test_keys();
    let minter = CapabilityMinter::new(
        "auth-authority-primary".to_string(),
        &auth_key.to_bytes(),
        "key-auth-2026".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let mut proposal = ActionProposalObject {
        proposal_id: "prop-expired-auth".to_string(),
        target_process: Some(ProcessAnchor {
            host_boot_uuid: TEST_BOOT_UUID.to_string(),
            cgroup_uuid: TEST_CGROUP_UUID.to_string(),
            pidfd_birth_nsec: TEST_PIDFD_BIRTH_NSEC,
            host_pid: TEST_PID,
            mnt_ns_id: TEST_MNT_NS_ID,
        }),
        action_type: ContainmentActionType::ActionTypeCgroupThaw as i32,
        estimated_availability_impact: 0.05,
        estimated_security_benefit: 0.90,
        supporting_evidence_ids: vec!["ev-c10-002".to_string()],
        consequence_certificate_hash: String::new(),
        proposal_time_ns: 1_000_000_000,
        analytical_model_version: "T1-v2.1.0".to_string(),
        target_resource: "".to_string(),
        target_challenge_nonce: Vec::new(),
        required_target_incarnation: 1,
        require_human_override: false,
    };
    proposal.consequence_certificate_hash = compute_consequence_certificate_hash(&proposal);

    // Token minted at 1_000_000_500 with 100ms TTL -> expires at 1_000_000_600
    let (token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-0000000000a2",
            1_000_000_500,
            100, // 100ms TTL
        )
        .expect("Minting succeeds");

    let dpop = sign_dpop(&pres_key, &envelope.payload, 1_000_000_500);
    let mut tracker = SlidingBitmaskReplayTracker::new(1);

    // Target PEP evaluated after token expiration
    let mut ctx = create_test_context(&auth_pubkey, 1_000_000_500);
    ctx.current_wall_time_unix_ns = token.validity.as_ref().unwrap().not_after_ns + 200_000_000;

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
        "Expired capability token must deny with RejectedLeaseExpired"
    );
}

// =============================================================================
// Test 8: Failed Recovery Visibility and Error Latched in Journal
// =============================================================================
#[test]
fn test_recovery_failed_visibility_and_escalation() {
    let journal_dir =
        std::path::PathBuf::from("/tmp").join(format!("kargus_fail_test_{}", std::process::id()));
    let _ = fs::create_dir_all(&journal_dir);
    let journal_path = journal_dir.join("containment_leases.wal");
    let _ = fs::remove_file(&journal_path);

    let mut journal = DurableContainmentJournal::open(&journal_path).expect("open journal");

    let lease = ContainmentLeaseRecord {
        lease_id: "lease-failed-004".to_string(),
        cgroup_id: 12345,
        cgroup_path: "kargus_test/revoked_fd".to_string(),
        target_pid: TEST_PID,
        admitted_action: ContainmentActionType::ActionTypeCgroupFreeze as i32,
        authorized_undo_action: ContainmentActionType::ActionTypeCgroupThaw as i32,
        created_at_unix_ns: 1_000_000_000,
        lease_valid_until_unix_ns: 1_000_000_500,
        pep_pid: std::process::id(),
        pep_incarnation_epoch: 1,
        state: LeaseState::Active,
        failure_reason: None,
    };

    journal.commit_lease(lease).expect("commit lease");

    // Resolver returns an error (simulating descriptor revoked or device fault)
    let results = CgroupRecoverySupervisor::recover_expired_leases(
        &mut journal,
        1_000_001_000,
        |_path, _cid| {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "kernel descriptor revoked or device faulted",
            ))
        },
        Duration::from_millis(20),
    );

    assert_eq!(results.len(), 1);
    match &results[0].1 {
        ThawOutcome::Failed(msg) => {
            assert!(
                msg.contains("kernel descriptor revoked"),
                "Error must be reported: {}",
                msg
            );
        }
        other => panic!("Expected ThawOutcome::Failed, got {:?}", other),
    }

    // Journal retains the failure permanently
    let updated = journal.get_lease("lease-failed-004").expect("get lease");
    assert_eq!(updated.state, LeaseState::RecoveryFailed);
    assert!(
        updated
            .failure_reason
            .as_ref()
            .unwrap()
            .contains("cgroup handle resolution failed"),
        "Failure reason must be latched in journal: {:?}",
        updated.failure_reason
    );

    let _ = fs::remove_dir_all(&journal_dir);
}

// =============================================================================
// Test 9: Journal Persistence & Crash-Consistent Reload
// =============================================================================
#[test]
fn test_journal_crash_consistency_and_reload() {
    let journal_dir =
        std::env::temp_dir().join(format!("kargus_persist_test_{}", std::process::id()));
    let _ = fs::create_dir_all(&journal_dir);
    let journal_path = journal_dir.join("containment_leases.wal");
    let _ = fs::remove_file(&journal_path);

    {
        let mut journal = DurableContainmentJournal::open(&journal_path).expect("open journal");
        let lease1 = ContainmentLeaseRecord {
            lease_id: "lease-persist-1".to_string(),
            cgroup_id: 1001,
            cgroup_path: "path/1".to_string(),
            target_pid: 101,
            admitted_action: 1,
            authorized_undo_action: 2,
            created_at_unix_ns: 100,
            lease_valid_until_unix_ns: 200,
            pep_pid: 1000,
            pep_incarnation_epoch: 1,
            state: LeaseState::Active,
            failure_reason: None,
        };
        let lease2 = ContainmentLeaseRecord {
            lease_id: "lease-persist-2".to_string(),
            cgroup_id: 1002,
            cgroup_path: "path/2".to_string(),
            target_pid: 102,
            admitted_action: 1,
            authorized_undo_action: 2,
            created_at_unix_ns: 100,
            lease_valid_until_unix_ns: 300,
            pep_pid: 1000,
            pep_incarnation_epoch: 1,
            state: LeaseState::Active,
            failure_reason: None,
        };

        journal.commit_lease(lease1).expect("commit 1");
        journal.commit_lease(lease2).expect("commit 2");

        // Transition lease1 to ReleasedNormally
        journal
            .update_lease_state("lease-persist-1", LeaseState::ReleasedNormally, None)
            .expect("update 1");
    } // File is closed here

    // Re-open from disk (simulating supervisor reboot/restart)
    let reloaded = DurableContainmentJournal::open(&journal_path).expect("reopen journal");
    assert_eq!(reloaded.all_leases().len(), 2);

    let l1 = reloaded.get_lease("lease-persist-1").expect("get l1");
    assert_eq!(l1.state, LeaseState::ReleasedNormally);

    let l2 = reloaded.get_lease("lease-persist-2").expect("get l2");
    assert_eq!(l2.state, LeaseState::Active);
    assert_eq!(reloaded.active_leases().len(), 1);

    let _ = fs::remove_dir_all(&journal_dir);
}

// =============================================================================
// Test 10: Journal Corrupted/Malformed Line Fails Closed (ADR-0024)
// =============================================================================
#[test]
fn test_journal_malformed_line_fails_closed() {
    let journal_dir =
        std::env::temp_dir().join(format!("kargus_corrupt_journal_{}", std::process::id()));
    let _ = fs::create_dir_all(&journal_dir);
    let journal_path = journal_dir.join("containment_leases.wal");

    // Write a valid line followed by a malformed/corrupted line
    let valid_line = r#"{"lease_id":"lease-valid","cgroup_id":100,"cgroup_path":"/cg/1","target_pid":10,"admitted_action":1,"authorized_undo_action":2,"created_at_unix_ns":100,"lease_valid_until_unix_ns":200,"pep_pid":1,"pep_incarnation_epoch":1,"state":"Active","failure_reason":null}"#;
    let corrupted_line = r#"{"lease_id":"lease-corrupted", TRUNCATED_OR_INVALID_JSON"#;

    fs::write(
        &journal_path,
        format!("{}\n{}\n", valid_line, corrupted_line),
    )
    .expect("write journal with corruption");

    // Opening the journal MUST fail closed with InvalidData
    let res = DurableContainmentJournal::open(&journal_path);
    assert!(
        res.is_err(),
        "DurableContainmentJournal must fail closed on malformed line"
    );
    assert_eq!(
        res.err().unwrap().kind(),
        std::io::ErrorKind::InvalidData,
        "Error kind must be InvalidData"
    );

    let _ = fs::remove_dir_all(&journal_dir);
}

// =============================================================================
// Test 11: Cross-Clock-Domain Expiry Handling (Boottime vs Unix Epoch)
// =============================================================================
#[test]
fn test_clock_domain_cross_evaluation() {
    let now_wall = kargus_common::try_wall_clock_now_ns().unwrap_or(1_700_000_000_000_000_000);
    let now_boot = kargus_common::try_boottime_now_ns().unwrap_or(10_000_000_000);

    // Lease 1: stored with Unix wall-clock timestamp (~1.7e18 ns), expired 1s ago
    let expired_unix_lease = ContainmentLeaseRecord {
        lease_id: "lease-unix-exp".to_string(),
        cgroup_id: 1,
        cgroup_path: "/cg/exp".to_string(),
        target_pid: 1,
        admitted_action: 1,
        authorized_undo_action: 2,
        created_at_unix_ns: now_wall.saturating_sub(2_000_000_000),
        lease_valid_until_unix_ns: now_wall.saturating_sub(1_000_000_000),
        pep_pid: std::process::id(),
        pep_incarnation_epoch: 1,
        state: LeaseState::Active,
        failure_reason: None,
    };

    // Lease 2: stored with Unix wall-clock timestamp, valid for 60s in the future
    let active_unix_lease = ContainmentLeaseRecord {
        lease_id: "lease-unix-act".to_string(),
        cgroup_id: 2,
        cgroup_path: "/cg/act".to_string(),
        target_pid: 2,
        admitted_action: 1,
        authorized_undo_action: 2,
        created_at_unix_ns: now_wall,
        lease_valid_until_unix_ns: now_wall + 60_000_000_000,
        pep_pid: std::process::id(),
        pep_incarnation_epoch: 1,
        state: LeaseState::Active,
        failure_reason: None,
    };

    // Even when the background watchdog passes a boottime clock value (~10^10 ns),
    // CgroupRecoverySupervisor::is_lease_expired correctly detects Unix lease expiration!
    assert!(
        CgroupRecoverySupervisor::is_lease_expired(&expired_unix_lease, now_boot),
        "Expired Unix lease must be detected as expired even when caller provides boottime"
    );
    assert!(
        !CgroupRecoverySupervisor::is_lease_expired(&active_unix_lease, now_boot),
        "Active Unix lease must not be prematurely expired by boottime comparison"
    );

    // Lease 3: stored with boottime timestamp, expired 1s ago in boottime
    let expired_boot_lease = ContainmentLeaseRecord {
        lease_id: "lease-boot-exp".to_string(),
        cgroup_id: 3,
        cgroup_path: "/cg/boot-exp".to_string(),
        target_pid: 3,
        admitted_action: 1,
        authorized_undo_action: 2,
        created_at_unix_ns: now_boot.saturating_sub(2_000_000_000),
        lease_valid_until_unix_ns: now_boot.saturating_sub(1_000_000_000),
        pep_pid: std::process::id(),
        pep_incarnation_epoch: 1,
        state: LeaseState::Active,
        failure_reason: None,
    };

    // When evaluated with Unix wall-clock time, it correctly queries boottime and expires!
    assert!(
        CgroupRecoverySupervisor::is_lease_expired(&expired_boot_lease, now_wall),
        "Expired boottime lease must be detected as expired even when caller provides wall time"
    );
}
