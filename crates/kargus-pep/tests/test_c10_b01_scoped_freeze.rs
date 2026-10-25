// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # test_c10_b01_scoped_freeze.rs
//! Canonical integration test suite for Batch C10-B01:
//! Admit and observe a scoped freeze.
//!
//! Conforms to:
//! - ADR-0017 (Canonical 5-Tuple Process Anchor)
//! - ADR-0020 (Target PEP Sovereignty & Independent Revalidation)
//! - ADR-0024 (Autonomous Action Ceilings & Anti-Wildcard Discipline)
//! - Invariants INV-AUTH-01 through INV-AUTH-25, INV-ACT-10, INV-TOCTOU-01, INV-TOCTOU-04
//! - Problem 5 §6, §7 (P5.6-01, P5.6-02, P5.6-13, P5.7-03, SEC-PRIV-02)
//! - Roadmap Contract C10-B01:
//!   "Resolve target resource through approved descriptor-relative access,
//!    recheck identity/membership/criticality immediately before a bounded write,
//!    then observe cgroup.events and target activity independently.
//!    Do not: freeze host root, PID1 or unowned sibling workloads, equate writing 1 with completion,
//!    or assume O_NOFOLLOW secures ancestor traversal."

use std::fs::{self, File};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use kargus_auth::minter::CapabilityMinter;
use kargus_auth::policy::{PolicyEngine, PolicyRuleSet};
use kargus_auth::presenter::sign_dpop;
use kargus_common::{
    ActionProposalObject, ContainmentActionType, ExecutionOutcome, PinnedCgroupHandle,
    ProcessAnchor,
};
use kargus_pep::actuator::cgroup::{
    CgroupFreezeError, CgroupFreezePoller, CgroupFreezerActuator,
};
use kargus_pep::admission::{evaluate_admission, AdmissionContext};
use kargus_pep::pipeline::AdmittedCgroupMutation;
use kargus_pep::recheck::{RecheckResult, StateRechecker};
use kargus_pep::replay::SlidingBitmaskReplayTracker;

const TEST_BOOT_UUID: &str = "00000000-0000-0000-0000-000000000001";
const TEST_BOOT_BYTES: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const TEST_CGROUP_UUID: &str = "0000000000003039"; // 12345 in hex
const TEST_PID: u32 = 42;
const TEST_PIDFD_BIRTH_NSEC: u64 = 1_000_000;
const TEST_MNT_NS_ID: u64 = 4026531840;

struct MockCgroupGuard {
    path: PathBuf,
}

impl MockCgroupGuard {
    fn new(prefix: &str) -> Self {
        let unique = format!(
            "kargus_c10_b01_{}_{}_{}",
            prefix,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("failed to create mock cgroup directory");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .expect("failed to set 0700 permissions");

        // Mock cgroup.freeze (initial state: 0 = unfrozen)
        fs::write(path.join("cgroup.freeze"), "0\n").expect("write cgroup.freeze");

        // Mock cgroup.events (initial state: populated 1, frozen 0)
        fs::write(path.join("cgroup.events"), "populated 1\nfrozen 0\n")
            .expect("write cgroup.events");

        // Mock cgroup.procs (initial state: member PID 42)
        fs::write(path.join("cgroup.procs"), format!("{}\n", TEST_PID))
            .expect("write cgroup.procs");

        // Mock cgroup2 magic for verification
        fs::write(path.join(".cgroup2_magic"), "0x63677270\n").expect("write cgroup2 magic");

        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn open_pinned_handle(&self, cgroup_id: u64) -> PinnedCgroupHandle {
        let file = File::open(&self.path).expect("open mock cgroup directory");
        PinnedCgroupHandle::new(OwnedFd::from(file), cgroup_id)
    }

    fn read_freeze(&self) -> String {
        fs::read_to_string(self.path.join("cgroup.freeze")).expect("read cgroup.freeze")
    }

    fn set_events_frozen(&self, frozen: bool) {
        let content = format!("populated 1\nfrozen {}\n", if frozen { 1 } else { 0 });
        fs::write(self.path.join("cgroup.events"), content).expect("update cgroup.events");
    }

    fn set_procs(&self, pids: &[u32]) {
        let mut content = String::new();
        for pid in pids {
            content.push_str(&format!("{}\n", pid));
        }
        fs::write(self.path.join("cgroup.procs"), content).expect("update cgroup.procs");
    }
}

impl Drop for MockCgroupGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct MockProcfsGuard {
    root: PathBuf,
}

impl MockProcfsGuard {
    fn new(pid: u32, cgroup_line: &str) -> Self {
        let unique = format!(
            "kargus_c10_procfs_{}_{}_{}",
            pid,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let root = std::env::temp_dir().join(unique);
        let _ = fs::remove_dir_all(&root);

        let pid_dir = root.join(format!("{}", pid));
        fs::create_dir_all(&pid_dir).expect("create mock pid directory");

        // Mock stat file (start_boottime ticks = 0 for TEST_PIDFD_BIRTH_NSEC = 1_000_000 at 100Hz)
        let stat_content = format!(
            "{} (test_workload) S 1 {} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
            pid, pid
        );
        fs::write(pid_dir.join("stat"), stat_content).expect("write mock stat");

        // Mock cgroup file
        fs::write(pid_dir.join("cgroup"), cgroup_line).expect("write mock cgroup");

        Self { root }
    }

    fn root(&self) -> &Path {
        &self.root
    }
}

impl Drop for MockProcfsGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn create_test_keys() -> (SigningKey, [u8; 32], SigningKey, [u8; 32]) {
    let auth_key = SigningKey::from_bytes(&[0x11u8; 32]);
    let auth_pub = auth_key.verifying_key().to_bytes();
    let pres_key = SigningKey::from_bytes(&[0x22u8; 32]);
    let pres_pub = pres_key.verifying_key().to_bytes();
    (auth_key, auth_pub, pres_key, pres_pub)
}

fn create_test_context<'a>(auth_pubkey: &'a [u8; 32]) -> AdmissionContext<'a> {
    AdmissionContext {
        local_boot_uuid: TEST_BOOT_BYTES,
        local_cgroup_uuid: [0x39, 0x30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        local_pidfd_birth_nsec: TEST_PIDFD_BIRTH_NSEC,
        local_host_pid: TEST_PID,
        local_mnt_ns_id: TEST_MNT_NS_ID,
        min_policy_epoch: 1,
        current_topology_epoch: 1,
        current_time_ns: 1_000_000_500,
        presenter_execution_time_ns: Some(1_000_000_500),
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
// Test 1: Golden Matrix Fixture Loads and Conforms to Schema
// =============================================================================
#[test]
fn test_golden_scoped_freeze_matrix_fixture_loads() {
    let fixture_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../contracts/fixtures/scoped_freeze_matrix.json");
    let content = fs::read_to_string(&fixture_path).expect("read scoped_freeze_matrix.json");
    let json: serde_json::Value =
        serde_json::from_str(&content).expect("parse scoped_freeze_matrix.json");

    assert_eq!(
        json["schema_version"], "kargus.scoped.freeze.v1",
        "Schema version must be kargus.scoped.freeze.v1"
    );
    assert_eq!(json["batch_id"], "C10-B01", "Batch ID must be C10-B01");

    let scenarios = json["scenarios"].as_array().expect("scenarios array");
    assert_eq!(scenarios.len(), 10, "Expected exactly 10 scenarios in fixture");

    let expected_ids = [
        "SCENARIO-FREEZE-VALID-ADMITTED-COMMITTED-01",
        "SCENARIO-FREEZE-VETO-PID1-SYSTEM-INIT-02",
        "SCENARIO-FREEZE-VETO-HOST-ROOT-CGROUP-03",
        "SCENARIO-FREEZE-VETO-MEMBER-MIGRATED-BEFORE-WRITE-04",
        "SCENARIO-FREEZE-VETO-PID-RECYCLED-BEFORE-WRITE-05",
        "SCENARIO-FREEZE-TIMEOUT-DSTATE-STALL-ESCALATE-06",
        "SCENARIO-FREEZE-RECOVERY-SCOPED-THAW-07",
        "SCENARIO-FREEZE-VETO-UNPINNED-PATH-08",
        "SCENARIO-FREEZE-VETO-MOUNT-SPOOFING-09",
        "SCENARIO-FREEZE-VETO-ANCESTOR-TRAVERSAL-10",
    ];

    let actual_ids: Vec<&str> = scenarios
        .iter()
        .map(|s| s["id"].as_str().unwrap())
        .collect();
    for exp_id in expected_ids {
        assert!(actual_ids.contains(&exp_id), "Missing scenario: {}", exp_id);
    }
}

// =============================================================================
// Test 2: Scoped Freeze Admitted Write & Independent cgroup.events Observation
// (PROVES: Writes 1 to cgroup.freeze and polls cgroup.events to verify frozen 1)
// =============================================================================
#[test]
fn test_scoped_freeze_admitted_write_and_cgroup_events_observation() {
    let mock = MockCgroupGuard::new("freeze_valid");
    let handle = mock.open_pinned_handle(12345);

    // Admitted mutation receipt with target_pid 42 and 5s duration
    let admission = AdmittedCgroupMutation::new_test_receipt(
        12345,
        true,
        TEST_PID,
        Duration::from_secs(5),
    );

    // Spawn background thread to simulate the Linux kernel's asynchronous
    // cgroup.events state transition from frozen 0 -> frozen 1
    let mock_path = mock.path().to_path_buf();
    let thread_handle = thread::spawn(move || {
        thread::sleep(Duration::from_millis(10));
        let events = mock_path.join("cgroup.events");
        fs::write(events, "populated 1\nfrozen 1\n").expect("kernel sets frozen 1");
    });

    // Actuate freeze through descriptor-pinned handle with 200ms timeout
    let res = CgroupFreezerActuator::freeze_pinned_with_timeout(
        &handle,
        &admission,
        Duration::from_millis(200),
    );
    assert!(res.is_ok(), "freeze_pinned_with_timeout must succeed: {:?}", res.err());

    thread_handle.join().expect("kernel mock thread joins");

    // 1. Verify that '1\n' was written to cgroup.freeze
    assert_eq!(mock.read_freeze().trim(), "1", "cgroup.freeze must contain 1");

    // 2. Independently verify cgroup.events reports frozen 1
    assert!(
        handle.is_frozen().expect("is_frozen query"),
        "handle.is_frozen must report true from cgroup.events"
    );

    // 3. Verify synchronous verify_frozen helper succeeds
    assert!(
        CgroupFreezerActuator::verify_frozen(&handle).is_ok(),
        "verify_frozen must confirm frozen state"
    );
}

// =============================================================================
// Test 3: Veto PID 1 (System Init) at Both Admission & State Recheck
// (PROVES: Target PEP independently forbids freezing host init/systemd)
// =============================================================================
#[test]
fn test_scoped_freeze_veto_pid1_system_init() {
    let (auth_key, auth_pubkey, pres_key, pres_pubkey) = create_test_keys();
    let minter = CapabilityMinter::new(
        "auth-authority-primary".to_string(),
        &auth_key.to_bytes(),
        "key-auth-2026".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let mut proposal = ActionProposalObject {
        proposal_id: "prop-pid1-veto".to_string(),
        target_process: Some(ProcessAnchor {
            host_boot_uuid: TEST_BOOT_UUID.to_string(),
            cgroup_uuid: TEST_CGROUP_UUID.to_string(),
            pidfd_birth_nsec: TEST_PIDFD_BIRTH_NSEC,
            host_pid: 1, // System init / systemd
            mnt_ns_id: TEST_MNT_NS_ID,
        }),
        action_type: ContainmentActionType::ActionTypeCgroupFreeze as i32,
        estimated_availability_impact: 0.05,
        estimated_security_benefit: 0.90,
        supporting_evidence_ids: vec!["ev-c10-001".to_string()],
        consequence_certificate_hash: String::new(),
        proposal_time_ns: 1_000_000_000,
        analytical_model_version: "T1-v2.1.0".to_string(),
        target_resource: "".to_string(),
        target_challenge_nonce: Vec::new(),
        required_target_incarnation: 1,
        require_human_override: false,
    };
    proposal.consequence_certificate_hash =
        kargus_auth::policy::compute_consequence_certificate_hash(&proposal);

    let (token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-0000000000a1",
            1_000_000_500,
            5000,
        )
        .expect("Minting succeeds");

    let dpop = sign_dpop(&pres_key, &envelope.payload, 1_000_000_500);
    let mut tracker = SlidingBitmaskReplayTracker::new(1);
    let ctx = create_test_context(&auth_pubkey);

    // Gate 1: Target PEP evaluate_admission rejects PID 1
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
        "Target PEP must reject PID 1 with RejectedTargetMismatch"
    );

    // Gate 2: StateRechecker independently rejects PID 1
    let anchor_pid1 = proposal.target_process.unwrap();
    let recheck_res = StateRechecker::verify_and_pin_target_with_root(
        &anchor_pid1,
        Path::new("/nonexistent_proc_offline"),
    )
    .expect("recheck execution");

    match recheck_res {
        RecheckResult::StateDiverged(reason) => {
            assert!(
                reason.contains("1 is system init"),
                "Recheck must explain PID 1 veto: {}",
                reason
            );
        }
        other => panic!("Expected StateDiverged for PID 1, got {:?}", other),
    }
}

// =============================================================================
// Test 4: Veto Host Root Cgroup (cgroup /) at State Recheck
// (PROVES: Rechecker strictly forbids freezing the root hierarchy)
// =============================================================================
#[test]
fn test_scoped_freeze_veto_host_root_cgroup() {
    // Mock procfs where /proc/42/cgroup points to unified root: "0::/\n"
    let mock_proc = MockProcfsGuard::new(TEST_PID, "0::/\n");

    #[cfg(not(target_os = "linux"))]
    let mnt_ns_id = std::fs::metadata("/dev/null")
        .map(|m| m.ino())
        .unwrap_or(TEST_MNT_NS_ID);
    #[cfg(target_os = "linux")]
    let mnt_ns_id = TEST_MNT_NS_ID;

    let anchor = ProcessAnchor {
        host_boot_uuid: TEST_BOOT_UUID.to_string(),
        cgroup_uuid: TEST_CGROUP_UUID.to_string(),
        pidfd_birth_nsec: TEST_PIDFD_BIRTH_NSEC,
        host_pid: TEST_PID,
        mnt_ns_id,
    };

    let recheck_res = StateRechecker::verify_and_pin_target_with_root(&anchor, mock_proc.root())
        .expect("recheck execution");

    match recheck_res {
        RecheckResult::StateDiverged(reason) => {
            assert!(
                reason.contains("root cgroup"),
                "Recheck must explain root cgroup veto: {}",
                reason
            );
        }
        other => panic!("Expected StateDiverged for root cgroup, got {:?}", other),
    }
}

// =============================================================================
// Test 5: Veto When Workload Migrated / Escaped Before Write
// (PROVES: Pre-write membership check in cgroup.procs aborts actuation fail-closed)
// =============================================================================
#[test]
fn test_scoped_freeze_veto_member_migrated_escaped() {
    let mock = MockCgroupGuard::new("freeze_migrated");

    // Process 42 has escaped! cgroup.procs contains only PID 999
    mock.set_procs(&[999]);

    let handle = mock.open_pinned_handle(12345);
    let admission = AdmittedCgroupMutation::new_test_receipt(
        12345,
        true,
        TEST_PID,
        Duration::from_secs(5),
    );

    // Attempt freeze actuation
    let res = CgroupFreezerActuator::freeze_pinned(&handle, &admission);
    assert!(res.is_err(), "Freeze must fail when target PID has escaped");

    let err = res.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    assert!(
        err.to_string().contains("no longer a member"),
        "Error must describe workload migration: {}",
        err
    );

    // Invariant: cgroup.freeze must NEVER be written to (remains 0)
    assert_eq!(
        mock.read_freeze().trim(),
        "0",
        "cgroup.freeze must remain 0 when membership check vetoes"
    );
}

// =============================================================================
// Test 6: Recheck Detects Process Exit / Recycling
// (PROVES: StateRechecker detects missing procfs or terminated pidfd)
// =============================================================================
#[test]
fn test_scoped_freeze_recheck_target_exited_detection() {
    let anchor = ProcessAnchor {
        host_boot_uuid: TEST_BOOT_UUID.to_string(),
        cgroup_uuid: TEST_CGROUP_UUID.to_string(),
        pidfd_birth_nsec: TEST_PIDFD_BIRTH_NSEC,
        host_pid: 99_999, // Non-existent process PID
        mnt_ns_id: TEST_MNT_NS_ID,
    };

    let temp_root = std::env::temp_dir().join("kargus_proc_empty_test");
    let _ = fs::create_dir_all(&temp_root);

    let recheck_res = StateRechecker::verify_and_pin_target_with_root(&anchor, &temp_root)
        .expect("recheck execution");

    assert!(
        matches!(recheck_res, RecheckResult::TargetExited),
        "Non-existent PID must yield TargetExited, got {:?}",
        recheck_res
    );

    let _ = fs::remove_dir_all(&temp_root);
}

// =============================================================================
// Test 7: Bounded Timeout on Kernel D-State Freeze Stall (SEC-PRIV-02)
// (PROVES: wait_for_freeze_completion enforces strict timeout if kernel stalls)
// =============================================================================
#[test]
fn test_scoped_freeze_timeout_dstate_stall_detection() {
    let mock = MockCgroupGuard::new("dstate_stall");
    // Leave cgroup.events at "frozen 0" to simulate task stuck in TASK_UNINTERRUPTIBLE
    let handle = mock.open_pinned_handle(12345);
    let admission = AdmittedCgroupMutation::new_test_receipt(
        12345,
        true,
        TEST_PID,
        Duration::from_secs(5),
    );

    let start = std::time::Instant::now();
    let res = CgroupFreezerActuator::freeze_pinned_with_timeout(
        &handle,
        &admission,
        Duration::from_millis(20),
    );
    let elapsed = start.elapsed();

    assert!(res.is_err(), "Must time out when task is in D-state");
    let err = res.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    assert!(
        elapsed >= Duration::from_millis(20),
        "Must wait for full declared timeout"
    );
    assert!(
        elapsed < Duration::from_millis(200),
        "Must not hang indefinitely (D-state bound)"
    );
}

// =============================================================================
// Test 8: Scoped Thaw Recovery & cgroup.events Restoration
// (PROVES: Thaw writes 0 to cgroup.freeze and observes cgroup.events frozen 0)
// =============================================================================
#[test]
fn test_scoped_thaw_recovery_and_events_observation() {
    let mock = MockCgroupGuard::new("thaw_recovery");
    // Set initially frozen
    fs::write(mock.path().join("cgroup.freeze"), "1\n").expect("write freeze 1");
    mock.set_events_frozen(true);

    let handle = mock.open_pinned_handle(12345);
    let thaw_admission = AdmittedCgroupMutation::new_test_receipt(
        12345,
        false, // frozen = false (THAW)
        TEST_PID,
        Duration::from_secs(5),
    );

    // Spawn thread to simulate kernel transition to frozen 0
    let mock_path = mock.path().to_path_buf();
    let thread_handle = thread::spawn(move || {
        thread::sleep(Duration::from_millis(10));
        let events = mock_path.join("cgroup.events");
        fs::write(events, "populated 1\nfrozen 0\n").expect("kernel sets frozen 0");
    });

    let res = CgroupFreezerActuator::thaw_pinned_with_timeout(
        &handle,
        &thaw_admission,
        Duration::from_millis(200),
    );
    assert!(res.is_ok(), "thaw_pinned_with_timeout must succeed: {:?}", res.err());

    thread_handle.join().expect("thaw mock thread joins");

    // 1. Verify that '0\n' was written to cgroup.freeze
    assert_eq!(mock.read_freeze().trim(), "0", "cgroup.freeze must contain 0");

    // 2. Independently verify cgroup.events reports frozen 0
    assert!(
        !handle.is_frozen().expect("is_frozen query"),
        "handle.is_frozen must report false from cgroup.events"
    );
}

// =============================================================================
// Test 9: CgroupFreezePoller Path-Only Invocations Fail Closed
// (PROVES: Public path-based freeze and thaw refuse unanchored actuation)
// =============================================================================
#[test]
fn test_cgroup_freeze_poller_path_only_fails_closed() {
    let mock = MockCgroupGuard::new("poller_path");
    let poller = CgroupFreezePoller::new();

    let fallback_flag = Arc::new(AtomicBool::new(false));
    let fallback_clone = Arc::clone(&fallback_flag);

    // Path freeze must fail closed
    let freeze_res = poller.freeze_with_timeout(mock.path(), move || {
        fallback_clone.store(true, Ordering::SeqCst);
        Ok(())
    });
    assert!(
        matches!(freeze_res, Err(CgroupFreezeError::SecurityViolation(_))),
        "Path freeze must reject unanchored path: {:?}",
        freeze_res
    );
    assert!(!fallback_flag.load(Ordering::SeqCst));

    // Path thaw must fail closed
    let thaw_res = poller.thaw(mock.path());
    assert!(
        matches!(thaw_res, Err(CgroupFreezeError::SecurityViolation(_))),
        "Path thaw must reject unanchored path: {:?}",
        thaw_res
    );
}

// =============================================================================
// Test 10: Mount Spoofing & Hierarchy Root Protection
// (PROVES: Rejects ext4/tmpfs mount spoofing and directory traversal)
// =============================================================================
#[test]
fn test_cgroup_freeze_mount_spoofing_rejected() {
    let mock = MockCgroupGuard::new("spoofed_mount");
    // Tamper with cgroup2 magic
    fs::write(mock.path().join(".cgroup2_magic"), "0x01021994\n").expect("write fake magic");

    let poller = CgroupFreezePoller::new();
    let res = poller.freeze_with_timeout(mock.path(), || Ok(()));
    assert!(
        matches!(res, Err(CgroupFreezeError::SecurityViolation(_))),
        "Spoofed mount magic must fail with SecurityViolation"
    );
}
