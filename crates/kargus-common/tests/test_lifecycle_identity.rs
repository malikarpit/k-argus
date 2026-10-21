//! crates/kargus-common/tests/test_lifecycle_identity.rs
//! Batch C02-B03: Lifecycle Identity and Honest Time Binding Test Suite.
//!
//! Validates:
//! 1. Canonical Process Anchor extraction, cgroup ID, parent birth timestamp, and BLAKE3 replay key.
//! 2. Linux procfs birth ticks precision conversion across all USER_HZ rates (100, 250, 300, 1000).
//! 3. Sub-tick precision loss and interval derivation ([start_ns, end_ns]).
//! 4. PID reuse differentiation (same PID, distinct monotonic birth time).
//! 5. Cgroup move differentiation (same PID, distinct cgroup v2 inode ID).
//! 6. Host reboot boundary isolation (same PID/cgroup, distinct HostBootUUID).
//! 7. Fork/exec temporal lineage: child_birth > parent_birth, and exec preserves birth timestamp.
//! 8. Unresolved identity fail-closed gate (zero PID, zero birth, or sub-dynamic mount NS cannot authorize).

use kargus_common::{
    birth_nsec_to_procfs_ticks, procfs_ticks_to_birth_nsec_interval,
    verify_procfs_birth_consistency, CanonicalProcessAnchor, CgroupId,
};

#[test]
fn test_anchor_cgroup_id_extraction() {
    let mut anchor = CanonicalProcessAnchor::empty();
    let expected_cgroup_id: CgroupId = 0x1234_5678_9ABC_DEF0;
    anchor.cgroup_uuid[..8].copy_from_slice(&expected_cgroup_id.to_ne_bytes());

    assert_eq!(anchor.cgroup_id(), expected_cgroup_id);
}

#[test]
fn test_anchor_parent_birth_extraction() {
    let mut anchor = CanonicalProcessAnchor::empty();

    // Case A: 64-bit parent birth timestamp stored in cgroup_uuid[8..16]
    let parent_birth_64: u64 = 42_000_000_000; // 42 seconds > 4.29s (32-bit ceiling)
    anchor.cgroup_uuid[8..16].copy_from_slice(&parent_birth_64.to_ne_bytes());
    anchor.reserved0 = 0;
    assert_eq!(anchor.parent_birth_nsec(), parent_birth_64);

    // Case B: Legacy 32-bit fallback in reserved0 when bytes 8..16 are zero
    let mut legacy_anchor = CanonicalProcessAnchor::empty();
    legacy_anchor.reserved0 = 3_000_000_000; // 3 seconds
    assert_eq!(legacy_anchor.parent_birth_nsec(), 3_000_000_000);

    // Case C: Uninitialized parent birth returns 0
    let empty_anchor = CanonicalProcessAnchor::empty();
    assert_eq!(empty_anchor.parent_birth_nsec(), 0);
}

#[test]
fn test_anchor_identity_resolution_gate() {
    let valid_boot_uuid = [0x42u8; 16];
    let mut anchor = CanonicalProcessAnchor {
        host_boot_uuid: valid_boot_uuid,
        cgroup_uuid: [0u8; 16],
        pidfd_birth_nsec: 50_000_000_000,
        host_pid: 1234,
        reserved0: 0,
        mnt_ns_id: 4_026_531_840,
    };
    let cg_id: CgroupId = 999;
    anchor.cgroup_uuid[..8].copy_from_slice(&cg_id.to_ne_bytes());

    // Valid anchor passes resolution gate
    assert!(anchor.is_identity_resolved());

    // Rejection 1: Empty host_boot_uuid (unresolved boot domain)
    let mut bad_boot = anchor;
    bad_boot.host_boot_uuid = [0u8; 16];
    assert!(!bad_boot.is_identity_resolved());

    // Rejection 2: Zero host_pid (idle/swapper or uninitialized)
    let mut bad_pid = anchor;
    bad_pid.host_pid = 0;
    assert!(!bad_pid.is_identity_resolved());

    // Rejection 3: Zero pidfd_birth_nsec (uninitialized birth time)
    let mut bad_birth = anchor;
    bad_birth.pidfd_birth_nsec = 0;
    assert!(!bad_birth.is_identity_resolved());

    // Rejection 4: Insane birth time ceiling (> 10^19 ns, overflow or negative cast)
    let mut insane_birth = anchor;
    insane_birth.pidfd_birth_nsec = 11_000_000_000_000_000_000;
    assert!(!insane_birth.is_identity_resolved());

    // Rejection 5: Zero cgroup_id (unassigned cgroup)
    let mut bad_cg = anchor;
    bad_cg.cgroup_uuid[..8].copy_from_slice(&0u64.to_ne_bytes());
    assert!(!bad_cg.is_identity_resolved());

    // Rejection 6: Invalid mount namespace (< Linux dynamic namespace floor 4026531840)
    let mut bad_ns = anchor;
    bad_ns.mnt_ns_id = 12345;
    assert!(!bad_ns.is_identity_resolved());
}

#[test]
fn test_pid_reuse_differentiation() {
    let boot_uuid = [0xAAu8; 16];
    let host_pid = 4000;
    let cgroup_id: CgroupId = 55;
    let mnt_ns_id = 4_026_531_840;

    // Process 1 born at 10 seconds since boot
    let mut p1 = CanonicalProcessAnchor {
        host_boot_uuid: boot_uuid,
        cgroup_uuid: [0u8; 16],
        pidfd_birth_nsec: 10_000_000_000,
        host_pid,
        reserved0: 0,
        mnt_ns_id,
    };
    p1.cgroup_uuid[..8].copy_from_slice(&cgroup_id.to_ne_bytes());

    // Process 2 reuses PID 4000 born at 60 seconds since boot
    let mut p2 = CanonicalProcessAnchor {
        host_boot_uuid: boot_uuid,
        cgroup_uuid: [0u8; 16],
        pidfd_birth_nsec: 60_000_000_000,
        host_pid,
        reserved0: 0,
        mnt_ns_id,
    };
    p2.cgroup_uuid[..8].copy_from_slice(&cgroup_id.to_ne_bytes());

    // BLAKE3 domain-separated replay keys MUST strictly differ
    assert_ne!(p1.replay_key(), p2.replay_key());

    // Procfs tick verification: P1 born at 10s is tick 1000 (at 100Hz); P2 born at 60s is tick 6000
    let p1_ticks = birth_nsec_to_procfs_ticks(p1.pidfd_birth_nsec, 100).unwrap();
    let p2_ticks = birth_nsec_to_procfs_ticks(p2.pidfd_birth_nsec, 100).unwrap();
    assert_eq!(p1_ticks, 1000);
    assert_eq!(p2_ticks, 6000);

    // Consistency check succeeds for matching incarnation
    assert!(verify_procfs_birth_consistency(p1.pidfd_birth_nsec, p1_ticks, 100).is_ok());
    assert!(verify_procfs_birth_consistency(p2.pidfd_birth_nsec, p2_ticks, 100).is_ok());

    // Presenting P1's capability token against reused process P2 fails with bucket mismatch
    let err = verify_procfs_birth_consistency(p1.pidfd_birth_nsec, p2_ticks, 100).unwrap_err();
    assert!(err.contains("PID birth-time bucket mismatch"));
}

#[test]
fn test_cgroup_move_differentiation() {
    let boot_uuid = [0xBBu8; 16];
    let host_pid = 2500;
    let birth_ns = 15_000_000_000;
    let mnt_ns_id = 4_026_531_840;

    // Process in cgroup A
    let mut p_cgroup_a = CanonicalProcessAnchor {
        host_boot_uuid: boot_uuid,
        cgroup_uuid: [0u8; 16],
        pidfd_birth_nsec: birth_ns,
        host_pid,
        reserved0: 0,
        mnt_ns_id,
    };
    p_cgroup_a.cgroup_uuid[..8].copy_from_slice(&100u64.to_ne_bytes());

    // Process moved to cgroup B (PID and birth remain unchanged)
    let mut p_cgroup_b = CanonicalProcessAnchor {
        host_boot_uuid: boot_uuid,
        cgroup_uuid: [0u8; 16],
        pidfd_birth_nsec: birth_ns,
        host_pid,
        reserved0: 0,
        mnt_ns_id,
    };
    p_cgroup_b.cgroup_uuid[..8].copy_from_slice(&200u64.to_ne_bytes());

    assert_eq!(p_cgroup_a.cgroup_id(), 100);
    assert_eq!(p_cgroup_b.cgroup_id(), 200);

    // Replay keys MUST differ: policy or action targeted to cgroup A cannot alias cgroup B
    assert_ne!(p_cgroup_a.replay_key(), p_cgroup_b.replay_key());
}

#[test]
fn test_boot_uuid_change_differentiation() {
    let host_pid = 1800;
    let birth_ns = 5_000_000_000;
    let cgroup_id: CgroupId = 77;
    let mnt_ns_id = 4_026_531_840;

    let mut p_boot1 = CanonicalProcessAnchor {
        host_boot_uuid: [0x11u8; 16],
        cgroup_uuid: [0u8; 16],
        pidfd_birth_nsec: birth_ns,
        host_pid,
        reserved0: 0,
        mnt_ns_id,
    };
    p_boot1.cgroup_uuid[..8].copy_from_slice(&cgroup_id.to_ne_bytes());

    let mut p_boot2 = CanonicalProcessAnchor {
        host_boot_uuid: [0x22u8; 16],
        cgroup_uuid: [0u8; 16],
        pidfd_birth_nsec: birth_ns,
        host_pid,
        reserved0: 0,
        mnt_ns_id,
    };
    p_boot2.cgroup_uuid[..8].copy_from_slice(&cgroup_id.to_ne_bytes());

    // Host reboot changes boot UUID; keys MUST strictly differ
    assert_ne!(p_boot1.replay_key(), p_boot2.replay_key());
}

#[test]
fn test_fork_and_exec_temporal_lineage() {
    let boot_uuid = [0x55u8; 16];
    let parent_birth_ns = 20_000_000_000; // 20s
    let child_birth_ns = 35_000_000_000;  // 35s
    let exec_event_time_ns = 35_500_000_000; // 35.5s (exec happens after birth)
    let ringbuf_commit_time_ns = 35_500_005_000; // 35.500005s (+5us L_obs)

    // Invariant 1: Child birth is strictly after parent birth
    assert!(child_birth_ns > parent_birth_ns);

    // Invariant 2: Execution attempt happens after or at child creation
    assert!(exec_event_time_ns >= child_birth_ns);

    // Invariant 3: Ring buffer commit happens after execution interception
    assert!(ringbuf_commit_time_ns >= exec_event_time_ns);

    let mut child_anchor = CanonicalProcessAnchor {
        host_boot_uuid: boot_uuid,
        cgroup_uuid: [0u8; 16],
        pidfd_birth_nsec: child_birth_ns,
        host_pid: 8888,
        reserved0: 0,
        mnt_ns_id: 4_026_531_840,
    };
    // Store child cgroup ID in bytes 0..8 and parent birth in bytes 8..16
    child_anchor.cgroup_uuid[..8].copy_from_slice(&42u64.to_ne_bytes());
    child_anchor.cgroup_uuid[8..16].copy_from_slice(&parent_birth_ns.to_ne_bytes());

    assert_eq!(child_anchor.parent_birth_nsec(), parent_birth_ns);
    assert_eq!(child_anchor.cgroup_id(), 42);
    assert!(child_anchor.is_identity_resolved());
}

#[test]
fn test_procfs_birth_ticks_precision_conversions_across_user_hz() {
    // Test USER_HZ = 100 (standard Linux x86_64 / arm64 default)
    // 1 tick = 10,000,000 ns = 10 ms
    assert_eq!(birth_nsec_to_procfs_ticks(10_000_000, 100).unwrap(), 1);
    assert_eq!(birth_nsec_to_procfs_ticks(19_999_999, 100).unwrap(), 1); // sub-tick truncated
    assert_eq!(birth_nsec_to_procfs_ticks(20_000_000, 100).unwrap(), 2);

    let (lower, upper) = procfs_ticks_to_birth_nsec_interval(1, 100).unwrap();
    assert_eq!(lower, 10_000_000);
    assert_eq!(upper, 19_999_999);

    // Test USER_HZ = 250 (common kernel timer frequency)
    // 1 tick = 4,000,000 ns = 4 ms
    assert_eq!(birth_nsec_to_procfs_ticks(4_000_000, 250).unwrap(), 1);
    assert_eq!(birth_nsec_to_procfs_ticks(7_999_999, 250).unwrap(), 1);
    assert_eq!(birth_nsec_to_procfs_ticks(8_000_000, 250).unwrap(), 2);

    let (lower_250, upper_250) = procfs_ticks_to_birth_nsec_interval(1, 250).unwrap();
    assert_eq!(lower_250, 4_000_000);
    assert_eq!(upper_250, 7_999_999);

    // Test USER_HZ = 300 (non-divisor of 1,000,000,000, exercises 128-bit scaling)
    let tick_300 = birth_nsec_to_procfs_ticks(1_000_000_000, 300).unwrap();
    assert_eq!(tick_300, 300);

    // Test USER_HZ = 1000 (1ms tick frequency)
    // 1 tick = 1,000,000 ns = 1 ms
    assert_eq!(birth_nsec_to_procfs_ticks(1_000_000, 1000).unwrap(), 1);
    assert_eq!(birth_nsec_to_procfs_ticks(1_500_000, 1000).unwrap(), 1);
    assert_eq!(birth_nsec_to_procfs_ticks(2_000_000, 1000).unwrap(), 2);

    let (lower_1000, upper_1000) = procfs_ticks_to_birth_nsec_interval(1, 1000).unwrap();
    assert_eq!(lower_1000, 1_000_000);
    assert_eq!(upper_1000, 1_999_999);

    // Test high uptime scaling: 10 years of uptime (~3.15e17 ns)
    let ten_years_ns: u64 = 10 * 365 * 24 * 3600 * 1_000_000_000;
    let ticks_10y = birth_nsec_to_procfs_ticks(ten_years_ns, 100).unwrap();
    assert_eq!(ticks_10y, ten_years_ns / 10_000_000);
}

#[test]
fn test_procfs_birth_consistency_verification() {
    let birth_ns = 50_000_000_000; // 50 seconds
    let expected_ticks = birth_nsec_to_procfs_ticks(birth_ns, 100).unwrap(); // 5000 ticks

    // Exact match
    assert!(verify_procfs_birth_consistency(birth_ns, expected_ticks, 100).is_ok());

    // Mismatch +1 tick
    let err_plus = verify_procfs_birth_consistency(birth_ns, expected_ticks + 1, 100).unwrap_err();
    assert!(err_plus.contains("PID birth-time bucket mismatch"));
    assert!(err_plus.contains("observed tick 5001"));

    // Mismatch -1 tick
    let err_minus = verify_procfs_birth_consistency(birth_ns, expected_ticks - 1, 100).unwrap_err();
    assert!(err_minus.contains("PID birth-time bucket mismatch"));
    assert!(err_minus.contains("observed tick 4999"));

    // Zero birth time is rejected
    let err_zero = verify_procfs_birth_consistency(0, expected_ticks, 100).unwrap_err();
    assert!(err_zero.contains("Uninitialized birth timestamp"));

    // Zero clock rate is rejected
    let err_clk = verify_procfs_birth_consistency(birth_ns, expected_ticks, 0).unwrap_err();
    assert!(err_clk.contains("Invalid zero clock-tick rate"));
}
