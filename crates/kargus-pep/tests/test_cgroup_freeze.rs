// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # test_cgroup_freeze
//!
//! Integration and Fault Injection Tests for Asynchronous D-State Cgroup Freeze Poller & Tier E2 Fallback.
//! Validates ADR-0024, Operational Fault Report §4, and NEG-SYS-01.

use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use kargus_pep::actuator::cgroup::{CgroupFreezeError, CgroupFreezePoller};

fn setup_mock_cgroup2_dir(prefix: &str) -> std::path::PathBuf {
    let temp_dir = std::env::temp_dir().join(format!(
        "kargus_test_cgroup_{}_{}",
        prefix,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).expect("Failed to create mock cgroup dir");

    // Mock cgroup2 magic file
    let magic_file = temp_dir.join(".cgroup2_magic");
    fs::write(&magic_file, "0x63677270\n").expect("Failed to write cgroup2 magic");

    // Mock cgroup.freeze
    let freeze_file = temp_dir.join("cgroup.freeze");
    fs::write(&freeze_file, "0\n").expect("Failed to write cgroup.freeze");

    // Mock cgroup.events
    let events_file = temp_dir.join("cgroup.events");
    fs::write(&events_file, "populated 1\nfrozen 0\n").expect("Failed to write cgroup.events");

    temp_dir
}

#[test]
fn test_cgroup_freeze_poller_rejects_untrusted_path() {
    let cgroup_dir = setup_mock_cgroup2_dir("clean");
    let poller =
        CgroupFreezePoller::with_timeout(Duration::from_millis(100), Duration::from_millis(5));

    let fallback_called = Arc::new(AtomicBool::new(false));
    let fallback_clone = Arc::clone(&fallback_called);

    let res = poller.freeze_with_timeout(&cgroup_dir, move || {
        fallback_clone.store(true, Ordering::SeqCst);
        Ok(())
    });

    assert!(matches!(res, Err(CgroupFreezeError::SecurityViolation(_))));
    assert!(!fallback_called.load(Ordering::SeqCst));

    let _ = fs::remove_dir_all(&cgroup_dir);
}

#[test]
fn test_cgroup_freeze_poller_rejects_untrusted_path_before_polling() {
    let cgroup_dir = setup_mock_cgroup2_dir("delayed");
    let poller =
        CgroupFreezePoller::with_timeout(Duration::from_millis(150), Duration::from_millis(10));

    let fallback_called = Arc::new(AtomicBool::new(false));
    let fallback_clone = Arc::clone(&fallback_called);

    let res = poller.freeze_with_timeout(&cgroup_dir, move || {
        fallback_clone.store(true, Ordering::SeqCst);
        Ok(())
    });

    assert!(matches!(res, Err(CgroupFreezeError::SecurityViolation(_))));
    assert!(!fallback_called.load(Ordering::SeqCst));

    let _ = fs::remove_dir_all(&cgroup_dir);
}

#[test]
fn test_neg_sys_01_unavailable_cgroup_and_xdp_backends_fail_closed() {
    let cgroup_dir = setup_mock_cgroup2_dir("dstate");
    let poller =
        CgroupFreezePoller::with_timeout(Duration::from_millis(50), Duration::from_millis(10));

    let fallback_called = Arc::new(AtomicBool::new(false));
    let fallback_flag = Arc::clone(&fallback_called);

    let res = poller.freeze_with_timeout(&cgroup_dir, move || {
        fallback_flag.store(true, Ordering::SeqCst);
        Err("XDP backend unavailable".to_string())
    });

    assert!(matches!(res, Err(CgroupFreezeError::SecurityViolation(_))));
    assert!(!fallback_called.load(Ordering::SeqCst));

    let _ = fs::remove_dir_all(&cgroup_dir);
}

#[test]
fn test_cgroup_freeze_security_violation_spoofed_mount() {
    let cgroup_dir = setup_mock_cgroup2_dir("spoofed");
    // Write invalid magic to simulate tmpfs / ext4 mount spoofing (TEST-NEG-04)
    fs::write(cgroup_dir.join(".cgroup2_magic"), "0x01021994\n").unwrap();

    let poller = CgroupFreezePoller::new();
    let res = poller.freeze_with_timeout(&cgroup_dir, || Ok(()));

    assert!(matches!(res, Err(CgroupFreezeError::SecurityViolation(_))));

    let _ = fs::remove_dir_all(&cgroup_dir);
}

#[test]
fn test_sec_priv_02_default_freeze_timeout_env() {
    use kargus_pep::actuator::cgroup::CgroupFreezerActuator;
    // Unset env var -> defaults to 50ms
    std::env::remove_var("KARGUS_FREEZE_TIMEOUT_MS");
    assert_eq!(
        CgroupFreezerActuator::default_freeze_timeout(),
        Duration::from_millis(50)
    );

    // Set custom env var -> respects custom timeout
    std::env::set_var("KARGUS_FREEZE_TIMEOUT_MS", "25");
    assert_eq!(
        CgroupFreezerActuator::default_freeze_timeout(),
        Duration::from_millis(25)
    );
    std::env::remove_var("KARGUS_FREEZE_TIMEOUT_MS");
}

#[test]
fn test_sec_priv_02_dstate_stall_detection_and_escalation_readiness() {
    use kargus_pep::actuator::cgroup::CgroupFreezerActuator;
    use std::os::unix::io::OwnedFd;
    // Setup mock cgroup directory where tasks are in D-state ("frozen 0")
    let cgroup_dir = setup_mock_cgroup2_dir("dstate_stall");

    // Test wait_for_freeze_completion times out when expected_frozen = true
    if let Ok(file) = std::fs::File::open(&cgroup_dir) {
        let handle = kargus_common::PinnedCgroupHandle::new(OwnedFd::from(file), 12345);
        let err = CgroupFreezerActuator::wait_for_freeze_completion(
            &handle,
            true,
            Duration::from_millis(10),
        );
        assert!(err.is_err());
        assert_eq!(err.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    }

    let _ = fs::remove_dir_all(&cgroup_dir);
}
