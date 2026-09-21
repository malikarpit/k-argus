// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # test_cgroup_freeze
//!
//! Integration and Fault Injection Tests for Asynchronous D-State Cgroup Freeze Poller & Tier E2 Fallback.
//! Validates ADR-0024, Operational Fault Report §4, and NEG-SYS-01.

use std::fs;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use kargus_pep::actuator::cgroup::{
    CgroupFreezeError, CgroupFreezePoller, FreezeResult,
};
use kargus_pep::actuator::xdp::{
    IpPrefix, ThreatReason, XdpAction, XdpActuator,
};

fn setup_mock_cgroup2_dir(prefix: &str) -> std::path::PathBuf {
    let temp_dir = std::env::temp_dir().join(format!("kargus_test_cgroup_{}_{}", prefix, std::process::id()));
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
fn test_cgroup_freeze_poller_clean_freeze() {
    let cgroup_dir = setup_mock_cgroup2_dir("clean");
    let poller = CgroupFreezePoller::with_timeout(Duration::from_millis(100), Duration::from_millis(5));

    // Simulate task entering frozen state immediately
    let events_file = cgroup_dir.join("cgroup.events");
    fs::write(&events_file, "populated 1\nfrozen 1\n").unwrap();

    let fallback_called = Arc::new(AtomicBool::new(false));
    let fallback_clone = Arc::clone(&fallback_called);

    let res = poller.freeze_with_timeout(&cgroup_dir, move || {
        fallback_clone.store(true, Ordering::SeqCst);
        Ok(())
    }).expect("Freeze failed");

    assert_eq!(res, FreezeResult::Frozen);
    assert!(!fallback_called.load(Ordering::SeqCst), "Fallback must NOT be called on clean freeze");

    // Verify cgroup.freeze contains "1"
    let content = fs::read_to_string(cgroup_dir.join("cgroup.freeze")).unwrap();
    assert_eq!(content.trim(), "1");

    // Verify thaw
    poller.thaw(&cgroup_dir).expect("Thaw failed");
    let content_thaw = fs::read_to_string(cgroup_dir.join("cgroup.freeze")).unwrap();
    assert_eq!(content_thaw.trim(), "0");

    let _ = fs::remove_dir_all(&cgroup_dir);
}

#[test]
fn test_cgroup_freeze_delayed_freeze_within_timeout() {
    let cgroup_dir = setup_mock_cgroup2_dir("delayed");
    let poller = CgroupFreezePoller::with_timeout(Duration::from_millis(150), Duration::from_millis(10));

    // Spawn background thread to simulate delayed kernel freeze after 25ms
    let events_path = cgroup_dir.join("cgroup.events");
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(25));
        let _ = fs::write(&events_path, "populated 1\nfrozen 1\n");
    });

    let fallback_called = Arc::new(AtomicBool::new(false));
    let fallback_clone = Arc::clone(&fallback_called);

    let res = poller.freeze_with_timeout(&cgroup_dir, move || {
        fallback_clone.store(true, Ordering::SeqCst);
        Ok(())
    }).expect("Freeze failed");

    assert_eq!(res, FreezeResult::Frozen);
    assert!(!fallback_called.load(Ordering::SeqCst));

    let _ = fs::remove_dir_all(&cgroup_dir);
}

#[test]
fn test_neg_sys_01_d_state_freeze_hang_timeout_and_xdp_escalation() {
    // NEG-SYS-01: Task is stuck in TASK_UNINTERRUPTIBLE (D-state); cgroup.events remains frozen 0
    let cgroup_dir = setup_mock_cgroup2_dir("dstate");
    let poller = CgroupFreezePoller::with_timeout(Duration::from_millis(50), Duration::from_millis(10));

    // Setup Day 22 XDP Actuator to verify Tier E2 fallback escalation
    let xdp_actuator = Arc::new(XdpActuator::new("eth0").expect("XDP init failed"));
    let target_ip = Ipv4Addr::new(198, 51, 100, 77);
    let now = 1_000_000_000u64;
    let lease = now + 30_000_000_000; // 30s lease

    let xdp_clone = Arc::clone(&xdp_actuator);
    let fallback_called = Arc::new(AtomicBool::new(false));
    let fallback_flag = Arc::clone(&fallback_called);

    let res = poller.freeze_with_timeout(&cgroup_dir, move || {
        fallback_flag.store(true, Ordering::SeqCst);
        // Actuate Day 22 Tier E2 line-rate XDP packet drop on suspect workload
        xdp_clone.block_ip(IpPrefix::host(target_ip), ThreatReason::FloodAttack, lease, now)
            .map_err(|e| e.to_string())
    }).expect("Freeze execution failed");

    assert_eq!(res, FreezeResult::TimedOutEscalatedToNetworkDrop);
    assert!(fallback_called.load(Ordering::SeqCst), "Fallback network drop MUST be invoked on timeout");

    // Assert that target IP is now blocked at line rate by XDP
    assert!(xdp_actuator.is_blocked(target_ip, now));
    assert_eq!(xdp_actuator.simulate_packet(target_ip, 64, now), XdpAction::Drop);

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
fn test_cgroup_thaw_security_violation_spoofed_mount() {
    let cgroup_dir = setup_mock_cgroup2_dir("thaw_spoofed");
    // Write invalid magic to simulate tmpfs / ext4 mount spoofing (TEST-NEG-04)
    fs::write(cgroup_dir.join(".cgroup2_magic"), "0x01021994\n").unwrap();

    let poller = CgroupFreezePoller::new();
    let res = poller.thaw(&cgroup_dir);

    assert!(matches!(res, Err(CgroupFreezeError::SecurityViolation(_))));

    let _ = fs::remove_dir_all(&cgroup_dir);
}

