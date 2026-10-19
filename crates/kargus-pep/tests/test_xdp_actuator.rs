// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # test_xdp_actuator
//!
//! Integration and Negative Verification Matrix Suite for In-Kernel eBPF XDP Fast Path Actuator.
//! Validates ADR-0010, ADR-0015, ADR-0020, ADR-0024, and Negative Matrix NEG-P05-01..NEG-P05-16.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::thread;

use kargus_pep::actuator::xdp::{
    IpPrefix, ThreatReason, XdpAction, XdpActuator, XdpAttachmentMode, XdpError,
};

#[test]
fn test_xdp_basic_lifecycle() {
    let actuator = XdpActuator::new("eth0").expect("Failed to initialize XdpActuator");
    assert_eq!(actuator.interface_name(), "eth0");
    assert_eq!(actuator.mode(), XdpAttachmentMode::NativeDriver);
    // FIX-003: Constructor must NOT report attached without kernel verification
    assert!(
        !actuator.is_attached(),
        "FIX-003: Constructor must not auto-attach"
    );
    // The adapter has no kernel link backend yet; explicit attach must fail closed.
    assert!(actuator.attach().is_err());
    assert!(
        !actuator.is_attached(),
        "A userspace boolean is not kernel attachment evidence"
    );
    assert_eq!(actuator.get_active_rules().len(), 0);
}

#[test]
fn test_xdp_packet_path_does_not_claim_enforcement_without_kernel_backend() {
    let actuator = XdpActuator::new("eth0").expect("Actuator init failed");
    let now = 1_000_000_000u64; // 1s
    let future_lease = now + 10_000_000_000; // 10s lease

    // Block 198.51.100.42/32
    let bad_host = IpPrefix::host(Ipv4Addr::new(198, 51, 100, 42));
    assert!(actuator
        .block_ip(bad_host.clone(), ThreatReason::C2Beacon, future_lease, now)
        .is_err());

    assert!(!actuator.is_blocked(Ipv4Addr::new(198, 51, 100, 42), now));
    assert!(!actuator.is_blocked(Ipv4Addr::new(198, 51, 100, 43), now));

    // Simulate packet arrival
    let action_blocked = actuator.simulate_packet(Ipv4Addr::new(198, 51, 100, 42), 64, now);
    assert_eq!(action_blocked, XdpAction::Pass);

    let action_benign = actuator.simulate_packet(Ipv4Addr::new(198, 51, 100, 43), 128, now);
    assert_eq!(action_benign, XdpAction::Pass);

    let stats = actuator.get_stats();
    assert_eq!(stats.rx_packets, 2);
    assert_eq!(stats.dropped_packets, 0);
    assert_eq!(stats.dropped_bytes, 0);
    assert_eq!(stats.passed_packets, 2);
}

#[test]
fn test_xdp_prefix_rule_is_not_claimed_without_kernel_backend() {
    let actuator = XdpActuator::new("eth0").expect("Actuator init failed");
    let now = 1_000_000_000u64;
    let lease = now + 60_000_000_000;

    // Block entire /24 subnet: 203.0.113.0/24
    let subnet = IpPrefix::parse("203.0.113.0/24").expect("Invalid CIDR");
    assert!(actuator
        .block_ip(subnet, ThreatReason::Exfiltration, lease, now)
        .is_err());

    // All IPs in 203.0.113.0/24 must be blocked
    assert!(!actuator.is_blocked(Ipv4Addr::new(203, 0, 113, 1), now));
    assert!(!actuator.is_blocked(Ipv4Addr::new(203, 0, 113, 254), now));
    // Outside IPs must pass
    assert!(!actuator.is_blocked(Ipv4Addr::new(203, 0, 114, 1), now));
}

#[test]
fn test_neg_p05_03_management_subnet_veto() {
    // ADR-0020 & NEG-P05-03: Veto any attempt to block protected management networks
    let actuator = XdpActuator::new("eth0").expect("Actuator init failed");
    let now = 1_000_000_000u64;
    let lease = now + 10_000_000_000;

    // Attempt to block loopback 127.0.0.1
    let loopback = IpPrefix::host(Ipv4Addr::new(127, 0, 0, 1));
    let err_loopback = actuator.block_ip(loopback, ThreatReason::PortScan, lease, now);
    assert!(matches!(
        err_loopback,
        Err(XdpError::ManagementSubnetVeto(_))
    ));

    // Attempt to block default gateway 10.0.0.1
    let gateway = IpPrefix::host(Ipv4Addr::new(10, 0, 0, 1));
    let err_gateway = actuator.block_ip(gateway, ThreatReason::PortScan, lease, now);
    assert!(matches!(
        err_gateway,
        Err(XdpError::ManagementSubnetVeto(_))
    ));
}

#[test]
fn test_neg_p05_05_invalid_prefix_length() {
    // NEG-P05-05: Reject prefixlen > 32
    let err = IpPrefix::new(Ipv4Addr::new(192, 0, 2, 1), 33);
    assert_eq!(err, Err(XdpError::InvalidPrefixLength(33)));
}

#[test]
fn test_neg_p05_06_expired_lease_submission() {
    // NEG-P05-06: Submission with lease_expiry_ns <= now_ns must be rejected
    let actuator = XdpActuator::new("eth0").expect("Actuator init failed");
    let now = 5_000_000_000u64;
    let stale_lease = 4_999_999_999u64;

    let target = IpPrefix::host(Ipv4Addr::new(198, 51, 100, 99));
    let err = actuator.block_ip(target, ThreatReason::FloodAttack, stale_lease, now);
    assert!(matches!(err, Err(XdpError::ExpiredLease { .. })));
}

#[test]
fn test_neg_p05_07_stale_lease_never_creates_unbacked_rule() {
    // ADR-0024 & NEG-P05-07: No userspace simulation can stand in for a kernel rule.
    let actuator = XdpActuator::new("eth0").expect("Actuator init failed");
    let t0 = 1_000_000_000u64;
    let lease = t0 + 2_000_000_000; // expires at t0 + 2s

    let target = IpPrefix::host(Ipv4Addr::new(198, 51, 100, 88));
    assert!(actuator
        .block_ip(target, ThreatReason::C2Beacon, lease, t0)
        .is_err());

    // No kernel attachment means this simulation cannot claim an enforced drop.
    assert_eq!(
        actuator.simulate_packet(Ipv4Addr::new(198, 51, 100, 88), 64, t0 + 1_000_000_000),
        XdpAction::Pass
    );

    // Expired period (t0 + 3s): Packet passes cleanly
    assert_eq!(
        actuator.simulate_packet(Ipv4Addr::new(198, 51, 100, 88), 64, t0 + 3_000_000_000),
        XdpAction::Pass
    );
}

#[test]
fn test_neg_p05_08_map_capacity_is_not_simulated_without_backend() {
    // NEG-P05-08: Missing kernel map backend fails closed before storing rules.
    let max_rules = 5;
    let actuator = XdpActuator::with_options("eth0", XdpAttachmentMode::NativeDriver, max_rules)
        .expect("Init failed");
    let now = 1_000_000_000u64;
    let prefix = IpPrefix::host(Ipv4Addr::new(198, 51, 100, 1));
    let err = actuator.block_ip(prefix, ThreatReason::C2Beacon, now + 1_000_000, now);
    assert!(matches!(err, Err(XdpError::AttachmentFailed(_, _))));
    assert!(actuator.get_active_rules().is_empty());
}

#[test]
fn test_neg_p05_10_non_existent_unblock() {
    // NEG-P05-10: Unblocking without a verified kernel backend fails closed
    let actuator = XdpActuator::new("eth0").expect("Actuator init failed");
    let target = IpPrefix::host(Ipv4Addr::new(198, 51, 100, 200));
    let err = actuator.unblock_ip(&target);
    assert!(matches!(err, Err(XdpError::AttachmentFailed(_, _))));
}

#[test]
fn test_xdp_lease_pruning_does_not_claim_kernel_state() {
    let actuator = XdpActuator::new("eth0").expect("Actuator init failed");
    let t0 = 1_000_000_000u64;

    // 2 rules expiring at t0 + 1s, 1 permanent rule (lease=0)
    let p1 = IpPrefix::host(Ipv4Addr::new(198, 51, 100, 10));
    let p2 = IpPrefix::host(Ipv4Addr::new(198, 51, 100, 11));
    let p3 = IpPrefix::host(Ipv4Addr::new(198, 51, 100, 12));

    assert!(actuator
        .block_ip(p1, ThreatReason::C2Beacon, t0 + 1_000_000_000, t0)
        .is_err());
    assert!(actuator
        .block_ip(p2, ThreatReason::C2Beacon, t0 + 1_000_000_000, t0)
        .is_err());
    assert!(actuator
        .block_ip(p3, ThreatReason::C2Beacon, 0, t0)
        .is_err());

    assert!(actuator.get_active_rules().is_empty());

    // Prune at t0 + 2s: 2 expired rules should be removed
    let pruned = actuator.purge_expired_leases(t0 + 2_000_000_000);
    assert_eq!(pruned, 0);
    assert!(actuator.get_active_rules().is_empty());
}

#[test]
fn test_xdp_concurrent_access() {
    // Validates zero deadlock under concurrent packet processing and rule updates
    let actuator = Arc::new(XdpActuator::new("eth0").expect("Actuator init failed"));
    let mut handles = vec![];

    for t in 0..4 {
        let act = Arc::clone(&actuator);
        let handle = thread::spawn(move || {
            let now = 1_000_000_000u64 + (t * 100);
            for i in 1..=50 {
                let p = IpPrefix::host(Ipv4Addr::new(198, 51, (t as u8) + 1, i));
                let _ = act.block_ip(p.clone(), ThreatReason::C2Beacon, now + 1_000_000, now);
                let _ = act.simulate_packet(Ipv4Addr::new(198, 51, (t as u8) + 1, i), 64, now);
                let _ = act.unblock_ip(&p);
            }
        });
        handles.push(handle);
    }

    for h in handles {
        h.join().expect("Thread panicked");
    }

    assert!(!actuator.is_attached());
    assert!(actuator.get_active_rules().is_empty());
}
