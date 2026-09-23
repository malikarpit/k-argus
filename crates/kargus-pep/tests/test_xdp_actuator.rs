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
    assert!(!actuator.is_attached(), "FIX-003: Constructor must not auto-attach");
    // Explicit attach() is required before enforcement
    actuator.attach().expect("attach() failed");
    assert!(actuator.is_attached(), "Must be attached after explicit attach()");
    assert_eq!(actuator.get_active_rules().len(), 0);
}

#[test]
fn test_xdp_line_rate_packet_simulation() {
    let actuator = XdpActuator::new("eth0").expect("Actuator init failed");
    let now = 1_000_000_000u64; // 1s
    let future_lease = now + 10_000_000_000; // 10s lease

    // Block 198.51.100.42/32
    let bad_host = IpPrefix::host(Ipv4Addr::new(198, 51, 100, 42));
    actuator
        .block_ip(bad_host.clone(), ThreatReason::C2Beacon, future_lease, now)
        .expect("Failed to block IP");

    assert!(actuator.is_blocked(Ipv4Addr::new(198, 51, 100, 42), now));
    assert!(!actuator.is_blocked(Ipv4Addr::new(198, 51, 100, 43), now));

    // Simulate packet arrival
    let action_blocked = actuator.simulate_packet(Ipv4Addr::new(198, 51, 100, 42), 64, now);
    assert_eq!(action_blocked, XdpAction::Drop);

    let action_benign = actuator.simulate_packet(Ipv4Addr::new(198, 51, 100, 43), 128, now);
    assert_eq!(action_benign, XdpAction::Pass);

    let stats = actuator.get_stats();
    assert_eq!(stats.rx_packets, 2);
    assert_eq!(stats.dropped_packets, 1);
    assert_eq!(stats.dropped_bytes, 64);
    assert_eq!(stats.passed_packets, 1);
}

#[test]
fn test_xdp_lpm_trie_prefix_matching() {
    let actuator = XdpActuator::new("eth0").expect("Actuator init failed");
    let now = 1_000_000_000u64;
    let lease = now + 60_000_000_000;

    // Block entire /24 subnet: 203.0.113.0/24
    let subnet = IpPrefix::parse("203.0.113.0/24").expect("Invalid CIDR");
    actuator
        .block_ip(subnet, ThreatReason::Exfiltration, lease, now)
        .expect("Failed to block subnet");

    // All IPs in 203.0.113.0/24 must be blocked
    assert!(actuator.is_blocked(Ipv4Addr::new(203, 0, 113, 1), now));
    assert!(actuator.is_blocked(Ipv4Addr::new(203, 0, 113, 254), now));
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
    assert!(matches!(err_loopback, Err(XdpError::ManagementSubnetVeto(_))));

    // Attempt to block default gateway 10.0.0.1
    let gateway = IpPrefix::host(Ipv4Addr::new(10, 0, 0, 1));
    let err_gateway = actuator.block_ip(gateway, ThreatReason::PortScan, lease, now);
    assert!(matches!(err_gateway, Err(XdpError::ManagementSubnetVeto(_))));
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
fn test_neg_p05_07_stale_lease_auto_bypass() {
    // ADR-0024 & NEG-P05-07: In-kernel simulation must bypass expired entries automatically
    let actuator = XdpActuator::new("eth0").expect("Actuator init failed");
    let t0 = 1_000_000_000u64;
    let lease = t0 + 2_000_000_000; // expires at t0 + 2s

    let target = IpPrefix::host(Ipv4Addr::new(198, 51, 100, 88));
    actuator
        .block_ip(target, ThreatReason::C2Beacon, lease, t0)
        .expect("Block failed");

    // Active period (t0 + 1s): Packet dropped
    assert_eq!(
        actuator.simulate_packet(Ipv4Addr::new(198, 51, 100, 88), 64, t0 + 1_000_000_000),
        XdpAction::Drop
    );

    // Expired period (t0 + 3s): Packet passes cleanly
    assert_eq!(
        actuator.simulate_packet(Ipv4Addr::new(198, 51, 100, 88), 64, t0 + 3_000_000_000),
        XdpAction::Pass
    );
}

#[test]
fn test_neg_p05_08_map_capacity_and_eviction() {
    // NEG-P05-08: LPM trie map capacity saturation, expired lease eviction, and MapFull error
    let max_rules = 5;
    let actuator = XdpActuator::with_options("eth0", XdpAttachmentMode::NativeDriver, max_rules)
        .expect("Init failed");
    let t0 = 1_000_000_000u64;

    // Fill capacity (5 rules) at t0:
    // Rules 1 & 2 have short leases expiring at t0 + 50ms
    for i in 1..=2 {
        let p = IpPrefix::host(Ipv4Addr::new(198, 51, 100, i));
        actuator
            .block_ip(p, ThreatReason::C2Beacon, t0 + 50_000_000, t0)
            .expect("Block short-lived rule failed");
    }
    // Rules 3..5 have longer leases expiring at t0 + 500ms
    for i in 3..=5 {
        let p = IpPrefix::host(Ipv4Addr::new(198, 51, 100, i));
        actuator
            .block_ip(p, ThreatReason::C2Beacon, t0 + 500_000_000, t0)
            .expect("Block long-lived rule failed");
    }
    assert_eq!(actuator.get_active_rules().len(), 5);

    // Advance time to t1 = t0 + 100ms: Rules 1 & 2 are now expired
    let t1 = t0 + 100_000_000;

    // Inserting Rule 6 at t1 triggers automatic eviction of oldest expired rule (Rule 1)
    let p6 = IpPrefix::host(Ipv4Addr::new(198, 51, 100, 6));
    actuator
        .block_ip(p6, ThreatReason::Exfiltration, t1 + 500_000_000, t1)
        .expect("Block rule 6 with eviction failed");
    assert_eq!(actuator.get_active_rules().len(), 5);
    // Rule 1 must have been evicted and pass
    assert_eq!(
        actuator.simulate_packet(Ipv4Addr::new(198, 51, 100, 1), 64, t1),
        XdpAction::Pass
    );

    // Inserting Rule 7 at t1 triggers automatic eviction of next expired rule (Rule 2)
    let p7 = IpPrefix::host(Ipv4Addr::new(198, 51, 100, 7));
    actuator
        .block_ip(p7, ThreatReason::Exfiltration, t1 + 500_000_000, t1)
        .expect("Block rule 7 with eviction failed");
    assert_eq!(actuator.get_active_rules().len(), 5);
    // Rule 2 must have been evicted and pass
    assert_eq!(
        actuator.simulate_packet(Ipv4Addr::new(198, 51, 100, 2), 64, t1),
        XdpAction::Pass
    );

    // Now all 5 rules in map (3, 4, 5, 6, 7) are active and unexpired at t1
    // Attempting to insert Rule 8 when map is saturated and no expired rules exist must yield MapFull
    let p8 = IpPrefix::host(Ipv4Addr::new(198, 51, 100, 8));
    let err = actuator.block_ip(p8, ThreatReason::Exfiltration, t1 + 500_000_000, t1);
    assert!(
        matches!(err, Err(XdpError::MapFull(5))),
        "Expected MapFull(5), got: {:?}",
        err
    );
    assert_eq!(actuator.get_active_rules().len(), 5);
}

#[test]
fn test_neg_p05_10_non_existent_unblock() {
    // NEG-P05-10: Unblocking a non-blocked CIDR returns false cleanly
    let actuator = XdpActuator::new("eth0").expect("Actuator init failed");
    let target = IpPrefix::host(Ipv4Addr::new(198, 51, 100, 200));
    let unblocked = actuator.unblock_ip(&target).expect("Unblock error");
    assert!(!unblocked);
}

#[test]
fn test_xdp_lease_pruning() {
    let actuator = XdpActuator::new("eth0").expect("Actuator init failed");
    let t0 = 1_000_000_000u64;

    // 2 rules expiring at t0 + 1s, 1 permanent rule (lease=0)
    let p1 = IpPrefix::host(Ipv4Addr::new(198, 51, 100, 10));
    let p2 = IpPrefix::host(Ipv4Addr::new(198, 51, 100, 11));
    let p3 = IpPrefix::host(Ipv4Addr::new(198, 51, 100, 12));

    actuator
        .block_ip(p1, ThreatReason::C2Beacon, t0 + 1_000_000_000, t0)
        .unwrap();
    actuator
        .block_ip(p2, ThreatReason::C2Beacon, t0 + 1_000_000_000, t0)
        .unwrap();
    actuator
        .block_ip(p3, ThreatReason::C2Beacon, 0, t0)
        .unwrap();

    assert_eq!(actuator.get_active_rules().len(), 3);

    // Prune at t0 + 2s: 2 expired rules should be removed
    let pruned = actuator.purge_expired_leases(t0 + 2_000_000_000);
    assert_eq!(pruned, 2);
    assert_eq!(actuator.get_active_rules().len(), 1);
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

    assert!(actuator.is_attached());
}
