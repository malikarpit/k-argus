// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # test_bpf_backends
//! Integration and verification suite for Phase 3: Kernel Enforcement Backends.
//! Tests in-kernel BPF LSM containment (`BpfLsmActuator`) and XDP fast-path (`XdpActuator`).
//! Conforms to ADR-0003, ADR-0010, ADR-0015, ADR-0020, ADR-0024, and Problem 5 §7.

use std::net::Ipv4Addr;
use std::path::Path;

use kargus_pep::actuator::{
    ActuatorError, BpfLsmActuator, IpPrefix, KargusLpmKey, KargusLpmKeyV6, KargusXdpActionVal,
    ThreatReason, XdpAction, XdpActuator, XdpAttachmentMode, XdpError, KARGUS_DENY_EXEC,
    KARGUS_DENY_FILE, KARGUS_DENY_SOCKET,
};

#[test]
fn test_bpf_lsm_cgroup_key_and_flags_layout() {
    assert_eq!(
        std::mem::size_of::<u64>(),
        8,
        "cgroup_id key must be 8 bytes"
    );
    assert_eq!(
        std::mem::size_of::<u32>(),
        4,
        "policy_flags value must be 4 bytes"
    );

    let combined_deny = KARGUS_DENY_EXEC | KARGUS_DENY_SOCKET | KARGUS_DENY_FILE;
    assert_eq!(combined_deny, 0b111);
    assert_eq!(combined_deny & KARGUS_DENY_EXEC, KARGUS_DENY_EXEC);
    assert_eq!(combined_deny & KARGUS_DENY_SOCKET, KARGUS_DENY_SOCKET);
    assert_eq!(combined_deny & KARGUS_DENY_FILE, KARGUS_DENY_FILE);
}

#[test]
fn test_xdp_lpm_key_geometry_matches_c_abi() {
    assert_eq!(
        std::mem::size_of::<KargusLpmKey>(),
        8,
        "kargus_lpm_key must be exactly 8 bytes per C ABI"
    );

    let prefix = IpPrefix::parse("198.51.100.0/24").expect("Valid CIDR");
    let key = KargusLpmKey {
        prefixlen: prefix.prefixlen,
        addr: prefix.addr.octets(),
    };

    assert_eq!({ key.prefixlen }, 24);
    assert_eq!(key.addr, [198, 51, 100, 0]);

    // Memory dump verification: first 4 bytes must be prefixlen, next 4 bytes must be IPv4 octets
    let bytes: [u8; 8] = unsafe { std::mem::transmute(key) };
    let prefixlen_from_bytes = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    assert_eq!(prefixlen_from_bytes, 24);
    assert_eq!(&bytes[4..8], &[198, 51, 100, 0]);
}

#[test]
fn test_xdp_lpm_key_v6_geometry_matches_c_abi() {
    assert_eq!(
        std::mem::size_of::<KargusLpmKeyV6>(),
        20,
        "kargus_lpm_key_v6 must be exactly 20 bytes per C ABI"
    );

    let key = KargusLpmKeyV6 {
        prefixlen: 64,
        addr: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    };

    assert_eq!({ key.prefixlen }, 64);
    assert_eq!(key.addr[0], 0x20);
    assert_eq!(key.addr[15], 1);

    let bytes: [u8; 20] = unsafe { std::mem::transmute(key) };
    let prefixlen_from_bytes = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    assert_eq!(prefixlen_from_bytes, 64);
    assert_eq!(&bytes[4..8], &[0x20, 0x01, 0x0d, 0xb8]);
}

#[test]
fn test_xdp_action_val_geometry_matches_c_abi() {
    assert_eq!(
        std::mem::size_of::<KargusXdpActionVal>(),
        40,
        "kargus_xdp_action_val must be exactly 40 bytes per C ABI v2"
    );
    assert_eq!(
        std::mem::align_of::<KargusXdpActionVal>(),
        8,
        "kargus_xdp_action_val must be 8-byte aligned"
    );

    let val = KargusXdpActionVal {
        action: 1, // XDP_DROP
        reason_code: ThreatReason::C2Beacon as u8,
        reserved: [0; 3],
        lease_expiry_ns: 1_234_567_890,
        drop_count: 42,
        byte_count: 2048,
        abi_version: 2,
    };

    assert_eq!(val.action, 1);
    assert_eq!(val.reason_code, 1);
    assert_eq!(val.lease_expiry_ns, 1_234_567_890);
    assert_eq!(val.drop_count, 42);
    assert_eq!(val.byte_count, 2048);
    assert_eq!(val.abi_version, 2);
}

#[test]
fn test_bpf_lsm_actuator_unattached_fails_closed() {
    let actuator = BpfLsmActuator::new();

    // Must never claim attached without verified kernel handle
    assert!(!actuator.is_attached());
    assert!(!actuator.verify_attachment());

    let cgroup_id = 987654321u64;
    let flags = KARGUS_DENY_EXEC | KARGUS_DENY_SOCKET;

    // Mutating operations must fail closed
    let set_res = actuator.set_containment_flags(cgroup_id, flags);
    assert!(matches!(set_res, Err(ActuatorError::BpfError(_))));

    let get_res = actuator.get_containment_flags(cgroup_id);
    assert!(matches!(get_res, Err(ActuatorError::BpfError(_))));

    let del_res = actuator.remove_containment(cgroup_id);
    assert!(matches!(del_res, Err(ActuatorError::BpfError(_))));
}

#[test]
fn test_bpf_lsm_actuator_open_pinned_non_existent_fails_closed() {
    let dummy_pin = Path::new("/sys/fs/bpf/kargus/non_existent_test_map");
    let open_res = BpfLsmActuator::open_pinned(dummy_pin, dummy_pin);

    // Opening non-existent pinned map must fail cleanly with BpfError
    assert!(matches!(open_res, Err(ActuatorError::BpfError(_))));
}

#[test]
fn test_xdp_actuator_unattached_fails_closed() {
    let actuator = XdpActuator::new("lo").expect("Valid interface name");

    assert_eq!(actuator.interface_name(), "lo");
    assert_eq!(actuator.mode(), XdpAttachmentMode::NativeDriver);
    assert!(!actuator.is_attached());
    assert!(!actuator.verify_attachment());

    let target = IpPrefix::host(Ipv4Addr::new(198, 51, 100, 10));
    let now = 1_000_000_000u64;
    let lease = now + 5_000_000_000u64;

    // Adding block rules must fail closed when unattached
    let block_res = actuator.block_ip(target.clone(), ThreatReason::C2Beacon, lease, now);
    assert!(matches!(block_res, Err(XdpError::AttachmentFailed(_, _))));

    // Queries must return unblocked
    assert!(!actuator.is_blocked(Ipv4Addr::new(198, 51, 100, 10), now));

    // Simulated packets must pass cleanly (no false drop claims)
    let action = actuator.simulate_packet(Ipv4Addr::new(198, 51, 100, 10), 128, now);
    assert_eq!(action, XdpAction::Pass);

    // Unblocking without a verified kernel backend fails closed
    let unblock_res = actuator.unblock_ip(&target);
    assert!(matches!(unblock_res, Err(XdpError::AttachmentFailed(_, _))));

    // Detach is safe to call
    actuator.detach();
    assert!(!actuator.is_attached());
}

#[test]
fn test_xdp_actuator_open_pinned_non_existent_fails_closed() {
    let dummy_pin = Path::new("/sys/fs/bpf/kargus/non_existent_xdp_map");
    let open_res =
        kargus_pep::actuator::xdp::XdpKernelBackend::open_pinned(dummy_pin, dummy_pin, 1);

    assert!(matches!(open_res, Err(XdpError::AttachmentFailed(_, _))));
}
