// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # test_c10_b03_scoped_network.rs
//! Integration and verification suite for Roadmap Milestone C10-B03:
//! "Add a precisely scoped network effect only if in release scope."
//!
//! Conforms to:
//! - Roadmap Contract C10-B03:
//!   "Specify whether denial covers new connects, established TCP, unconnected UDP, IPv6,
//!   shared namespaces, NAT and IP reassignment; choose reviewed LSM/TC/XDP scope accordingly.
//!   Targets: PEP network/LSM adapter (crates/kargus-pep/src/actuator/xdp.rs, crates/kargus-pep/src/actuator/bpf.rs),
//!   kernel map ABI, netns workload and independent packet oracle.
//!   Do not: claim socket_connect stops existing traffic, map remote cgroup IDs to local targets,
//!   or isolate a shared host/IP prefix based only on a threat label.
//!   Done/oracle: exact traffic in scope stops, benign siblings/control/recovery traffic remains within policy;
//!   expiry/release and partial map-update failures preserve truthful shadow state.
//!   Dependency/rollback: B01–B02 plus specific capability scope; remove only the exact admitted rule under authorized recovery."
//! - ADR-0003, ADR-0010, ADR-0015, ADR-0017, ADR-0020, ADR-0024
//! - Invariants INV-AUTH-01, INV-AUTH-03, INV-AUTH-05, INV-ACT-10, P5.7-01..16, SEC-PRIV-02, SEC-TOCTOU-04

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::str::FromStr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use kargus_common::{ActionProposalObject, ContainmentActionType, ExecutionOutcome, ProcessAnchor};
use kargus_pep::actuator::recovery::{
    DurableNetworkLeaseJournal, LeaseState, NetworkContainmentLeaseRecord,
    NetworkRecoverySupervisor,
};
use kargus_pep::actuator::xdp::{
    default_protected_ipv4_subnets, default_protected_ipv6_subnets, DenialMechanismScope,
    IpNetworkScope, IpPrefix, IpPrefixV6, ThreatReason, XdpAction, XdpActuator, XdpError,
};
use kargus_pep::admission::{evaluate_admission, AdmissionContext};
use kargus_pep::recheck::{RecheckResult, StateRechecker};
use kargus_pep::replay::SlidingBitmaskReplayTracker;
use serde_json::Value;

static TEST_COUNTER: AtomicU32 = AtomicU32::new(1);

fn unique_test_dir(prefix: &str) -> std::path::PathBuf {
    let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!("{}_{}_{}", prefix, std::process::id(), id));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).expect("Failed to create test dir");
    path
}

#[test]
fn test_golden_scoped_network_matrix_fixture_loads() {
    let fixture_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("contracts/fixtures/scoped_network_effect_matrix.json");

    assert!(
        fixture_path.exists(),
        "Fixture file missing: {}",
        fixture_path.display()
    );

    let content = fs::read_to_string(&fixture_path).expect("Failed to read fixture");
    let json: Value = serde_json::from_str(&content).expect("Invalid JSON in fixture");

    assert_eq!(
        json["schema_version"].as_str().unwrap(),
        "kargus.scoped.network.v1"
    );
    assert_eq!(json["batch_id"].as_str().unwrap(), "C10-B03");
    assert_eq!(json["source_line"].as_u64().unwrap(), 805);

    let scenarios = json["scenarios"].as_array().expect("scenarios array");
    assert_eq!(
        scenarios.len(),
        10,
        "Fixture must contain exactly 10 scenarios"
    );

    for scenario in scenarios {
        let id = scenario["id"].as_str().expect("scenario id");
        assert!(
            id.starts_with("SCENARIO-NET-"),
            "Scenario ID format mismatch: {}",
            id
        );
        assert!(scenario["category"].is_string());
        assert!(scenario["description"].is_string());
        assert!(scenario["inputs"].is_object());
        assert!(scenario["expected"].is_object());
    }
}

#[test]
fn test_network_exact_cidr_admission_and_xdp_scope() {
    // SCENARIO-NET-EXACT-CIDR-ADMITTED-01
    let actuator = XdpActuator::new("eth0").expect("Actuator init failed");
    let now_ns = 1_000_000_000u64;
    let lease_ns = now_ns + 10_000_000_000u64; // 10s

    // Direct mutation without canonical PEP receipt must fail closed
    let prefix = IpPrefix::parse("198.51.100.0/24").expect("Valid CIDR");
    let res = actuator.block_ip(prefix.clone(), ThreatReason::C2Beacon, lease_ns, now_ns);
    assert!(
        matches!(
            res,
            Err(XdpError::AttachmentFailed(_, _)) | Err(XdpError::AdmissionRequired(_))
        ),
        "Direct block without verified backend or PEP receipt must fail closed"
    );

    // Denial scope contract: XDP covers ingress packets for the exact prefix
    let xdp_scope = DenialMechanismScope::xdp_ingress_lpm();
    assert!(xdp_scope.covers_ingress_packets);
    assert!(xdp_scope.covers_new_connects);
    assert!(xdp_scope.covers_established_tcp);
    assert!(xdp_scope.supports_ipv6);
    assert!(!xdp_scope.is_cgroup_scoped);
    assert!(!xdp_scope.permits_remote_cgroup_mapping);
}

#[test]
fn test_network_benign_sibling_traffic_unblocked() {
    // SCENARIO-NET-BENIGN-SIBLING-TRAFFIC-UNBLOCKED-02
    let blocked_prefix = IpPrefix::parse("198.51.100.0/24").expect("Valid CIDR");
    let sibling_ip = Ipv4Addr::new(203, 0, 113, 42);
    let target_ip = Ipv4Addr::new(198, 51, 100, 15);

    // Exact containment checks
    assert!(
        blocked_prefix.contains(target_ip),
        "198.51.100.15 is inside blocked subnet"
    );
    assert!(
        !blocked_prefix.contains(sibling_ip),
        "203.0.113.42 must NOT be inside blocked subnet"
    );

    // Overlap checks
    let sibling_prefix = IpPrefix::parse("203.0.113.0/24").expect("Valid CIDR");
    assert!(
        !blocked_prefix.overlaps(&sibling_prefix),
        "Disjoint subnets must not overlap"
    );

    let actuator = XdpActuator::new("eth0").expect("Actuator init failed");
    let now = 1_000_000_000u64;
    let action_sibling = actuator.simulate_packet(sibling_ip, 128, now);
    assert_eq!(
        action_sibling,
        XdpAction::Pass,
        "Sibling traffic must pass cleanly"
    );
}

#[test]
fn test_network_management_subnet_veto_v4_and_v6() {
    // SCENARIO-NET-VETO-MANAGEMENT-SUBNETS-03
    let actuator = XdpActuator::new("eth0").expect("Actuator init failed");
    let now = 1_000_000_000u64;
    let lease = now + 10_000_000_000u64;

    // IPv4 Management Subnets
    let v4_forbidden = vec![
        "127.0.0.1/32",       // Loopback
        "127.0.0.0/8",        // Loopback range
        "10.0.0.1/32",        // Internal management
        "10.10.0.0/16",       // Internal range
        "172.16.0.1/32",      // Private subnet
        "192.168.1.1/32",     // Gateway / node IP
        "169.254.169.254/32", // Link-local metadata service
        "224.0.0.1/32",       // Multicast
    ];

    for cidr in v4_forbidden {
        let prefix = IpPrefix::parse(cidr).expect("Parse CIDR");
        let res = actuator.block_ip(prefix, ThreatReason::PortScan, lease, now);
        assert!(
            matches!(res, Err(XdpError::ManagementSubnetVeto(_))),
            "Expected ManagementSubnetVeto for IPv4 {}",
            cidr
        );
    }

    // IPv6 Management Subnets
    let v6_forbidden = vec![
        "::1/128",                      // Loopback
        "fe80::1/64",                   // Link-local
        "fe80::200:5aee:feaa:20a2/128", // Link-local host
        "fc00::1/64",                   // Unique local address
        "ff02::1/128",                  // Multicast
    ];

    for cidr in v6_forbidden {
        let prefix_v6 = IpPrefixV6::parse(cidr).expect("Parse IPv6 CIDR");
        let res = actuator.block_ip_v6(prefix_v6, ThreatReason::PortScan, lease, now);
        assert!(
            matches!(res, Err(XdpError::ManagementSubnetVeto(_))),
            "Expected ManagementSubnetVeto for IPv6 {}",
            cidr
        );
    }

    // Verify helper check_protected_subnet_veto
    let scope_v4 = IpNetworkScope::parse("127.0.0.1/32").unwrap();
    assert!(actuator.check_protected_subnet_veto(&scope_v4).is_err());

    let scope_v6 = IpNetworkScope::parse("::1/128").unwrap();
    assert!(actuator.check_protected_subnet_veto(&scope_v6).is_err());

    let scope_allowed = IpNetworkScope::parse("198.51.100.0/24").unwrap();
    assert!(actuator.check_protected_subnet_veto(&scope_allowed).is_ok());

    // Verify default lists are populated
    assert!(!default_protected_ipv4_subnets().is_empty());
    assert!(!default_protected_ipv6_subnets().is_empty());
}

#[test]
fn test_network_lsm_socket_connect_scope_distinctions() {
    // SCENARIO-NET-LSM-SOCKET-CONNECT-SCOPE-04
    // Mandatory roadmap check:
    // "Do not: claim socket_connect stops existing traffic"
    let lsm_scope = DenialMechanismScope::bpf_lsm_socket_connect();

    assert!(
        lsm_scope.covers_new_connects,
        "LSM socket_connect covers newly initiated sys_connect"
    );
    assert!(
        !lsm_scope.covers_established_tcp,
        "CRITICAL INVARIANT: socket_connect NEVER stops established TCP traffic"
    );
    assert!(
        !lsm_scope.covers_unconnected_udp,
        "CRITICAL INVARIANT: socket_connect does not intercept unconnected UDP sendto"
    );
    assert!(
        !lsm_scope.covers_ingress_packets,
        "CRITICAL INVARIANT: socket_connect does not drop ingress traffic"
    );
    assert!(
        lsm_scope.is_cgroup_scoped,
        "LSM socket_connect is bound to local cgroup tasks"
    );
    assert!(
        !lsm_scope.permits_remote_cgroup_mapping,
        "cgroup scoping is strictly host-local"
    );

    // Contrast with XDP fast path
    let xdp_scope = DenialMechanismScope::xdp_ingress_lpm();
    assert!(xdp_scope.covers_ingress_packets);
    assert!(xdp_scope.covers_established_tcp); // Driver drops incoming packets for all streams
    assert!(!xdp_scope.is_cgroup_scoped); // Network prefix scoped
}

#[test]
fn test_network_ipv6_dual_stack_prefix_validation() {
    // SCENARIO-NET-IPV6-DUAL-STACK-PREFIX-05
    // Valid IPv6 /32
    let p_v6_32 = IpPrefixV6::parse("2001:db8::/32").expect("Valid IPv6 CIDR");
    assert_eq!(p_v6_32.prefixlen, 32);
    assert_eq!(p_v6_32.addr, Ipv6Addr::from_str("2001:db8::").unwrap());

    // Valid IPv6 /128 (host)
    let p_v6_128 = IpPrefixV6::parse("2001:db8::1/128").expect("Valid IPv6 host");
    assert_eq!(p_v6_128.prefixlen, 128);
    assert!(p_v6_128.contains(Ipv6Addr::from_str("2001:db8::1").unwrap()));
    assert!(!p_v6_128.contains(Ipv6Addr::from_str("2001:db8::2").unwrap()));

    // Invalid prefix length > 128 must be rejected
    let p_v6_invalid = IpPrefixV6::new(Ipv6Addr::LOCALHOST, 129);
    assert_eq!(p_v6_invalid, Err(XdpError::InvalidPrefixLength(129)));

    // IPv4 prefix length > 32 must be rejected
    let p_v4_invalid = IpPrefix::new(Ipv4Addr::new(192, 0, 2, 1), 33);
    assert_eq!(p_v4_invalid, Err(XdpError::InvalidPrefixLength(33)));

    // IpNetworkScope parse dual-stack
    let scope_v4 = IpNetworkScope::parse("198.51.100.0/24").unwrap();
    assert!(scope_v4.is_v4());
    assert_eq!(scope_v4.prefixlen(), 24);

    let scope_v6 = IpNetworkScope::parse("2001:db8::/64").unwrap();
    assert!(scope_v6.is_v6());
    assert_eq!(scope_v6.prefixlen(), 64);
}

#[test]
fn test_network_veto_unanchored_threat_label() {
    // SCENARIO-NET-VETO-UNANCHORED-THREAT-LABEL-06
    // Mandatory roadmap check:
    // "Do not: isolate a shared host/IP prefix based only on a threat label."
    let actuator = XdpActuator::new("eth0").expect("Actuator init failed");

    // Attempting to invoke unanchored threat isolation directly must be vetoed
    let veto_res = actuator.refuse_unanchored_threat_isolation(ThreatReason::C2Beacon);
    assert!(
        matches!(veto_res, Err(XdpError::AdmissionRequired(_))),
        "Unanchored threat isolation must be vetoed fail-closed"
    );

    let flood_veto = actuator.refuse_unanchored_threat_isolation(ThreatReason::FloodAttack);
    assert!(matches!(flood_veto, Err(XdpError::AdmissionRequired(_))));

    // Ambient block_ip call with threat reason but no capability receipt
    let target = IpPrefix::host(Ipv4Addr::new(198, 51, 100, 99));
    let now = 1_000_000_000u64;
    let block_res = actuator.block_ip(target, ThreatReason::C2Beacon, now + 1_000_000, now);
    assert!(
        matches!(
            block_res,
            Err(XdpError::AttachmentFailed(_, _)) | Err(XdpError::AdmissionRequired(_))
        ),
        "Must fail closed without capability token receipt"
    );
}

#[test]
fn test_network_veto_remote_cgroup_mapping() {
    // SCENARIO-NET-VETO-REMOTE-CGROUP-MAPPING-07
    // Mandatory roadmap check:
    // "Do not: map remote cgroup IDs to local targets"

    // 1. Denial mechanism scope prohibits remote cgroup mapping
    let lsm_scope = DenialMechanismScope::bpf_lsm_socket_connect();
    assert!(
        !lsm_scope.permits_remote_cgroup_mapping,
        "LSM socket connect must not permit remote cgroup mapping"
    );
    let xdp_scope = DenialMechanismScope::xdp_ingress_lpm();
    assert!(
        !xdp_scope.permits_remote_cgroup_mapping,
        "XDP ingress LPM must not permit remote cgroup mapping"
    );

    // 2. Foreign or non-numeric cgroup IDs fail parsing
    assert_eq!(
        kargus_common::parse_cgroup_id("remote_cgroup_foreign_uuid"),
        None,
        "Foreign/non-numeric cgroup ID must fail parse"
    );

    // 3. Independent StateRechecker rejects remote PID / unanchored process
    let remote_anchor = ProcessAnchor {
        host_boot_uuid: "00000000-0000-0000-0000-000000000999".to_string(),
        cgroup_uuid: "99999".to_string(),
        pidfd_birth_nsec: 1_000_000,
        host_pid: 999999, // non-existent remote process
        mnt_ns_id: 1,
    };
    let recheck_res = StateRechecker::verify_and_pin_target_with_root(
        &remote_anchor,
        Path::new("/nonexistent_proc_offline"),
    );
    match recheck_res {
        Ok(RecheckResult::TargetExited) => {}
        Err(e) => {
            assert!(
                e.kind() == std::io::ErrorKind::Unsupported
                    || e.kind() == std::io::ErrorKind::NotFound
            );
        }
        Ok(other) => panic!(
            "Expected TargetExited or error for remote PID, got {:?}",
            other
        ),
    }

    // 4. Target PEP evaluate_admission rejects foreign host boot UUID with RejectedTargetMismatch
    let auth_key = ed25519_dalek::SigningKey::from_bytes(&[0x11u8; 32]);
    let auth_pubkey = auth_key.verifying_key().to_bytes();
    let pres_key = ed25519_dalek::SigningKey::from_bytes(&[0x22u8; 32]);
    let pres_pubkey = pres_key.verifying_key().to_bytes();

    let minter = kargus_auth::minter::CapabilityMinter::new(
        "auth-authority-primary".to_string(),
        &auth_key.to_bytes(),
        "key-auth-2026".to_string(),
        kargus_auth::policy::PolicyEngine::new(kargus_auth::policy::PolicyRuleSet::default()),
    );

    let mut proposal = ActionProposalObject {
        proposal_id: "prop-remote-cgroup-veto".to_string(),
        target_process: Some(ProcessAnchor {
            host_boot_uuid: "00000000-0000-0000-0000-000000000999".to_string(), // foreign boot UUID
            cgroup_uuid: "0000000000003039".to_string(),
            pidfd_birth_nsec: 1_000_000,
            host_pid: 42,
            mnt_ns_id: 4026531840,
        }),
        action_type: ContainmentActionType::ActionTypeNetworkIsolate as i32,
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
            "00000000-0000-0000-0000-0000000000a2",
            1_000_000_500,
            5000,
        )
        .expect("Minting succeeds");

    let dpop = kargus_auth::presenter::sign_dpop(&pres_key, &envelope.payload, 1_000_000_500);
    let mut tracker = SlidingBitmaskReplayTracker::new(1);
    let local_boot_bytes: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let ctx = AdmissionContext {
        local_boot_uuid: local_boot_bytes,
        local_cgroup_uuid: [0x39, 0x30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        local_pidfd_birth_nsec: 1_000_000,
        local_host_pid: 42,
        local_mnt_ns_id: 4026531840,
        min_policy_epoch: 1,
        current_topology_epoch: 1,
        current_time_ns: 1_000_000_500,
        presenter_execution_time_ns: Some(1_000_000_500),
        current_wall_time_unix_ns: 1_700_000_000_000_000_000,
        key_lifecycle_time_unix_sec: 1,
        authority_public_key: &auth_pubkey,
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
    };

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
        "Foreign boot UUID must be rejected with RejectedTargetMismatch"
    );
}

#[test]
fn test_network_authorized_recovery_exact_scope_and_refuse_unblock_all() {
    // SCENARIO-NET-AUTHORIZED-RECOVERY-EXACT-SCOPE-08
    // Mandatory roadmap check:
    // "remove only the exact admitted rule under authorized recovery."
    // "Do not: grant a generic unblock-all escape hatch."

    // 1. Refusal of generic unblock-all escape hatches
    assert!(NetworkRecoverySupervisor::refuse_generic_unblock_all().is_err());
    assert!(XdpActuator::refuse_generic_unblock_all().is_err());

    // 2. Setup durable network lease journal
    let temp_dir = unique_test_dir("kargus_c10_b03_net_rec");
    let journal_path = temp_dir.join("network_leases.wal");
    let mut journal = DurableNetworkLeaseJournal::open(&journal_path).expect("Journal open");

    let now = 10_000_000_000u64;
    let expired_lease = NetworkContainmentLeaseRecord {
        lease_id: "lease-net-001".to_string(),
        target_cidr: "198.51.100.0/24".to_string(),
        interface_name: "eth0".to_string(),
        admitted_action: ContainmentActionType::ActionTypeNetworkIsolate as i32,
        authorized_undo_action: ContainmentActionType::ActionTypeNetworkRelease as i32,
        created_at_unix_ns: now - 5_000_000_000,
        lease_valid_until_unix_ns: now - 1_000_000_000, // already expired
        pep_pid: std::process::id(),
        pep_incarnation_epoch: 1,
        state: LeaseState::Active,
        failure_reason: None,
    };

    let active_sibling_lease = NetworkContainmentLeaseRecord {
        lease_id: "lease-net-002".to_string(),
        target_cidr: "198.51.200.0/24".to_string(),
        interface_name: "eth0".to_string(),
        admitted_action: ContainmentActionType::ActionTypeNetworkIsolate as i32,
        authorized_undo_action: ContainmentActionType::ActionTypeNetworkRelease as i32,
        created_at_unix_ns: now,
        lease_valid_until_unix_ns: now + 60_000_000_000, // active for 60s
        pep_pid: std::process::id(),
        pep_incarnation_epoch: 1,
        state: LeaseState::Active,
        failure_reason: None,
    };

    journal.commit_lease(expired_lease).expect("Commit lease 1");
    journal
        .commit_lease(active_sibling_lease)
        .expect("Commit lease 2");
    assert_eq!(journal.active_leases().len(), 2);

    // Mock exact rule unblocker that records touched rules
    let touched_rules = Arc::new(std::sync::Mutex::new(Vec::new()));
    let touched_clone = Arc::clone(&touched_rules);

    let results =
        NetworkRecoverySupervisor::recover_expired_leases(&mut journal, now, move |cidr| {
            touched_clone.lock().unwrap().push(cidr.to_string());
            Ok(true)
        });

    assert_eq!(results.len(), 1, "Exactly one expired lease recovered");
    assert_eq!(results[0].0, "lease-net-001");
    assert!(results[0].1.is_ok());

    let touched = touched_rules.lock().unwrap().clone();
    assert_eq!(
        touched,
        vec!["198.51.100.0/24"],
        "Must remove ONLY the exact expired rule"
    );

    // Active sibling rule must remain active!
    assert_eq!(journal.active_leases().len(), 1);
    assert_eq!(journal.active_leases()[0].lease_id, "lease-net-002");
    assert_eq!(
        journal.get_lease("lease-net-001").unwrap().state,
        LeaseState::RecoveredOnExpiry
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_network_truthful_shadow_state_when_detached_or_failed() {
    // SCENARIO-NET-TRUTHFUL-SHADOW-STATE-DETACHED-09 & SCENARIO-NET-LEASE-EXPIRY-AUTO-PRUNING-10
    // Mandatory roadmap check:
    // "expiry/release and partial map-update failures preserve truthful shadow state."
    let actuator = XdpActuator::new("eth0").expect("Actuator init failed");
    let now = 1_000_000_000u64;

    // 1. Unattached actuator must NEVER report true for is_blocked
    assert!(
        !actuator.is_attached(),
        "Constructor must not claim attached"
    );
    assert!(
        !actuator.is_blocked(Ipv4Addr::new(198, 51, 100, 1), now),
        "Unattached actuator must report false for is_blocked"
    );
    assert!(
        !actuator.is_blocked_v6(Ipv6Addr::from_str("2001:db8::1").unwrap(), now),
        "Unattached actuator must report false for is_blocked_v6"
    );

    // 2. try_is_blocked must return explicit error (AttachmentFailed), not pretend success
    let try_res = actuator.try_is_blocked(Ipv4Addr::new(198, 51, 100, 1), now);
    assert!(
        matches!(try_res, Err(XdpError::AttachmentFailed(_, _))),
        "try_is_blocked must fail closed with AttachmentFailed when unattached"
    );

    // 3. Simulated packets must pass cleanly (no false drop claims)
    let action_v4 = actuator.simulate_packet(Ipv4Addr::new(198, 51, 100, 1), 64, now);
    assert_eq!(action_v4, XdpAction::Pass);

    let action_v6 =
        actuator.simulate_packet_v6(Ipv6Addr::from_str("2001:db8::1").unwrap(), 64, now);
    assert_eq!(action_v6, XdpAction::Pass);

    // 4. Active rules list must be empty
    assert!(actuator.get_active_rules().is_empty());

    // 5. Purging expired leases on unbacked actuator must prune 0 and not fabricate state
    let pruned = actuator.purge_expired_leases(now + 10_000_000_000);
    assert_eq!(pruned, 0);
}
