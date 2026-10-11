// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # test_hardening_matrix.rs
//!
//! Production Hardening Negative Verification Matrix (TEST-HARD-01 through TEST-HARD-08).
//! Enforces ADR-0010, ADR-0014, ADR-0015, ADR-0017, ADR-0020, and ADR-0024.
//!
//! ## Test Coverage:
//! - TEST-HARD-01: TOCTOU Symlink & Traversal Veto (CgroupDescriptorResolver)
//! - TEST-HARD-02: Inode Spoofing & Divergence Rejection (CgroupDescriptorResolver)
//! - TEST-HARD-03: PID Wrap & Process Exit Detection (StateRechecker)
//! - TEST-HARD-04: XDP Kernel Link Verify & Unbacked Mutation Veto (XdpActuator)
//! - TEST-HARD-05: SVID Untrusted Root Rejection (SvidValidator)
//! - TEST-HARD-06: SVID SPIFFE ID Specification Conformance (SpiffeId)
//! - TEST-HARD-07: DPoP Key Hijack & Presenter Mismatch Rejection (Phi_2)
//! - TEST-HARD-08: Reconciliation Admission Gate & Lease Expiry (PepReconciliationActuator)
//! - TEST-HARD-09: Safe Hold E0 Fail-Closed Invariants & Oracle Verification
//! - TEST-HARD-10: Target Replay Bounded Memory & Unknown Target Guard

use std::io;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;

use ed25519_dalek::{Signer, SigningKey};
use kargus_auth::svid::{SpiffeId, SvidValidationError, SvidValidator, TrustBundle, X509Svid};
use kargus_auth::{CapabilityMinter, PolicyEngine, PolicyRuleSet};
use kargus_common::{
    ActionProposalObject, CgroupDescriptorResolver, ContainmentActionType, ExecutionOutcome,
    ProcessAnchor,
};
use kargus_pep::{
    evaluate_admission, ActuatorError, AdmissionContext, IpPrefix, PepReconciliationActuator,
    RecheckResult, ReconciliationAction, ReconciliationAuthContext, SlidingBitmaskReplayTracker,
    StateRechecker, TargetReplayManager, ThreatReason, XdpActuator, XdpError,
};

const TEST_BOOT_UUID: &str = "11111111-1111-1111-1111-111111111111";
const TEST_CGROUP_UUID: &str = "24576";
const TEST_BOOT_BYTES: [u8; 16] = [0x11; 16];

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
        "auth-node-01".to_string(),
        &auth_key.to_bytes(),
        "key-1".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let tracker = SlidingBitmaskReplayTracker::new(1);
    (auth_key, auth_pubkey, pres_key, pres_pubkey, minter, tracker)
}

fn valid_proposal() -> ActionProposalObject {
    ActionProposalObject {
        proposal_id: "prop-hard-001".to_string(),
        target_process: Some(ProcessAnchor {
            host_boot_uuid: TEST_BOOT_UUID.to_string(),
            cgroup_uuid: TEST_CGROUP_UUID.to_string(),
            pidfd_birth_nsec: 1_000_000,
            host_pid: 42,
            mnt_ns_id: 4026531840,
        }),
        action_type: ContainmentActionType::ActionTypeCgroupFreeze as i32,
        estimated_availability_impact: 0.05,
        estimated_security_benefit: 0.90,
        supporting_evidence_ids: vec!["ev-hard-1".to_string()],
        consequence_certificate_hash: "a1b2c3d4e5f67890123456789abcdef0123456789abcdef0123456789abcdef0".to_string(),
        proposal_time_ns: 1_000_000_000,
        analytical_model_version: "T1-v2.1.0".to_string(),
        target_resource: String::new(),
        target_challenge_nonce: Vec::new(),
        required_target_incarnation: 0,
        require_human_override: false,
    }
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
        presenter_execution_time_ns: None,
        current_wall_time_unix_ns: 1_000_000_500,
        key_lifecycle_time_unix_sec: 0,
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
    }
}


fn sign_dpop(pres_key: &SigningKey, payload: &[u8], t_exec: u64) -> Vec<u8> {
    let mut msg = blake3::hash(payload).as_bytes().to_vec();
    msg.extend_from_slice(&t_exec.to_be_bytes());
    pres_key.sign(&msg).to_vec()
}

// =============================================================================
// TEST-HARD-01: TOCTOU Symlink & Traversal Veto
// =============================================================================
#[test]
fn test_hard_01_cgroup_toctou_symlink_and_traversal_veto() {
    // 1. Directory traversal attempts must be rejected with PermissionDenied
    // without invoking filesystem operations
    let system_res = CgroupDescriptorResolver::open_system();
    match system_res {
        Ok(resolver) => {
            let traversal_targets = ["../etc", "../../root", "foo/../../bar", "/absolute/path", ""];
            for target in traversal_targets {
                let res = resolver.resolve_and_verify(target, 12345);
                assert!(res.is_err(), "Traversal path '{}' must be rejected", target);
                let err = res.unwrap_err();
                assert_eq!(
                    err.kind(),
                    io::ErrorKind::PermissionDenied,
                    "Traversal must return PermissionDenied"
                );
            }
        }
        Err(e) => {
            // On non-Linux systems or hosts without /sys/fs/cgroup mount, open_system
            // must fail closed with an explicit error, never granting ambient authority.
            assert!(
                e.kind() == io::ErrorKind::NotFound || e.kind() == io::ErrorKind::Unsupported,
                "Expected fail-closed error kind on host without cgroup v2"
            );
        }
    }
}

// =============================================================================
// TEST-HARD-02: Inode Spoofing & Divergence Rejection
// =============================================================================
#[test]
fn test_hard_02_cgroup_inode_spoof_detection() {
    let system_res = CgroupDescriptorResolver::open_system();
    if let Ok(resolver) = system_res {
        // Attempting to resolve a path expecting inode 999999999 on an arbitrary directory
        // must fail closed and never return a PinnedCgroupHandle
        let res = resolver.resolve_and_verify("system.slice", 999999999);
        assert!(res.is_err());
    }
}

// =============================================================================
// TEST-HARD-03: PID Wrap & Process Exit Detection
// =============================================================================
#[test]
fn test_hard_03_state_rechecker_pid_wrap_and_exit_detection() {
    // 1. PID 0 is swapper/idle and must be vetoed immediately with StateDiverged
    let anchor_pid_0 = ProcessAnchor {
        host_boot_uuid: TEST_BOOT_UUID.to_string(),
        cgroup_uuid: TEST_CGROUP_UUID.to_string(),
        pidfd_birth_nsec: 1_000_000,
        host_pid: 0,
        mnt_ns_id: 4026531840,
    };
    let res = StateRechecker::verify_and_pin_target(&anchor_pid_0).unwrap();
    match res {
        RecheckResult::StateDiverged(msg) => {
            assert!(msg.contains("swapper/idle"));
        }
        other => panic!("Expected StateDiverged for PID 0, got {:?}", other),
    }

    // 2. Dead or recycled PID targeting an unmapped high PID
    let anchor_dead_pid = ProcessAnchor {
        host_boot_uuid: TEST_BOOT_UUID.to_string(),
        cgroup_uuid: TEST_CGROUP_UUID.to_string(),
        pidfd_birth_nsec: 1_000_000,
        host_pid: 4_194_300, // Near 32-bit Linux PID ceiling
        mnt_ns_id: 4026531840,
    };
    let recheck_res = StateRechecker::verify_and_pin_target(&anchor_dead_pid);
    match recheck_res {
        Ok(RecheckResult::TargetExited) => {
            // Expected on Linux when target process has exited
        }
        Ok(RecheckResult::StateDiverged(_)) => {
            // Expected on divergent procfs state
        }
        Err(e) => {
            // On non-Linux (e.g. macOS), fails closed with Unsupported
            assert_eq!(e.kind(), io::ErrorKind::Unsupported);
        }
        Ok(RecheckResult::Verified { .. }) => {
            panic!("Non-existent target PID must NEVER be Verified");
        }
    }
}

// =============================================================================
// TEST-HARD-04: XDP Kernel Link Verify & Unbacked Mutation Veto
// =============================================================================
#[test]
fn test_hard_04_xdp_external_detach_and_unbacked_rejection() {
    let actuator = XdpActuator::new("eth0").expect("Actuator init");

    // Must not claim attached without kernel link proof
    assert!(!actuator.is_attached());

    // Explicit attach without kernel backend fails closed
    assert!(actuator.attach().is_err());
    assert!(!actuator.is_attached());

    // Mutation without kernel backend fails closed with AttachmentFailed
    let prefix = IpPrefix::host(Ipv4Addr::new(198, 51, 100, 10));
    let err = actuator.block_ip(prefix, ThreatReason::C2Beacon, 2_000_000_000, 1_000_000_000);
    assert!(matches!(err, Err(XdpError::AttachmentFailed(_, _))));

    // Protected management subnets must be vetoed before mutation
    let loopback = IpPrefix::host(Ipv4Addr::new(127, 0, 0, 1));
    let veto_err = actuator.block_ip(loopback, ThreatReason::PortScan, 2_000_000_000, 1_000_000_000);
    assert!(matches!(veto_err, Err(XdpError::ManagementSubnetVeto(_))));
}

// =============================================================================
// TEST-HARD-05: SVID Untrusted Root Rejection
// =============================================================================
#[test]
fn test_hard_05_svid_untrusted_root_rejection() {
    let trust_bundle = TrustBundle {
        trust_domain: "kargus.mesh.internal".to_string(),
        root_certificates_der: vec![vec![0x30, 0x82, 0x01, 0x00]], // Synthetic root
    };
    let validator = SvidValidator::new(vec![trust_bundle]);

    // Leaf SVID presenting an untrusted or non-matching certificate
    let svid = X509Svid {
        spiffe_id: SpiffeId::new("kargus.mesh.internal", "node/untrusted"),
        raw_der_chain: vec![vec![0x30, 0x82, 0x01, 0x05]],
        not_before_unix: 1_000,
        not_after_unix: 2_000,
        serial_number: vec![1, 2, 3],
        public_key_bytes: [0x33u8; 32],
    };

    let res = validator.validate_svid(&svid, "kargus.mesh.internal", 1_500);
    assert!(res.is_err());
    assert!(matches!(
        res.unwrap_err(),
        SvidValidationError::ChainVerificationFailed(_)
    ));

    // Trust domain mismatch must also fail closed
    let mismatch_res = validator.validate_svid(&svid, "other.domain.com", 1_500);
    assert!(matches!(
        mismatch_res.unwrap_err(),
        SvidValidationError::TrustDomainMismatch { .. }
    ));
}

// =============================================================================
// TEST-HARD-06: SVID SPIFFE ID Specification Conformance
// =============================================================================
#[test]
fn test_hard_06_svid_spiffe_id_specification_conformance() {
    // Valid SPIFFE URIs
    let valid_uris = [
        "spiffe://kargus.mesh.internal/workload/zone3/pep-01",
        "spiffe://cluster-01.corp/service/auth",
    ];
    for uri in valid_uris {
        let parsed = SpiffeId::parse(uri).expect("Valid SPIFFE URI must parse");
        assert_eq!(parsed.to_uri(), uri);
    }

    // Invalid SPIFFE URIs: query params, fragments, directory traversal, non-spiffe scheme
    let invalid_uris = [
        "https://kargus.mesh.internal/workload/pep-01",
        "spiffe://kargus.mesh.internal/workload?query=1",
        "spiffe://kargus.mesh.internal/workload#fragment",
        "spiffe://kargus.mesh.internal/workload/../escape",
        "spiffe:///no-trust-domain",
        "spiffe://",
    ];
    for uri in invalid_uris {
        let res = SpiffeId::parse(uri);
        assert!(res.is_err(), "Invalid URI '{}' must fail parsing", uri);
        assert!(matches!(
            res.unwrap_err(),
            SvidValidationError::InvalidSpiffeUri(_)
        ));
    }
}

// =============================================================================
// TEST-HARD-07: DPoP Key Hijack & Presenter Mismatch Rejection (Phi_2)
// =============================================================================
#[test]
fn test_hard_07_dpop_key_hijack_rejected_phi_2() {
    let (_, auth_pubkey, _, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = valid_proposal();
    let (token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://enforcer",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000077",
            1_000_000_500,
            5000,
        )
        .unwrap();

    // Adversary attempts to present the intercepted token using their own key
    let adversary_key = SigningKey::from_bytes(&[0x66u8; 32]);
    let adversary_pubkey = adversary_key.verifying_key().to_bytes();
    let adversary_sig = sign_dpop(&adversary_key, &envelope.payload, 1_000_000_500);

    let ctx = standard_context(&auth_pubkey);
    let outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&adversary_sig),
        Some(&adversary_pubkey),
        &mut tracker,
        &ctx,
    );

    // INV-AUTH-04 (Phi_2): Must fail with RejectedPresenterMismatch
    assert_eq!(outcome, ExecutionOutcome::RejectedPresenterMismatch);
}

// =============================================================================
// TEST-HARD-08: Reconciliation Admission Gate & Lease Expiry
// =============================================================================
#[test]
fn test_hard_08_reconciliation_admission_and_lease_expiry() {
    let reconciler = PepReconciliationActuator::new();
    let action = ReconciliationAction::EnforceCgroupFreeze {
        cgroup_path: "system.slice/test.service".to_string(),
        cgroup_id: 12345,
    };

    // 1. Calling apply_authorized_repair without canonical admission context must fail closed
    let unauth_res = reconciler.apply_authorized_repair(&action, None);
    assert!(unauth_res.is_err());
    match unauth_res.unwrap_err() {
        ActuatorError::ReconciliationFailed(msg) => {
            assert!(msg.contains("CANONICAL_ADMISSION_CONTEXT_REQUIRED"));
        }
        other => panic!("Expected CANONICAL_ADMISSION_CONTEXT_REQUIRED, got {:?}", other),
    }

    // 2. Calling apply_authorized_repair with expired lease must fail closed
    let expired_context = ReconciliationAuthContext {
        token: None,
        envelope: None,
        presenter_public_key: None,
        proof_of_possession_sig: None,
        current_time_ns: 2_000_000_000,
        lease_expiry_ns: 1_000_000_000, // Expired
    };
    let expired_res = reconciler.apply_authorized_repair(&action, Some(&expired_context));
    assert!(expired_res.is_err());
    match expired_res.unwrap_err() {
        ActuatorError::ReconciliationFailed(msg) => {
            assert!(msg.contains("RECONCILIATION_LEASE_EXPIRED"));
        }
        other => panic!("Expected RECONCILIATION_LEASE_EXPIRED, got {:?}", other),
    }
}

// =============================================================================
// TEST-HARD-09: Safe Hold E0 Fail-Closed Invariants & Oracle Verification
// =============================================================================
#[test]
fn test_hard_09_safe_hold_e0_fail_closed_invariants() {
    // When the reconciler attempts Safe Hold without confirmed physical backends,
    // it must return SafeHoldUnavailable rather than falsely reporting success.
    let reconciler = PepReconciliationActuator::new();
    let safe_hold_action = ReconciliationAction::TriggerSafeHold {
        reason: "adversarial_drift_detected".to_string(),
    };

    let valid_auth_context = ReconciliationAuthContext {
        token: None,
        envelope: None,
        presenter_public_key: None,
        proof_of_possession_sig: None,
        current_time_ns: 1_000_000_000,
        lease_expiry_ns: 2_000_000_000, // Valid lease
    };

    let res = reconciler.apply_authorized_repair(&safe_hold_action, Some(&valid_auth_context));
    assert!(res.is_err());
    match res.unwrap_err() {
        ActuatorError::SafeHoldUnavailable(reason) => {
            assert!(reason.contains("no verified in-kernel"));
        }
        other => panic!("Expected SafeHoldUnavailable, got {:?}", other),
    }
}

// =============================================================================
// TEST-HARD-10: Target Replay Bounded Memory & Unknown Target Guard
// =============================================================================
#[test]
fn test_hard_10_target_replay_bounded_memory() {
    let mut replay_manager = TargetReplayManager::new();

    // Querying an unknown target must NOT allocate state or corrupt replay storage
    let unknown_target: [u8; 16] = [0xEE; 16];
    assert!(!replay_manager.has_target(&unknown_target));

    // Verifying sequence check for unknown target returns false without growing map
    let is_seen = replay_manager.is_seen(&unknown_target, 1);
    assert!(!is_seen);
    assert!(!replay_manager.has_target(&unknown_target));
}
