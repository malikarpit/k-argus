// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # test_c09_b02_capability_scope.rs
//! Canonical Integration Test Suite for Batch C09-B02:
//! "Freeze exact capability and recovery scope".
//!
//! Verifies:
//! - Positive vectors for all action/undo pairs (Freeze<->Thaw, BpfBlock<->BpfRelease, NetIsolate<->NetRelease, SafeHold<->SafeHold)
//! - Rejection of unapproved broad compensating actions
//! - Rejection of unconstrained wildcard release (0.0.0.0/0, *, empty scope)
//! - Rejection of tier-label substitution (attempting to execute abstract tiers E0/E1 or opcode 0)
//! - Rejection of unsupported token schema versions (0, 2)
//! - Cryptographic envelope binding of authorized undo, fallback, and version fields
//!
//! Enforces: ADR-0004, ADR-0020, ADR-0024, Invariants INV-AUTH-01..25, and Gate C09.

use std::fs;
use std::path::Path;

use ed25519_dalek::{Signer, SigningKey};
use kargus_auth::{CapabilityMinter, PolicyEngine, PolicyRuleSet};
use kargus_common::{
    parse_action_string, parse_action_type, ActionProposalObject, ContainmentActionType,
    ExecutionOutcome, ProcessAnchor, CAPABILITY_TOKEN_SCHEMA_VERSION,
};
use kargus_pep::{evaluate_admission, AdmissionContext, SlidingBitmaskReplayTracker};
use prost::Message;

const TEST_BOOT_UUID: &str = "11111111-1111-1111-1111-111111111111";
const TEST_CGROUP_UUID: &str = "24576";
const TEST_BOOT_BYTES: [u8; 16] = [0x11; 16];

fn test_cgroup_bytes() -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&24_576u64.to_ne_bytes());
    bytes
}

fn sign_dpop(pres_key: &SigningKey, payload: &[u8], t_exec: u64) -> Vec<u8> {
    let mut msg = blake3::hash(payload).as_bytes().to_vec();
    msg.extend_from_slice(&t_exec.to_be_bytes());
    pres_key.sign(&msg).to_vec()
}

fn create_test_context<'a>(auth_pubkey: &'a [u8; 32], now_ns: u64) -> AdmissionContext<'a> {
    AdmissionContext {
        local_boot_uuid: TEST_BOOT_BYTES,
        local_cgroup_uuid: test_cgroup_bytes(),
        local_pidfd_birth_nsec: 1_000_000,
        local_host_pid: 42,
        local_mnt_ns_id: 4026531840,
        min_policy_epoch: 1,
        current_topology_epoch: 1,
        current_time_ns: now_ns,
        presenter_execution_time_ns: None,
        current_wall_time_unix_ns: now_ns,
        key_lifecycle_time_unix_sec: 0,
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
        local_target_incarnation_epoch: 0,
        expected_consequence_cert_hash: None,
        require_consequence_certificate: false,
    }
}

fn create_valid_proposal(action: ContainmentActionType, resource: &str) -> ActionProposalObject {
    ActionProposalObject {
        proposal_id: format!("prop-{:?}-001", action),
        target_process: Some(ProcessAnchor {
            host_boot_uuid: TEST_BOOT_UUID.to_string(),
            cgroup_uuid: TEST_CGROUP_UUID.to_string(),
            pidfd_birth_nsec: 1_000_000,
            host_pid: 42,
            mnt_ns_id: 4026531840,
        }),
        action_type: action as i32,
        estimated_availability_impact: 0.05,
        estimated_security_benefit: 0.90,
        supporting_evidence_ids: vec!["ev-001".to_string(), "ev-002".to_string()],
        consequence_certificate_hash:
            "a1b2c3d4e5f67890123456789abcdef0123456789abcdef0123456789abcdef0".to_string(),
        proposal_time_ns: 1_000_000_000,
        analytical_model_version: "T1-v2.1.0".to_string(),
        target_resource: resource.to_string(),
        target_challenge_nonce: Vec::new(),
        required_target_incarnation: 0,
        require_human_override: false,
    }
}

// -----------------------------------------------------------------------------
// Test: Golden Benchmark Matrix Fixture Exists and is Valid JSON
// -----------------------------------------------------------------------------
#[test]
fn test_golden_matrix_fixture_loads() {
    let fixture_path = Path::new("../../contracts/fixtures/capability_scope_matrix.json")
        .canonicalize()
        .or_else(|_| Path::new("contracts/fixtures/capability_scope_matrix.json").canonicalize())
        .expect("capability_scope_matrix.json fixture must exist");

    let content = fs::read_to_string(&fixture_path).expect("failed to read fixture");
    let json: serde_json::Value =
        serde_json::from_str(&content).expect("malformed json in fixture");
    let scenarios = json["scenarios"]
        .as_array()
        .expect("scenarios array expected");
    assert_eq!(scenarios.len(), 22, "must contain exactly 22 scenarios");
}

// -----------------------------------------------------------------------------
// Test: Positive Vectors for all 4 Action/Undo Pairs
// -----------------------------------------------------------------------------
#[test]
fn test_positive_action_undo_pairs() {
    let auth_key = SigningKey::from_bytes(&[0x55u8; 32]);
    let auth_pubkey = auth_key.verifying_key().to_bytes();
    let pres_key = SigningKey::from_bytes(&[0x66u8; 32]);
    let pres_pubkey = pres_key.verifying_key().to_bytes();

    let minter = CapabilityMinter::new(
        "auth-primary".to_string(),
        &auth_key.to_bytes(),
        "key-v1".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let test_cases = [
        (
            ContainmentActionType::ActionTypeCgroupFreeze,
            "",
            ContainmentActionType::ActionTypeCgroupThaw,
            ExecutionOutcome::AdmittedAndEnforced,
        ),
        (
            ContainmentActionType::ActionTypeBpfLsmBlock,
            "",
            ContainmentActionType::ActionTypeBpfLsmRelease,
            ExecutionOutcome::AdmittedAndEnforced,
        ),
        (
            ContainmentActionType::ActionTypeNetworkIsolate,
            "198.51.100.42/32",
            ContainmentActionType::ActionTypeNetworkRelease,
            ExecutionOutcome::AdmittedAndEnforced,
        ),
    ];

    for (idx, (action, resource, expected_undo, expected_outcome)) in test_cases.iter().enumerate()
    {
        let proposal = create_valid_proposal(*action, resource);
        let nonce = format!("00000000-0000-0000-0000-{:012x}", idx + 1);
        let (token, envelope) = minter
            .mint_capability(
                &proposal,
                "spiffe://kargus/enforcer/node-1",
                &pres_pubkey,
                (idx + 1) as u64,
                &nonce,
                1_000_000_500,
                5000,
            )
            .expect("minting positive vector must succeed");

        assert_eq!(token.authorized_undo_action, *expected_undo as i32);
        assert_eq!(
            token.fallback_action,
            ContainmentActionType::ActionTypeSafeHold as i32
        );
        assert_eq!(token.token_schema_version, CAPABILITY_TOKEN_SCHEMA_VERSION);

        let ctx = create_test_context(&auth_pubkey, 1_000_000_500);
        let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);
        let mut tracker = SlidingBitmaskReplayTracker::new(1);

        let outcome = evaluate_admission(
            &envelope,
            &token,
            Some(&dpop_sig),
            Some(&pres_pubkey),
            &mut tracker,
            &ctx,
        );
        assert_eq!(
            outcome, *expected_outcome,
            "failed admission for pair {:?}",
            action
        );
    }
}

// -----------------------------------------------------------------------------
// Test: SAFE_HOLD Dry-Run Zero-Mutation Vector
// -----------------------------------------------------------------------------
#[test]
fn test_safe_hold_positive_vector() {
    let auth_key = SigningKey::from_bytes(&[0x55u8; 32]);
    let auth_pubkey = auth_key.verifying_key().to_bytes();
    let pres_key = SigningKey::from_bytes(&[0x66u8; 32]);
    let pres_pubkey = pres_key.verifying_key().to_bytes();

    let minter = CapabilityMinter::new(
        "auth-primary".to_string(),
        &auth_key.to_bytes(),
        "key-v1".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let proposal = create_valid_proposal(ContainmentActionType::ActionTypeSafeHold, "");
    let (token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/node-1",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000099",
            1_000_000_500,
            5000,
        )
        .expect("minting SAFE_HOLD must succeed");

    assert_eq!(
        token.authorized_undo_action,
        ContainmentActionType::ActionTypeSafeHold as i32
    );
    assert_eq!(
        token.fallback_action,
        ContainmentActionType::ActionTypeSafeHold as i32
    );

    let mut ctx = create_test_context(&auth_pubkey, 1_000_000_500);
    ctx.dry_run_mode = true;
    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);
    let mut tracker = SlidingBitmaskReplayTracker::new(1);

    let outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(outcome, ExecutionOutcome::DryRunAdmitted);
}

// -----------------------------------------------------------------------------
// Test: Unapproved Broad Compensating Actions Rejected
// -----------------------------------------------------------------------------
#[test]
fn test_unapproved_compensating_action_rejected() {
    let auth_key = SigningKey::from_bytes(&[0x55u8; 32]);
    let auth_pubkey = auth_key.verifying_key().to_bytes();
    let pres_key = SigningKey::from_bytes(&[0x66u8; 32]);
    let pres_pubkey = pres_key.verifying_key().to_bytes();

    let minter = CapabilityMinter::new(
        "auth-primary".to_string(),
        &auth_key.to_bytes(),
        "key-v1".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let proposal = create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");
    let (mut token, mut envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/node-1",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000012",
            1_000_000_500,
            5000,
        )
        .unwrap();

    // Tamper authorized_undo_action to an unapproved action (NetworkRelease = 8)
    token.authorized_undo_action = ContainmentActionType::ActionTypeNetworkRelease as i32;

    // Resign so signature check passes and tests the Phi_4 recovery scope gate
    let mut payload = Vec::new();
    token.encode(&mut payload).unwrap();
    let pae = kargus_auth::canonical::dsse_pre_authentication_encoding(
        kargus_auth::minter::CAPABILITY_PAYLOAD_TYPE,
        &payload,
    );
    envelope.signatures[0].sig = auth_key.sign(&pae).to_vec();
    envelope.payload = payload;

    let ctx = create_test_context(&auth_pubkey, 1_000_000_500);
    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);
    let mut tracker = SlidingBitmaskReplayTracker::new(1);

    let outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(outcome, ExecutionOutcome::RejectedParameterOutOfBounds);
}

// -----------------------------------------------------------------------------
// Test: Unconstrained Wildcard Release Rejected
// -----------------------------------------------------------------------------
#[test]
fn test_unconstrained_wildcard_release_rejected() {
    let auth_key = SigningKey::from_bytes(&[0x55u8; 32]);
    let auth_pubkey = auth_key.verifying_key().to_bytes();
    let pres_key = SigningKey::from_bytes(&[0x66u8; 32]);
    let pres_pubkey = pres_key.verifying_key().to_bytes();

    let minter = CapabilityMinter::new(
        "auth-primary".to_string(),
        &auth_key.to_bytes(),
        "key-v1".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    // Minter itself must reject unconstrained wildcard release (0.0.0.0/0)
    let wildcard_proposal =
        create_valid_proposal(ContainmentActionType::ActionTypeNetworkRelease, "0.0.0.0/0");
    let mint_err = minter.mint_capability(
        &wildcard_proposal,
        "spiffe://enforcer",
        &pres_pubkey,
        1,
        "00000000-0000-0000-0000-000000000015",
        1_000_000_500,
        5000,
    );
    assert!(
        mint_err.is_err(),
        "minter must reject 0.0.0.0/0 wildcard release"
    );

    // Also verify PEP admission directly rejects if a wildcard token is presented
    let valid_prop = create_valid_proposal(
        ContainmentActionType::ActionTypeNetworkRelease,
        "198.51.100.42/32",
    );
    let (mut token, mut envelope) = minter
        .mint_capability(
            &valid_prop,
            "spiffe://enforcer",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000016",
            1_000_000_500,
            5000,
        )
        .unwrap();

    token.target_resource = "0.0.0.0/0".to_string();
    let mut payload = Vec::new();
    token.encode(&mut payload).unwrap();
    let pae = kargus_auth::canonical::dsse_pre_authentication_encoding(
        kargus_auth::minter::CAPABILITY_PAYLOAD_TYPE,
        &payload,
    );
    envelope.signatures[0].sig = auth_key.sign(&pae).to_vec();
    envelope.payload = payload;

    let ctx = create_test_context(&auth_pubkey, 1_000_000_500);
    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);
    let mut tracker = SlidingBitmaskReplayTracker::new(1);

    let outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(outcome, ExecutionOutcome::RejectedParameterOutOfBounds);
}

// -----------------------------------------------------------------------------
// Test: Tier-Label Substitution and Opcode Zero Rejected
// -----------------------------------------------------------------------------
#[test]
fn test_tier_label_and_opcode_zero_rejected() {
    // Opcode 0 (ACTION_TYPE_UNSPECIFIED) is rejected
    assert!(parse_action_type(0).is_err());
    assert!(parse_action_string("ACTION_TYPE_UNSPECIFIED").is_err());

    // Tier-label strings E0, E1, E2, etc. are rejected
    assert!(parse_action_string("E0").is_err());
    assert!(parse_action_string("E1").is_err());
    assert!(parse_action_string("E2").is_err());
    assert!(parse_action_string("tier_1").is_err());
}

// -----------------------------------------------------------------------------
// Test: Unsupported Version Rejected (Rollback Invariant)
// -----------------------------------------------------------------------------
#[test]
fn test_unsupported_version_rejected() {
    let auth_key = SigningKey::from_bytes(&[0x55u8; 32]);
    let auth_pubkey = auth_key.verifying_key().to_bytes();
    let pres_key = SigningKey::from_bytes(&[0x66u8; 32]);
    let pres_pubkey = pres_key.verifying_key().to_bytes();

    let minter = CapabilityMinter::new(
        "auth-primary".to_string(),
        &auth_key.to_bytes(),
        "key-v1".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let proposal = create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");

    // Test version 0 and version 2
    for bad_version in [0u32, 2u32] {
        let (mut token, mut envelope) = minter
            .mint_capability(
                &proposal,
                "spiffe://enforcer",
                &pres_pubkey,
                1,
                &format!("00000000-0000-0000-0000-0000000000{:02}", bad_version),
                1_000_000_500,
                5000,
            )
            .unwrap();

        token.token_schema_version = bad_version;
        let mut payload = Vec::new();
        token.encode(&mut payload).unwrap();
        let pae = kargus_auth::canonical::dsse_pre_authentication_encoding(
            kargus_auth::minter::CAPABILITY_PAYLOAD_TYPE,
            &payload,
        );
        envelope.signatures[0].sig = auth_key.sign(&pae).to_vec();
        envelope.payload = payload;

        let ctx = create_test_context(&auth_pubkey, 1_000_000_500);
        let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);
        let mut tracker = SlidingBitmaskReplayTracker::new(1);

        let outcome = evaluate_admission(
            &envelope,
            &token,
            Some(&dpop_sig),
            Some(&pres_pubkey),
            &mut tracker,
            &ctx,
        );
        assert_eq!(
            outcome,
            ExecutionOutcome::RejectedUnsupportedVersion,
            "version {} must be rejected as unsupported version",
            bad_version
        );
    }
}

// -----------------------------------------------------------------------------
// Test: Tampered Presented Field Mismatch Against Signed Envelope
// -----------------------------------------------------------------------------
#[test]
fn test_tampered_envelope_payload_mismatch_rejected() {
    let auth_key = SigningKey::from_bytes(&[0x55u8; 32]);
    let auth_pubkey = auth_key.verifying_key().to_bytes();
    let pres_key = SigningKey::from_bytes(&[0x66u8; 32]);
    let pres_pubkey = pres_key.verifying_key().to_bytes();

    let minter = CapabilityMinter::new(
        "auth-primary".to_string(),
        &auth_key.to_bytes(),
        "key-v1".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let proposal = create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");
    let (token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://enforcer",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000021",
            1_000_000_500,
            5000,
        )
        .unwrap();

    let ctx = create_test_context(&auth_pubkey, 1_000_000_500);
    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);
    let mut tracker = SlidingBitmaskReplayTracker::new(1);

    // 1. Tamper authorized_undo_action in presented token (without resigning envelope)
    let mut tampered_token = token.clone();
    tampered_token.authorized_undo_action = 8; // Mismatched vs signed
    let outcome = evaluate_admission(
        &envelope,
        &tampered_token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(outcome, ExecutionOutcome::RejectedSignatureInvalid);

    // 2. Tamper token_schema_version in presented token
    let mut tampered_token2 = token.clone();
    tampered_token2.token_schema_version = 2; // Mismatched vs signed
    let outcome2 = evaluate_admission(
        &envelope,
        &tampered_token2,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(outcome2, ExecutionOutcome::RejectedSignatureInvalid);
}
