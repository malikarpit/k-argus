// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # test_c09_b04_target_veto_dry_run.rs
//! Canonical integration test suite for Batch C09-B04:
//! Prove target veto, independent negative gate denial, and complete dry-run integration.
//!
//! Conforms to:
//! - ADR-0004 (Contract Schema & Signed Bytes)
//! - ADR-0005 (Cryptographic Primitives)
//! - ADR-0006 (Local IPC & DPoP Framing)
//! - ADR-0017 (Canonical 5-Tuple Process Anchor)
//! - ADR-0020 (Target PEP Sovereignty & Independent Revalidation)
//! - ADR-0024 (Autonomous Action Ceilings & Anti-Wildcard Discipline)
//! - Invariants INV-AUTH-01 through INV-AUTH-25, INV-ACT-10, INV-P10-09, INV-P11-09
//! - Gate C09 Roadmap Contract:
//!   "wrong host/incarnation/scope/key/presenter/expiry/nonce/policy/certificate all deny independently;
//!   the valid case admits dry-run with no kernel changes."

use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use ed25519_dalek::{Signer, SigningKey};
use kargus_auth::minter::CapabilityMinter;
use kargus_auth::policy::{compute_consequence_certificate_hash, PolicyEngine, PolicyRuleSet};
use kargus_auth::presenter::{build_execution_request, sign_dpop};
use kargus_auth::{KeyState, PublicKeyEntry, RotatablePublicKeyRing};
use kargus_common::{
    ActionProposalObject, CapabilityEnvelope, CapabilityToken, ConfirmationLevel,
    ContainmentActionType, ContainmentExecutionRequest, ExecutionOutcome, ProcessAnchor,
    CAPABILITY_TOKEN_SCHEMA_VERSION,
};
use kargus_pep::admission::{evaluate_admission, AdmissionContext};
use kargus_pep::dry_run::DryRunTracer;
use kargus_pep::recheck::{RecheckResult, StateRechecker};
use kargus_pep::replay::{
    target_replay_key, DurablePepReplayStore, PepReplayTracker, SlidingBitmaskReplayTracker,
};
use prost::Message;

const TEST_BOOT_UUID: &str = "00000000-0000-0000-0000-000000000001";
const TEST_BOOT_BYTES: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const TEST_CGROUP_UUID: &str = "0000000000000001";
const TEST_CGROUP_BYTES: [u8; 16] = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const TEST_PID: u32 = 42;
const TEST_PIDFD_BIRTH_NSEC: u64 = 1_000_000;
const TEST_MNT_NS_ID: u64 = 4026531840;

struct TestDirGuard {
    path: PathBuf,
}

impl TestDirGuard {
    fn new(prefix: &str) -> Self {
        Self::new_in(prefix, &std::env::temp_dir())
    }

    fn new_in(prefix: &str, parent: &Path) -> Self {
        let unique = format!(
            "kargus_c09_b04_{}_{}_{}",
            prefix,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let path = parent.join(unique);
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&path)
            .expect("exclusively create private test directory");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn create_test_keys() -> (SigningKey, [u8; 32], SigningKey, [u8; 32]) {
    let auth_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let auth_pubkey = auth_key.verifying_key().to_bytes();
    let pres_key = SigningKey::from_bytes(&[0x77u8; 32]);
    let pres_pubkey = pres_key.verifying_key().to_bytes();
    (auth_key, auth_pubkey, pres_key, pres_pubkey)
}

fn create_valid_proposal(action: ContainmentActionType, resource: &str) -> ActionProposalObject {
    let mut proposal = ActionProposalObject {
        proposal_id: "prop-dryrun-001".to_string(),
        target_process: Some(ProcessAnchor {
            host_boot_uuid: TEST_BOOT_UUID.to_string(),
            cgroup_uuid: TEST_CGROUP_UUID.to_string(),
            pidfd_birth_nsec: TEST_PIDFD_BIRTH_NSEC,
            host_pid: TEST_PID,
            mnt_ns_id: TEST_MNT_NS_ID,
        }),
        action_type: action as i32,
        estimated_availability_impact: 0.05,
        estimated_security_benefit: 0.90,
        supporting_evidence_ids: vec!["ev-c09-001".to_string()],
        consequence_certificate_hash: String::new(),
        proposal_time_ns: 1_000_000_000,
        analytical_model_version: "T1-v2.1.0".to_string(),
        target_resource: resource.to_string(),
        target_challenge_nonce: Vec::new(),
        required_target_incarnation: 1,
        require_human_override: false,
    };
    proposal.consequence_certificate_hash = compute_consequence_certificate_hash(&proposal);
    proposal
}

fn create_test_admission_context<'a>(
    auth_pubkey: &'a [u8; 32],
    dry_run_mode: bool,
) -> AdmissionContext<'a> {
    AdmissionContext {
        local_boot_uuid: TEST_BOOT_BYTES,
        local_cgroup_uuid: TEST_CGROUP_BYTES,
        local_pidfd_birth_nsec: TEST_PIDFD_BIRTH_NSEC,
        local_host_pid: TEST_PID,
        local_mnt_ns_id: TEST_MNT_NS_ID,
        min_policy_epoch: 1,
        current_topology_epoch: 1,
        current_time_ns: 1_000_000_500,
        presenter_execution_time_ns: None,
        current_wall_time_unix_ns: 1_000_000_500,
        key_lifecycle_time_unix_sec: 1,
        authority_public_key: auth_pubkey,
        key_ring: None,
        dry_run_mode,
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
// Test 1: Golden Benchmark Matrix Fixture Loads & Conforms to Schema
// =============================================================================
#[test]
fn test_golden_matrix_fixture_loads() {
    let fixture_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("contracts/fixtures/target_veto_dry_run_matrix.json");

    assert!(
        fixture_path.exists(),
        "Fixture target_veto_dry_run_matrix.json must exist at {}",
        fixture_path.display()
    );

    let content = fs::read_to_string(&fixture_path).expect("Read fixture file");
    let json: serde_json::Value =
        serde_json::from_str(&content).expect("Parse fixture JSON syntax");

    assert_eq!(
        json["schema_version"], "kargus.target.veto.dryrun.v1",
        "Schema version must match canonical contract"
    );
    assert_eq!(json["batch_id"], "C09-B04");

    let scenarios = json["scenarios"].as_array().expect("Scenarios array");
    assert!(
        scenarios.len() >= 25,
        "Matrix must contain at least 25 exhaustive benchmark scenarios, found {}",
        scenarios.len()
    );
}

// =============================================================================
// Test 2: Full End-to-End Proposal -> Policy -> Minter -> Presenter -> Dry-Run
// =============================================================================
#[test]
fn test_e2e_proposal_policy_minter_presenter_pep_dry_run_admitted() {
    let (auth_key, auth_pubkey, pres_key, pres_pubkey) = create_test_keys();
    let minter = CapabilityMinter::new(
        "auth-authority-primary".to_string(),
        &auth_key.to_bytes(),
        "key-auth-2026".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let proposal = create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");

    // 1. Policy Authority verifies & mints capability
    let (token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000001",
            1_000_000_500,
            5000,
        )
        .expect("Compliant proposal must mint successfully");

    assert_eq!(token.token_schema_version, CAPABILITY_TOKEN_SCHEMA_VERSION);
    assert_eq!(
        token.authorized_undo_action,
        ContainmentActionType::ActionTypeCgroupThaw as i32
    );
    assert_eq!(
        token.fallback_action,
        ContainmentActionType::ActionTypeSafeHold as i32
    );

    // 2. Presenter constructs DPoP attestation
    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, 1_000_000_500);

    // 3. Target PEP evaluates in dry-run mode
    let mut tracker = SlidingBitmaskReplayTracker::new(1);
    let ctx = create_test_admission_context(&auth_pubkey, true);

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
        ExecutionOutcome::DryRunAdmitted,
        "Valid dry-run capability must be admitted with DryRunAdmitted"
    );

    // 4. Verify DryRunTracer decision trace & zero-mutation guarantee
    let trace = DryRunTracer::trace_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );

    assert_eq!(trace.evaluated_outcome, "DRY_RUN_ADMITTED");
    assert_eq!(trace.outcome_code, ExecutionOutcome::DryRunAdmitted as i32);
    assert!(trace.dry_run_mode);
    assert!(
        trace.zero_side_effects_guaranteed,
        "Dry-run evaluation strictly guarantees ZERO OS or replay bitmask side effects"
    );
}

// =============================================================================
// Test 3: Independent Negative Gate — Wrong Host (Boot UUID, PID, Cgroup Mismatch)
// =============================================================================
#[test]
fn test_independent_negative_gate_wrong_host() {
    let (auth_key, auth_pubkey, pres_key, pres_pubkey) = create_test_keys();
    let minter = CapabilityMinter::new(
        "auth-authority-primary".to_string(),
        &auth_key.to_bytes(),
        "key-auth-2026".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let proposal = create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");
    let (token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000002",
            1_000_000_500,
            5000,
        )
        .expect("Minting succeeds");

    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, 1_000_000_500);
    let mut tracker = SlidingBitmaskReplayTracker::new(1);

    // Negative Case 1: Wrong Host Boot UUID
    let mut wrong_boot_ctx = create_test_admission_context(&auth_pubkey, true);
    wrong_boot_ctx.local_boot_uuid = [0xFF; 16]; // Mismatch
    let outcome1 = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &wrong_boot_ctx,
    );
    assert_eq!(
        outcome1,
        ExecutionOutcome::RejectedTargetMismatch,
        "Boot UUID mismatch must independently deny with RejectedTargetMismatch"
    );

    // Negative Case 2: Wrong Host PID
    let mut wrong_pid_ctx = create_test_admission_context(&auth_pubkey, true);
    wrong_pid_ctx.local_host_pid = 999; // Mismatch with token.target_process.host_pid (42)
    let outcome2 = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &wrong_pid_ctx,
    );
    assert_eq!(
        outcome2,
        ExecutionOutcome::RejectedTargetMismatch,
        "Host PID mismatch must independently deny with RejectedTargetMismatch"
    );

    // Negative Case 3: Wrong Cgroup UUID
    let mut wrong_cg_ctx = create_test_admission_context(&auth_pubkey, true);
    wrong_cg_ctx.local_cgroup_uuid = [0x99; 16];
    let outcome3 = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &wrong_cg_ctx,
    );
    assert_eq!(
        outcome3,
        ExecutionOutcome::RejectedTargetMismatch,
        "Cgroup mismatch must independently deny with RejectedTargetMismatch"
    );
}

// =============================================================================
// Test 4: Independent Negative Gate — Wrong Incarnation (Incarnation Fencing)
// =============================================================================
#[test]
fn test_independent_negative_gate_wrong_incarnation() {
    let (auth_key, auth_pubkey, pres_key, pres_pubkey) = create_test_keys();
    let minter = CapabilityMinter::new(
        "auth-authority-primary".to_string(),
        &auth_key.to_bytes(),
        "key-auth-2026".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let proposal = create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");
    let (token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000003",
            1_000_000_500,
            5000,
        )
        .expect("Minting succeeds");

    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, 1_000_000_500);
    let mut tracker = SlidingBitmaskReplayTracker::new(1);

    // Target node incarnation is 2, but token was minted requiring incarnation 1
    let mut fenced_ctx = create_test_admission_context(&auth_pubkey, true);
    fenced_ctx.local_target_incarnation_epoch = 2;

    let outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &fenced_ctx,
    );
    assert_eq!(
        outcome,
        ExecutionOutcome::RejectedFenceSuperseded,
        "Incarnation mismatch must independently deny with RejectedFenceSuperseded"
    );
}

// =============================================================================
// Test 5: Independent Negative Gate — Wrong Scope (Terminate, Wildcard, Blast Radius)
// =============================================================================
#[test]
fn test_independent_negative_gate_wrong_scope() {
    let (auth_key, auth_pubkey, pres_key, pres_pubkey) = create_test_keys();
    let minter = CapabilityMinter::new(
        "auth-authority-primary".to_string(),
        &auth_key.to_bytes(),
        "key-auth-2026".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let mut tracker = SlidingBitmaskReplayTracker::new(1);
    let ctx = create_test_admission_context(&auth_pubkey, true);

    let proposal_base = create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");
    let (base_token, base_env) = minter
        .mint_capability(
            &proposal_base,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000004",
            1_000_000_500,
            5000,
        )
        .expect("Base minting succeeds");

    // Negative Case 1: Unspecified Action Type (0)
    let mut invalid_token = base_token.clone();
    invalid_token.action_type = 0;
    let mut invalid_env = base_env.clone();
    invalid_env.payload = invalid_token.encode_to_vec();
    let pae0 = kargus_auth::canonical::dsse_pre_authentication_encoding(
        &invalid_env.payload_type,
        &invalid_env.payload,
    );
    invalid_env.signatures.clear();
    invalid_env.signatures.push(kargus_common::SignatureEntry {
        key_id: "key-auth-2026".to_string(),
        sig: auth_key.sign(&pae0).to_bytes().to_vec(),
    });
    let dpop0 = sign_dpop(&pres_key, &invalid_env.payload, 1_000_000_500);
    let outcome0 = evaluate_admission(
        &invalid_env,
        &invalid_token,
        Some(&dpop0),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(
        outcome0,
        ExecutionOutcome::RejectedParameterOutOfBounds,
        "Opcode 0 must reject with RejectedParameterOutOfBounds"
    );

    // Negative Case 2: Autonomous Process Termination Veto (ADR-0024)
    // Even if an authority minted PROCESS_TERMINATE, target PEP independently vetoes
    let mut term_token = base_token.clone();
    term_token.action_type = ContainmentActionType::ActionTypeProcessTerminate as i32;
    let mut term_env = base_env.clone();
    term_env.payload = term_token.encode_to_vec();
    let pae_term = kargus_auth::canonical::dsse_pre_authentication_encoding(
        &term_env.payload_type,
        &term_env.payload,
    );
    term_env.signatures.clear();
    term_env.signatures.push(kargus_common::SignatureEntry {
        key_id: "key-auth-2026".to_string(),
        sig: auth_key.sign(&pae_term).to_bytes().to_vec(),
    });
    let dpop_term = sign_dpop(&pres_key, &term_env.payload, 1_000_000_500);
    let outcome_term = evaluate_admission(
        &term_env,
        &term_token,
        Some(&dpop_term),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(
        outcome_term,
        ExecutionOutcome::RejectedLocalInvariantVeto,
        "Autonomous process termination must independently veto with RejectedLocalInvariantVeto"
    );

    // Negative Case 3: Blast Radius Exceeded
    let proposal_blast = create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");
    let (blast_token, blast_env) = minter
        .mint_capability(
            &proposal_blast,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000004",
            1_000_000_500,
            5000,
        )
        .expect("Minting succeeds");
    let dpop_blast = sign_dpop(&pres_key, &blast_env.payload, 1_000_000_500);
    let mut blast_ctx = ctx.clone();
    blast_ctx.active_affected_nodes = 5; // active 5 + 1 = 6 > blast_radius_max_nodes (1)
    let outcome_blast = evaluate_admission(
        &blast_env,
        &blast_token,
        Some(&dpop_blast),
        Some(&pres_pubkey),
        &mut tracker,
        &blast_ctx,
    );
    assert_eq!(
        outcome_blast,
        ExecutionOutcome::RejectedBlastRadiusExceeded,
        "Blast radius exceeded must independently deny with RejectedBlastRadiusExceeded"
    );
}

// =============================================================================
// Test 6: Independent Negative Gate — Wrong Key (Untrusted, Revoked, Tampered)
// =============================================================================
#[test]
fn test_independent_negative_gate_wrong_key() {
    let (auth_key, auth_pubkey, pres_key, pres_pubkey) = create_test_keys();
    let minter = CapabilityMinter::new(
        "auth-authority-primary".to_string(),
        &auth_key.to_bytes(),
        "key-auth-2026".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let proposal = create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");
    let (token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000005",
            1_000_000_500,
            5000,
        )
        .expect("Minting succeeds");

    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, 1_000_000_500);
    let mut tracker = SlidingBitmaskReplayTracker::new(1);

    // Negative Case 1: Untrusted Authority Key (different public key)
    let untrusted_auth_pubkey = [0x99u8; 32];
    let untrusted_ctx = create_test_admission_context(&untrusted_auth_pubkey, true);
    let outcome_key = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &untrusted_ctx,
    );
    assert_eq!(
        outcome_key,
        ExecutionOutcome::RejectedSignatureInvalid,
        "Unknown authority key must independently deny with RejectedSignatureInvalid"
    );

    // Negative Case 2: Revoked Key in Key Ring
    let mut ring = RotatablePublicKeyRing::new(1);
    ring.keys.insert(
        "key-auth-2026".to_string(),
        PublicKeyEntry {
            key_id: "key-auth-2026".to_string(),
            verifying_key_bytes: auth_pubkey,
            state: KeyState::Active,
            activated_at_unix: 500,
            retired_at_unix: 0,
            grace_period_sec: 300,
        },
    );
    ring.revoked_key_ids
        .insert("key-auth-2026".to_string(), 750); // Mark revoked
    let mut revoked_ctx = create_test_admission_context(&auth_pubkey, true);
    revoked_ctx.key_ring = Some(&ring);
    let outcome_rev = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &revoked_ctx,
    );
    assert_eq!(
        outcome_rev,
        ExecutionOutcome::RejectedSignatureInvalid,
        "Revoked key must independently deny with RejectedSignatureInvalid"
    );

    // Negative Case 3: Tampered DSSE Payload Bytes
    let mut tampered_env = envelope.clone();
    tampered_env.payload[10] ^= 0xFF; // Bit flip in payload
    let outcome_tamper = evaluate_admission(
        &tampered_env,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &create_test_admission_context(&auth_pubkey, true),
    );
    assert_eq!(
        outcome_tamper,
        ExecutionOutcome::RejectedSignatureInvalid,
        "Tampered payload must independently deny with RejectedSignatureInvalid"
    );
}

// =============================================================================
// Test 7: Independent Negative Gate — Wrong Presenter (Key Mismatch, Bad DPoP, Skew)
// =============================================================================
#[test]
fn test_independent_negative_gate_wrong_presenter() {
    let (auth_key, auth_pubkey, pres_key, pres_pubkey) = create_test_keys();
    let minter = CapabilityMinter::new(
        "auth-authority-primary".to_string(),
        &auth_key.to_bytes(),
        "key-auth-2026".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let proposal = create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");
    let (token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000006",
            1_000_000_500,
            5000,
        )
        .expect("Minting succeeds");

    let mut tracker = SlidingBitmaskReplayTracker::new(1);
    let ctx = create_test_admission_context(&auth_pubkey, true);

    // Negative Case 1: Presenter Key Mismatch (different presenter tries to present token)
    let rogue_key = SigningKey::from_bytes(&[0x88u8; 32]);
    let rogue_pubkey = rogue_key.verifying_key().to_bytes();
    let rogue_dpop = sign_dpop(&rogue_key, &envelope.payload, 1_000_000_500);

    let outcome_pres_mismatch = evaluate_admission(
        &envelope,
        &token,
        Some(&rogue_dpop),
        Some(&rogue_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(
        outcome_pres_mismatch,
        ExecutionOutcome::RejectedPresenterMismatch,
        "Mismatched presenter pubkey must independently deny with RejectedPresenterMismatch"
    );

    // Negative Case 2: Corrupted DPoP Signature Bytes
    let mut bad_dpop = sign_dpop(&pres_key, &envelope.payload, 1_000_000_500);
    bad_dpop[0] ^= 0xEE;
    let outcome_bad_dpop = evaluate_admission(
        &envelope,
        &token,
        Some(&bad_dpop),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(
        outcome_bad_dpop,
        ExecutionOutcome::RejectedPresenterMismatch,
        "Invalid DPoP signature must independently deny with RejectedPresenterMismatch"
    );

    // Negative Case 3: Presenter Execution Timestamp Skew Exceeded (> 100ms)
    let mut skewed_ctx = ctx.clone();
    skewed_ctx.presenter_execution_time_ns = Some(1_000_000_500 + 250_000_000); // +250ms skew
    let skewed_dpop = sign_dpop(&pres_key, &envelope.payload, 1_000_000_500 + 250_000_000);
    let outcome_skew = evaluate_admission(
        &envelope,
        &token,
        Some(&skewed_dpop),
        Some(&pres_pubkey),
        &mut tracker,
        &skewed_ctx,
    );
    assert_eq!(
        outcome_skew,
        ExecutionOutcome::RejectedPresenterMismatch,
        "Presenter clock skew > 100ms must independently deny with RejectedPresenterMismatch"
    );
}

// =============================================================================
// Test 8: Independent Negative Gate — Wrong Expiry (Lease Expired, Challenge Expired)
// =============================================================================
#[test]
fn test_independent_negative_gate_wrong_expiry() {
    let (auth_key, auth_pubkey, pres_key, pres_pubkey) = create_test_keys();
    let minter = CapabilityMinter::new(
        "auth-authority-primary".to_string(),
        &auth_key.to_bytes(),
        "key-auth-2026".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let proposal = create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");
    let (token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000007",
            1_000_000_500,
            5000, // 5000ms lease -> expires at 1_000_000_500 + 5_000_000_000
        )
        .expect("Minting succeeds");

    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, 1_000_000_500);
    let mut tracker = SlidingBitmaskReplayTracker::new(1);

    // Negative Case 1: Lease Expired (evaluated after not_after_ns + 100ms tolerance)
    let mut expired_ctx = create_test_admission_context(&auth_pubkey, true);
    expired_ctx.current_wall_time_unix_ns =
        token.validity.as_ref().unwrap().not_after_ns + 200_000_000;
    let outcome_expired = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &expired_ctx,
    );
    assert_eq!(
        outcome_expired,
        ExecutionOutcome::RejectedLeaseExpired,
        "Expired lease must independently deny with RejectedLeaseExpired"
    );

    // Negative Case 2: Lease Not Yet Valid (evaluated before not_before_ns - 100ms tolerance)
    let mut not_yet_ctx = create_test_admission_context(&auth_pubkey, true);
    not_yet_ctx.current_wall_time_unix_ns =
        token.validity.as_ref().unwrap().not_before_ns - 200_000_000;
    let outcome_not_yet = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &not_yet_ctx,
    );
    assert_eq!(
        outcome_not_yet,
        ExecutionOutcome::RejectedLeaseExpired,
        "Pre-validity lease must independently deny with RejectedLeaseExpired"
    );

    // Negative Case 3: Zero-Clock Challenge Boottime TTL Expired (> 500ms)
    let mut challenge_prop =
        create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");
    let challenge_nonce = [0xCC; 16];
    challenge_prop.target_challenge_nonce = challenge_nonce.to_vec();
    challenge_prop.consequence_certificate_hash =
        compute_consequence_certificate_hash(&challenge_prop);
    let (chal_token, chal_env) = minter
        .mint_capability(
            &challenge_prop,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000008",
            1_000_000_500,
            5000,
        )
        .expect("Minting succeeds");
    let chal_dpop = sign_dpop(&pres_key, &chal_env.payload, 1_000_000_500);
    let mut chal_ctx = create_test_admission_context(&auth_pubkey, true);
    chal_ctx.pending_challenge_nonce = Some(challenge_nonce);
    let current_boot = kargus_common::try_boottime_now_ns().unwrap_or(1_000_000_000);
    chal_ctx.challenge_issued_boottime_ns = Some(current_boot.saturating_sub(600_000_000)); // 600ms ago (> 500ms)
    chal_ctx.challenge_ttl_ms = Some(500);

    let outcome_chal_exp = evaluate_admission(
        &chal_env,
        &chal_token,
        Some(&chal_dpop),
        Some(&pres_pubkey),
        &mut tracker,
        &chal_ctx,
    );
    assert_eq!(
        outcome_chal_exp,
        ExecutionOutcome::RejectedChallengeExpired,
        "Expired target challenge must independently deny with RejectedChallengeExpired"
    );
}

// =============================================================================
// Test 9: Independent Negative Gate — Wrong Nonce (Replay in WAL, Challenge Mismatch)
// =============================================================================
#[test]
fn test_independent_negative_gate_wrong_nonce() {
    let (auth_key, auth_pubkey, pres_key, pres_pubkey) = create_test_keys();
    let minter = CapabilityMinter::new(
        "auth-authority-primary".to_string(),
        &auth_key.to_bytes(),
        "key-auth-2026".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let proposal = create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");
    let (token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000009",
            1_000_000_500,
            5000,
        )
        .expect("Minting succeeds");

    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, 1_000_000_500);

    // Negative Case 1: Replayed Nonce in Durable WAL
    let guard = TestDirGuard::new("replay_store");
    let mut durable_store = DurablePepReplayStore::open(guard.path()).unwrap();

    let replay_key = target_replay_key(
        &TEST_BOOT_BYTES,
        1,
        TEST_PIDFD_BIRTH_NSEC,
        TEST_PID,
        TEST_MNT_NS_ID,
    );
    let nonce_bytes = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];

    // Pre-commit the nonce into durable store
    durable_store.commit_replay_for_target(&replay_key, 1, &nonce_bytes);

    let ctx = create_test_admission_context(&auth_pubkey, true);
    let outcome_replay = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut durable_store,
        &ctx,
    );
    assert_eq!(
        outcome_replay,
        ExecutionOutcome::RejectedNonceReplayed,
        "Replayed nonce must independently deny with RejectedNonceReplayed"
    );

    // Negative Case 2: Challenge Nonce Mismatch
    let mut tracker = SlidingBitmaskReplayTracker::new(1);
    let mut chal_prop = create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");
    chal_prop.target_challenge_nonce = vec![0x11; 16];
    chal_prop.consequence_certificate_hash = compute_consequence_certificate_hash(&chal_prop);
    let (chal_tok, chal_env) = minter
        .mint_capability(
            &chal_prop,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-00000000000a",
            1_000_000_500,
            5000,
        )
        .expect("Minting succeeds");
    let chal_dpop = sign_dpop(&pres_key, &chal_env.payload, 1_000_000_500);
    let mut chal_ctx = ctx.clone();
    chal_ctx.pending_challenge_nonce = Some([0x22; 16]); // Mismatch with token's [0x11; 16]
    let outcome_chal_mismatch = evaluate_admission(
        &chal_env,
        &chal_tok,
        Some(&chal_dpop),
        Some(&pres_pubkey),
        &mut tracker,
        &chal_ctx,
    );
    assert_eq!(
        outcome_chal_mismatch,
        ExecutionOutcome::RejectedChallengeMismatch,
        "Challenge nonce mismatch must independently deny with RejectedChallengeMismatch"
    );
}

// =============================================================================
// Test 10: Independent Negative Gate — Wrong Policy & Target Local Vetoes
// =============================================================================
#[test]
fn test_independent_negative_gate_wrong_policy_and_target_veto() {
    let (auth_key, auth_pubkey, pres_key, pres_pubkey) = create_test_keys();
    let minter = CapabilityMinter::new(
        "auth-authority-primary".to_string(),
        &auth_key.to_bytes(),
        "key-auth-2026".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let proposal = create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");
    let (token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-00000000000b",
            1_000_000_500,
            5000,
        )
        .expect("Minting succeeds");

    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, 1_000_000_500);
    let mut tracker = SlidingBitmaskReplayTracker::new(1);

    // Negative Case 1: Stale Policy Epoch (token epoch 1 < target min policy epoch 2)
    let mut stale_pol_ctx = create_test_admission_context(&auth_pubkey, true);
    stale_pol_ctx.min_policy_epoch = 2;
    let outcome_pol = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &stale_pol_ctx,
    );
    assert_eq!(
        outcome_pol,
        ExecutionOutcome::RejectedStalePolicyEpoch,
        "Stale policy epoch must independently deny with RejectedStalePolicyEpoch"
    );

    // Negative Case 2: Topology Epoch Mismatch (token topology 1 != target topology 3)
    let mut topo_ctx = create_test_admission_context(&auth_pubkey, true);
    topo_ctx.current_topology_epoch = 3;
    let outcome_topo = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &topo_ctx,
    );
    assert_eq!(
        outcome_topo,
        ExecutionOutcome::RejectedTopologyEpochMismatch,
        "Topology mismatch must independently deny with RejectedTopologyEpochMismatch"
    );

    // Negative Case 3: Target Critical Resource Veto (is_essential_service: true)
    // PROVES: Issuer, mesh, or operator decision CANNOT override local safety!
    let mut critical_ctx = create_test_admission_context(&auth_pubkey, true);
    critical_ctx.is_essential_service = true;
    let outcome_critical = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &critical_ctx,
    );
    assert_eq!(
        outcome_critical,
        ExecutionOutcome::RejectedLocalInvariantVeto,
        "Critical target service must independently veto with RejectedLocalInvariantVeto"
    );

    // Negative Case 4: Target Local Network Release Veto (allow_network_release: false)
    let net_prop = create_valid_proposal(
        ContainmentActionType::ActionTypeNetworkRelease,
        "198.51.100.0/24",
    );
    let (net_token, net_env) = minter
        .mint_capability(
            &net_prop,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-00000000000c",
            1_000_000_500,
            5000,
        )
        .expect("Minting succeeds");
    let net_dpop = sign_dpop(&pres_key, &net_env.payload, 1_000_000_500);
    let mut net_veto_ctx = create_test_admission_context(&auth_pubkey, true);
    net_veto_ctx.allow_network_release = false; // Local PEP opt-out
    let outcome_net_veto = evaluate_admission(
        &net_env,
        &net_token,
        Some(&net_dpop),
        Some(&pres_pubkey),
        &mut tracker,
        &net_veto_ctx,
    );
    assert_eq!(
        outcome_net_veto,
        ExecutionOutcome::RejectedLocalInvariantVeto,
        "Local network release veto must independently deny with RejectedLocalInvariantVeto"
    );

    // Negative Case 5: Target Local BPF Release Veto (allow_bpf_release: false)
    let bpf_prop = create_valid_proposal(ContainmentActionType::ActionTypeBpfLsmRelease, "");
    let (bpf_token, bpf_env) = minter
        .mint_capability(
            &bpf_prop,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-00000000000d",
            1_000_000_500,
            5000,
        )
        .expect("Minting succeeds");
    let bpf_dpop = sign_dpop(&pres_key, &bpf_env.payload, 1_000_000_500);
    let mut bpf_veto_ctx = create_test_admission_context(&auth_pubkey, true);
    bpf_veto_ctx.allow_bpf_release = false; // Local PEP opt-out
    let outcome_bpf_veto = evaluate_admission(
        &bpf_env,
        &bpf_token,
        Some(&bpf_dpop),
        Some(&pres_pubkey),
        &mut tracker,
        &bpf_veto_ctx,
    );
    assert_eq!(
        outcome_bpf_veto,
        ExecutionOutcome::RejectedLocalInvariantVeto,
        "Local BPF release veto must independently deny with RejectedLocalInvariantVeto"
    );
}

// =============================================================================
// Test 11: Independent Negative Gate — Wrong Certificate (Missing, Format, Mismatch)
// =============================================================================
#[test]
fn test_independent_negative_gate_wrong_certificate() {
    let (auth_key, auth_pubkey, pres_key, pres_pubkey) = create_test_keys();
    let minter = CapabilityMinter::new(
        "auth-authority-primary".to_string(),
        &auth_key.to_bytes(),
        "key-auth-2026".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let mut tracker = SlidingBitmaskReplayTracker::new(1);

    // Negative Case 1: Missing Consequence Certificate when strictly required
    let mut missing_prop = create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");
    // Proposal without certificate is rejected at policy evaluation (INV-AUTH-09)
    missing_prop.consequence_certificate_hash = "".to_string();
    let engine = PolicyEngine::new(PolicyRuleSet::default());
    let policy_res = engine.evaluate(&missing_prop);
    assert!(
        policy_res.is_err(),
        "Policy engine must reject proposal missing consequence certificate"
    );

    // If an attacker attempts to bypass minter policy and synthesize a capability without certificate:
    let mut missing_token = CapabilityToken {
        capability_id: "cap-no-cert-001".to_string(),
        action_type: ContainmentActionType::ActionTypeCgroupFreeze as i32,
        consequence_cert_hash: "".to_string(),
        token_schema_version: CAPABILITY_TOKEN_SCHEMA_VERSION,
        issuer_authority_id: "auth-authority-primary".to_string(),
        presenter_key_hash: blake3::hash(&pres_pubkey).as_bytes().to_vec(),
        ..Default::default()
    };
    missing_token.target_process = Some(ProcessAnchor {
        host_boot_uuid: TEST_BOOT_UUID.to_string(),
        cgroup_uuid: TEST_CGROUP_UUID.to_string(),
        pidfd_birth_nsec: TEST_PIDFD_BIRTH_NSEC,
        host_pid: TEST_PID,
        mnt_ns_id: TEST_MNT_NS_ID,
    });
    let mut missing_env = CapabilityEnvelope {
        payload_type: "application/vnd.kargus.capability+proto".to_string(),
        payload: missing_token.encode_to_vec(),
        ..Default::default()
    };
    let pae_missing = kargus_auth::canonical::dsse_pre_authentication_encoding(
        &missing_env.payload_type,
        &missing_env.payload,
    );
    missing_env.signatures.push(kargus_common::SignatureEntry {
        key_id: "key-auth-2026".to_string(),
        sig: auth_key.sign(&pae_missing).to_bytes().to_vec(),
    });
    let missing_dpop = sign_dpop(&pres_key, &missing_env.payload, 1_000_000_500);

    let mut req_cert_ctx = create_test_admission_context(&auth_pubkey, true);
    req_cert_ctx.require_consequence_certificate = true;
    let outcome_no_cert = evaluate_admission(
        &missing_env,
        &missing_token,
        Some(&missing_dpop),
        Some(&pres_pubkey),
        &mut tracker,
        &req_cert_ctx,
    );
    assert_eq!(
        outcome_no_cert,
        ExecutionOutcome::RejectedParameterOutOfBounds,
        "Missing certificate must independently deny with RejectedParameterOutOfBounds"
    );

    // Negative Case 2: Mismatched Consequence Certificate Hash
    let valid_prop = create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");
    let (valid_token, valid_env) = minter
        .mint_capability(
            &valid_prop,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-00000000000e",
            1_000_000_500,
            5000,
        )
        .expect("Minting succeeds");
    let valid_dpop = sign_dpop(&pres_key, &valid_env.payload, 1_000_000_500);

    let mut mismatch_cert_ctx = create_test_admission_context(&auth_pubkey, true);
    mismatch_cert_ctx.expected_consequence_cert_hash =
        Some("blake3:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    let outcome_mismatch_cert = evaluate_admission(
        &valid_env,
        &valid_token,
        Some(&valid_dpop),
        Some(&pres_pubkey),
        &mut tracker,
        &mismatch_cert_ctx,
    );
    assert_eq!(
        outcome_mismatch_cert,
        ExecutionOutcome::RejectedLocalInvariantVeto,
        "Mismatched certificate must independently deny with RejectedLocalInvariantVeto"
    );

    // Negative Case 3: Forged / Dummy Consequence Certificate Format
    let mut dummy_token = valid_token.clone();
    dummy_token.consequence_cert_hash = "dummy-placeholder-certificate".to_string();
    let mut dummy_env = valid_env.clone();
    dummy_env.payload = dummy_token.encode_to_vec();
    let pae_dummy = kargus_auth::canonical::dsse_pre_authentication_encoding(
        &dummy_env.payload_type,
        &dummy_env.payload,
    );
    dummy_env.signatures.clear();
    dummy_env.signatures.push(kargus_common::SignatureEntry {
        key_id: "key-auth-2026".to_string(),
        sig: auth_key.sign(&pae_dummy).to_bytes().to_vec(),
    });
    let dummy_dpop = sign_dpop(&pres_key, &dummy_env.payload, 1_000_000_500);

    let mut dummy_ctx = create_test_admission_context(&auth_pubkey, true);
    dummy_ctx.require_consequence_certificate = true;
    let outcome_dummy = evaluate_admission(
        &dummy_env,
        &dummy_token,
        Some(&dummy_dpop),
        Some(&pres_pubkey),
        &mut tracker,
        &dummy_ctx,
    );
    assert_eq!(
        outcome_dummy,
        ExecutionOutcome::RejectedParameterOutOfBounds,
        "Malformed / dummy certificate must independently deny with RejectedParameterOutOfBounds"
    );
}

// =============================================================================
// Test 12: Target State Mutation Pre-Admission Veto (TOCTOU Defense)
// =============================================================================
#[test]
fn test_target_state_mutation_pre_admission_veto() {
    let (auth_key, auth_pubkey, pres_key, pres_pubkey) = create_test_keys();
    let minter = CapabilityMinter::new(
        "auth-authority-primary".to_string(),
        &auth_key.to_bytes(),
        "key-auth-2026".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let proposal = create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");
    let (token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-00000000000f",
            1_000_000_500,
            5000,
        )
        .expect("Minting succeeds");

    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, 1_000_000_500);
    let mut tracker = SlidingBitmaskReplayTracker::new(1);

    // Scenario: Target state mutates immediately before admission.
    // The target process exited, or the PID recycled to a different workload with a new birth timestamp.
    let mut mutated_ctx = create_test_admission_context(&auth_pubkey, true);
    mutated_ctx.local_pidfd_birth_nsec = TEST_PIDFD_BIRTH_NSEC + 500_000; // PID was recycled!

    let outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &mutated_ctx,
    );

    assert_eq!(
        outcome,
        ExecutionOutcome::RejectedTargetMismatch,
        "Mutated target state immediately before admission must deny with RejectedTargetMismatch"
    );

    // Verify StateRechecker on synthetic offline procfs
    let guard = TestDirGuard::new("procfs_recheck");
    let pid_dir = guard.path().join(format!("{}", TEST_PID));
    fs::create_dir_all(&pid_dir).unwrap();
    fs::write(pid_dir.join("cgroup"), "0::/user.slice/user-1000.slice\n").unwrap();

    let anchor = ProcessAnchor {
        host_boot_uuid: TEST_BOOT_UUID.to_string(),
        cgroup_uuid: TEST_CGROUP_UUID.to_string(),
        pidfd_birth_nsec: TEST_PIDFD_BIRTH_NSEC,
        host_pid: TEST_PID,
        mnt_ns_id: TEST_MNT_NS_ID,
    };

    // Before mutation: StateRechecker inspects path
    let check_pre = StateRechecker::verify_and_pin_target_with_root(&anchor, guard.path());
    assert!(check_pre.is_ok());

    // Target process mutates / exits (simulated by deleting pid directory)
    fs::remove_dir_all(&pid_dir).unwrap();
    let check_post =
        StateRechecker::verify_and_pin_target_with_root(&anchor, guard.path()).unwrap();
    match check_post {
        RecheckResult::TargetExited => {
            // Expected: Process exited immediately before admission
        }
        other => panic!(
            "Expected TargetExited upon procfs directory removal, got {:?}",
            other
        ),
    }
}

// =============================================================================
// Test 13: Delivery ACK is NOT Admission Guarantee
// =============================================================================
#[test]
fn test_delivery_ack_is_not_admission_guarantee() {
    let (auth_key, auth_pubkey, pres_key, pres_pubkey) = create_test_keys();
    let minter = CapabilityMinter::new(
        "auth-authority-primary".to_string(),
        &auth_key.to_bytes(),
        "key-auth-2026".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    // Capability minted for a target marked as critical service on target node
    let proposal = create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");
    let (_token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/target-node",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000010",
            1_000_000_500,
            5000,
        )
        .expect("Minting succeeds");

    let req = build_execution_request(envelope.clone(), &pres_key, 1_000_000_500);

    // Keep short socket path to avoid SUN_LEN limits on macOS
    let socket_guard = TestDirGuard::new_in("ack", Path::new("/tmp"));
    let socket_path = socket_guard.path().join("pep.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();

    let server_ran = Arc::new(AtomicBool::new(false));
    let server_ran_clone = server_ran.clone();

    // Spawn mock target PEP UDS listener that exercises admission and returns rejection
    let server_handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        server_ran_clone.store(true, Ordering::SeqCst);

        // Read 4-byte length prefix + payload
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).unwrap();
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf).unwrap();

        let req_decoded = ContainmentExecutionRequest::decode(&buf[..]).unwrap();
        let env_decoded = req_decoded.envelope.unwrap();
        let tok_decoded = CapabilityToken::decode(&env_decoded.payload[..]).unwrap();

        // Target PEP evaluates admission with local critical service veto
        let mut tracker = SlidingBitmaskReplayTracker::new(1);
        let mut ctx = create_test_admission_context(&auth_pubkey, true);
        ctx.is_essential_service = true; // Target-side critical service veto

        let outcome = evaluate_admission(
            &env_decoded,
            &tok_decoded,
            Some(&req_decoded.proof_of_possession_sig),
            Some(&pres_pubkey),
            &mut tracker,
            &ctx,
        );

        assert_eq!(outcome, ExecutionOutcome::RejectedLocalInvariantVeto);

        // Send back rejection response with ConfirmationLevel::Unspecified
        let outcome_code = (outcome as i32).to_be_bytes();
        let conf_code = (ConfirmationLevel::Unspecified as i32).to_be_bytes();
        let latency_bytes = 150_000u64.to_be_bytes();

        let mut resp = Vec::new();
        resp.extend_from_slice(&outcome_code);
        resp.extend_from_slice(&conf_code);
        resp.extend_from_slice(&latency_bytes);

        let resp_len = (resp.len() as u32).to_be_bytes();
        stream.write_all(&resp_len).unwrap();
        stream.write_all(&resp).unwrap();
        stream.flush().unwrap();
    });

    // Present capability over UDS using presenter client
    let (outcome, conf_level, latency_ns) =
        kargus_auth::presenter::present_capability_to_pep(&socket_path, &req)
            .expect("UDS connection and transport delivery must succeed (ACK)");

    server_handle.join().unwrap();
    let _ = fs::remove_file(&socket_path);

    assert!(server_ran.load(Ordering::SeqCst));
    // Core Invariant Verified:
    // Delivery ACK succeeds at the transport layer, BUT admission evaluation vetoed!
    assert_eq!(
        outcome,
        ExecutionOutcome::RejectedLocalInvariantVeto,
        "Target PEP veto must be preserved across transport; delivery ACK != admission"
    );
    assert_eq!(
        conf_level,
        ConfirmationLevel::Unspecified,
        "Confirmation level must remain Unspecified, proving zero kernel actuation occurred"
    );
    assert!(latency_ns > 0);
}
