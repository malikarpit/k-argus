//! # test_negative_matrix.rs
//! Comprehensive 16-Threat Verification Suite (T12 to T27) testing deny-by-default
//! behavior and target admission gate Phi_admit invariants (INV-AUTH-03, INV-AUTH-15).

use ed25519_dalek::{Signer, SigningKey};
use kargus_auth::{CapabilityMinter, PolicyEngine, PolicyRuleSet};
use kargus_common::{
    ActionProposalObject, ContainmentActionType, ExecutionOutcome, ProcessAnchor,
};
use kargus_pep::{evaluate_admission, AdmissionContext, SlidingBitmaskReplayTracker};

const TEST_BOOT_UUID: &str = "11111111-1111-1111-1111-111111111111";
const TEST_CGROUP_UUID: &str = "22222222-2222-2222-2222-222222222222";
const TEST_BOOT_BYTES: [u8; 16] = [0x11; 16];
const TEST_CGROUP_BYTES: [u8; 16] = [0x22; 16];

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
        proposal_id: "prop-001".to_string(),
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
        supporting_evidence_ids: vec!["ev-1".to_string()],
        consequence_certificate_hash: "cert-hash-valid".to_string(),
        proposal_time_ns: 1_000_000_000,
        analytical_model_version: "T1-v2.1.0".to_string(),
    }
}

fn standard_context<'a>(auth_pubkey: &'a [u8; 32]) -> AdmissionContext<'a> {
    AdmissionContext {
        local_boot_uuid: TEST_BOOT_BYTES,
        local_cgroup_uuid: TEST_CGROUP_BYTES,
        local_pidfd_birth_nsec: 1_000_000,
        local_host_pid: 42,
        local_mnt_ns_id: 4026531840,
        min_policy_epoch: 1,
        current_topology_epoch: 1,
        current_time_ns: 1_000_000_500,
        authority_public_key: auth_pubkey,
        dry_run_mode: false,
        actuator_ready: true,
        active_affected_nodes: 0,
        is_essential_service: false,
    }
}

fn sign_dpop(pres_key: &SigningKey, payload: &[u8], t_exec: u64) -> Vec<u8> {
    let mut msg = blake3::hash(payload).as_bytes().to_vec();
    msg.extend_from_slice(&t_exec.to_be_bytes());
    pres_key.sign(&msg).to_vec()
}

// -----------------------------------------------------------------------------
// T12: Proposal Forgery (Unverified Consequence Certificate)
// -----------------------------------------------------------------------------
#[test]
fn test_t12_proposal_forgery_rejected() {
    let (_, _, _, pres_pubkey, minter, _) = setup_test_rig();
    let mut proposal = valid_proposal();
    proposal.consequence_certificate_hash = "".to_string(); // Forged proposal without CC_A

    let res = minter.mint_capability(
        &proposal,
        "spiffe://enforcer",
        &pres_pubkey,
        1,
        "00000000-0000-0000-0000-000000000012",
        1_000_000_500,
        5000,
    );
    assert!(res.is_err());
}

// -----------------------------------------------------------------------------
// T13: Capability Interception & Theft (Mismatched Presenter Key)
// -----------------------------------------------------------------------------
#[test]
fn test_t13_capability_theft_rejected_phi_2() {
    let (_, auth_pubkey, _, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = valid_proposal();
    let (token, envelope) = minter
        .mint_capability(&proposal, "spiffe://enforcer", &pres_pubkey, 1, "00000000-0000-0000-0000-000000000013", 1_000_000_500, 5000)
        .unwrap();

    let thief_key = SigningKey::from_bytes(&[0x99u8; 32]);
    let thief_pubkey = thief_key.verifying_key().to_bytes();
    let thief_sig = sign_dpop(&thief_key, &envelope.payload, 1_000_000_500);

    let ctx = standard_context(&auth_pubkey);
    let outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&thief_sig),
        Some(&thief_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(outcome, ExecutionOutcome::RejectedPresenterMismatch);
}

// -----------------------------------------------------------------------------
// T14: Temporal Replay (Expired Lease)
// -----------------------------------------------------------------------------
#[test]
fn test_t14_temporal_replay_rejected_phi_5() {
    let (_, auth_pubkey, pres_key, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = valid_proposal();
    let (token, envelope) = minter
        .mint_capability(&proposal, "spiffe://enforcer", &pres_pubkey, 1, "00000000-0000-0000-0000-000000000014", 1_000_000_000, 5000)
        .unwrap();

    let mut ctx = standard_context(&auth_pubkey);
    ctx.current_time_ns = 1_000_000_000 + 6_000_000_000; // 6s later (lease expired after 5s)
    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);

    let outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(outcome, ExecutionOutcome::RejectedLeaseExpired);
}

// -----------------------------------------------------------------------------
// T15: Cross-Target Replay (Token for Pod X presented to Pod Y)
// -----------------------------------------------------------------------------
#[test]
fn test_t15_cross_target_replay_rejected_phi_3() {
    let (_, auth_pubkey, pres_key, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = valid_proposal();
    let (token, envelope) = minter
        .mint_capability(&proposal, "spiffe://enforcer", &pres_pubkey, 1, "00000000-0000-0000-0000-000000000015", 1_000_000_500, 5000)
        .unwrap();

    let mut ctx = standard_context(&auth_pubkey);
    ctx.local_cgroup_uuid = [0x99; 16]; // Wrong target cgroup!
    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);

    let outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(outcome, ExecutionOutcome::RejectedTargetMismatch);
}

// -----------------------------------------------------------------------------
// T16: Parameter Escalation (Action Digest Mismatch)
// -----------------------------------------------------------------------------
#[test]
fn test_t16_parameter_escalation_rejected_phi_4() {
    let (_, auth_pubkey, pres_key, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = valid_proposal();
    let (mut token, envelope) = minter
        .mint_capability(&proposal, "spiffe://enforcer", &pres_pubkey, 1, "00000000-0000-0000-0000-000000000016", 1_000_000_500, 5000)
        .unwrap();

    // Attacker modifies max_duration_ms without recomputing digest
    if let Some(params) = token.parameter_bounds.as_mut() {
        params.max_duration_ms = 999_999;
    }

    let ctx = standard_context(&auth_pubkey);
    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);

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
// T17: Confused Deputy (Missing / Corrupted Signature)
// -----------------------------------------------------------------------------
#[test]
fn test_t17_missing_signature_rejected_phi_1() {
    let (_, auth_pubkey, pres_key, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = valid_proposal();
    let (token, mut envelope) = minter
        .mint_capability(&proposal, "spiffe://enforcer", &pres_pubkey, 1, "00000000-0000-0000-0000-000000000017", 1_000_000_500, 5000)
        .unwrap();

    envelope.signatures.clear(); // Stripped signature

    let ctx = standard_context(&auth_pubkey);
    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);

    let outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(outcome, ExecutionOutcome::RejectedSignatureInvalid);
}

// -----------------------------------------------------------------------------
// T18: Stale Authorization / TOCTOU (Essential Service Veto)
// -----------------------------------------------------------------------------
#[test]
fn test_t18_essential_service_veto_phi_8() {
    let (_, auth_pubkey, pres_key, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = valid_proposal();
    let (token, envelope) = minter
        .mint_capability(&proposal, "spiffe://enforcer", &pres_pubkey, 1, "00000000-0000-0000-0000-000000000018", 1_000_000_500, 5000)
        .unwrap();

    let mut ctx = standard_context(&auth_pubkey);
    ctx.is_essential_service = true; // Essential replica! Local veto power (Lemma 7.2-A)
    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);

    let outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(outcome, ExecutionOutcome::RejectedLocalInvariantVeto);
}

// -----------------------------------------------------------------------------
// T19: Policy Drift (Local Policy Epoch Advanced Beyond Token)
// -----------------------------------------------------------------------------
#[test]
fn test_t19_policy_drift_rejected_phi_6() {
    let (_, auth_pubkey, pres_key, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = valid_proposal();
    let (token, envelope) = minter
        .mint_capability(&proposal, "spiffe://enforcer", &pres_pubkey, 1, "00000000-0000-0000-0000-000000000019", 1_000_000_500, 5000)
        .unwrap();

    let mut ctx = standard_context(&auth_pubkey);
    ctx.min_policy_epoch = 5; // Local policy bumped to epoch 5; token is epoch 1
    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);

    let outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(outcome, ExecutionOutcome::RejectedStalePolicyEpoch);
}

// -----------------------------------------------------------------------------
// T20: Revocation Lag (Capability Invalidation via Emergency Epoch Bump)
// -----------------------------------------------------------------------------
#[test]
fn test_t20_revocation_lag_rejected_phi_6() {
    let (_, auth_pubkey, pres_key, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = valid_proposal();
    let (token, envelope) = minter
        .mint_capability(&proposal, "spiffe://enforcer", &pres_pubkey, 1, "00000000-0000-0000-0000-000000000020", 1_000_000_500, 5000)
        .unwrap();

    let mut ctx = standard_context(&auth_pubkey);
    // Emergency revocation: cluster epoch bumped from 1 to 2
    ctx.min_policy_epoch = 2;
    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);

    let outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(outcome, ExecutionOutcome::RejectedStalePolicyEpoch);
}

// -----------------------------------------------------------------------------
// T21: Topology Divergence (Mismatched Topology Epoch)
// -----------------------------------------------------------------------------
#[test]
fn test_t21_topology_epoch_mismatch_rejected_phi_6() {
    let (_, auth_pubkey, pres_key, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = valid_proposal();
    let (token, envelope) = minter
        .mint_capability(&proposal, "spiffe://enforcer", &pres_pubkey, 1, "00000000-0000-0000-0000-000000000021", 1_000_000_500, 5000)
        .unwrap();

    let mut ctx = standard_context(&auth_pubkey);
    ctx.current_topology_epoch = 99; // Node is at topology generation 99
    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);

    let outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(outcome, ExecutionOutcome::RejectedTopologyEpochMismatch);
}

// -----------------------------------------------------------------------------
// T22: Issuer Key Compromise (Wrong Authority Key)
// -----------------------------------------------------------------------------
#[test]
fn test_t22_unauthorized_issuer_key_rejected_phi_1() {
    let (_, _, pres_key, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = valid_proposal();
    let (token, envelope) = minter
        .mint_capability(&proposal, "spiffe://enforcer", &pres_pubkey, 1, "00000000-0000-0000-0000-000000000022", 1_000_000_500, 5000)
        .unwrap();

    let wrong_auth_key = SigningKey::from_bytes(&[0xEEu8; 32]);
    let wrong_auth_pubkey = wrong_auth_key.verifying_key().to_bytes();

    let ctx = standard_context(&wrong_auth_pubkey);
    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);

    let outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(outcome, ExecutionOutcome::RejectedSignatureInvalid);
}

// -----------------------------------------------------------------------------
// T22b: Unauthorized Issuer Identity (Empty / Missing Authority ID)
// -----------------------------------------------------------------------------
#[test]
fn test_t22b_unauthorized_issuer_empty_rejected_phi_1() {
    let (_, auth_pubkey, pres_key, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = valid_proposal();
    let (mut token, envelope) = minter
        .mint_capability(&proposal, "spiffe://enforcer", &pres_pubkey, 1, "00000000-0000-0000-0000-000000000022", 1_000_000_500, 5000)
        .unwrap();

    token.issuer_authority_id = "".to_string(); // Empty/unauthorized issuer identity

    let ctx = standard_context(&auth_pubkey);
    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);

    let outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(outcome, ExecutionOutcome::RejectedUnauthorizedIssuer);
}

// -----------------------------------------------------------------------------
// T23: Blast Radius Constraint Exceeded
// -----------------------------------------------------------------------------
#[test]
fn test_t23_blast_radius_exceeded_rejected_phi_10() {
    let (_, auth_pubkey, pres_key, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = valid_proposal();
    let (token, envelope) = minter
        .mint_capability(&proposal, "spiffe://enforcer", &pres_pubkey, 1, "00000000-0000-0000-0000-000000000023", 1_000_000_500, 5000)
        .unwrap();

    let mut ctx = standard_context(&auth_pubkey);
    ctx.active_affected_nodes = 5; // Exceeds token.blast_radius_max_nodes (1)
    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);

    let outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(outcome, ExecutionOutcome::RejectedBlastRadiusExceeded);
}

// -----------------------------------------------------------------------------
// T24: Actuator Path Unavailable
// -----------------------------------------------------------------------------
#[test]
fn test_t24_actuator_unavailable_rejected_phi_9() {
    let (_, auth_pubkey, pres_key, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = valid_proposal();
    let (token, envelope) = minter
        .mint_capability(&proposal, "spiffe://enforcer", &pres_pubkey, 1, "00000000-0000-0000-0000-000000000024", 1_000_000_500, 5000)
        .unwrap();

    let mut ctx = standard_context(&auth_pubkey);
    ctx.actuator_ready = false; // cgroup filesystem unavailable
    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);

    let outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(outcome, ExecutionOutcome::RejectedActuatorUnavailable);
}

// -----------------------------------------------------------------------------
// T25: Target Identity Aliasing (PID Recycled with different birth time)
// -----------------------------------------------------------------------------
#[test]
fn test_t25_pid_aliasing_rejected_phi_3() {
    let (_, auth_pubkey, pres_key, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = valid_proposal();
    let (token, envelope) = minter
        .mint_capability(&proposal, "spiffe://enforcer", &pres_pubkey, 1, "00000000-0000-0000-0000-000000000025", 1_000_000_500, 5000)
        .unwrap();

    let mut ctx = standard_context(&auth_pubkey);
    ctx.local_pidfd_birth_nsec = 9_999_999; // Process re-incarnated with different birth nsec!
    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);

    let outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(outcome, ExecutionOutcome::RejectedTargetMismatch);
}

// -----------------------------------------------------------------------------
// T26: Duplicate Execution Race (Replay of Sequence & Nonce)
// -----------------------------------------------------------------------------
#[test]
fn test_t26_nonce_replay_rejected_phi_7() {
    let (_, auth_pubkey, pres_key, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = valid_proposal();
    let (token, envelope) = minter
        .mint_capability(&proposal, "spiffe://enforcer", &pres_pubkey, 1, "00000000-0000-0000-0000-000000000026", 1_000_000_500, 5000)
        .unwrap();

    let ctx = standard_context(&auth_pubkey);
    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);

    // First presentation succeeds
    let outcome1 = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(outcome1, ExecutionOutcome::AdmittedAndEnforced);

    // Replay presentation with same sequence & nonce is rejected!
    let outcome2 = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(outcome2, ExecutionOutcome::RejectedNonceReplayed);
}

// -----------------------------------------------------------------------------
// T27: Semantic Action Mismatch (Unspecified Action)
// -----------------------------------------------------------------------------
#[test]
fn test_t27_unspecified_action_rejected_phi_4() {
    let (_, auth_pubkey, pres_key, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = valid_proposal();
    let (mut token, envelope) = minter
        .mint_capability(&proposal, "spiffe://enforcer", &pres_pubkey, 1, "00000000-0000-0000-0000-000000000027", 1_000_000_500, 5000)
        .unwrap();

    token.action_type = ContainmentActionType::ActionTypeUnspecified as i32;

    let ctx = standard_context(&auth_pubkey);
    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);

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
// Positive Control: Valid Token Admitted and Enforced
// -----------------------------------------------------------------------------
#[test]
fn test_happy_path_admitted_and_enforced() {
    let (_, auth_pubkey, pres_key, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = valid_proposal();
    let (token, envelope) = minter
        .mint_capability(&proposal, "spiffe://enforcer", &pres_pubkey, 1, "00000000-0000-0000-0000-000000000099", 1_000_000_500, 5000)
        .unwrap();

    let ctx = standard_context(&auth_pubkey);
    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);

    let outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(outcome, ExecutionOutcome::AdmittedAndEnforced);
}

// -----------------------------------------------------------------------------
// V1 Regression: Field Substitution Attack on Presenter Key Hash
// -----------------------------------------------------------------------------
#[test]
fn test_v1_field_substitution_presenter_hash_rejected_phi_1() {
    let (_, auth_pubkey, _, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = valid_proposal();
    let (mut token, envelope) = minter
        .mint_capability(&proposal, "spiffe://enforcer", &pres_pubkey, 1, "00000000-0000-0000-0000-000000000091", 1_000_000_500, 5000)
        .unwrap();

    // Attacker modifies presenter_key_hash in token to match attacker key
    let attacker_key = SigningKey::from_bytes(&[0x66u8; 32]);
    let attacker_pubkey = attacker_key.verifying_key().to_bytes();
    token.presenter_key_hash = blake3::hash(&attacker_pubkey).as_bytes().to_vec();

    let ctx = standard_context(&auth_pubkey);
    let attacker_sig = sign_dpop(&attacker_key, &envelope.payload, ctx.current_time_ns);

    let outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&attacker_sig),
        Some(&attacker_pubkey),
        &mut tracker,
        &ctx,
    );
    // Must be rejected at Phi_1 due to cryptographic payload binding violation
    assert_eq!(outcome, ExecutionOutcome::RejectedSignatureInvalid);
}

// -----------------------------------------------------------------------------
// V1 Regression: Field Substitution Attack on Blast Radius
// -----------------------------------------------------------------------------
#[test]
fn test_v1_field_substitution_blast_radius_escalation_rejected_phi_1() {
    let (_, auth_pubkey, pres_key, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = valid_proposal();
    let (mut token, envelope) = minter
        .mint_capability(&proposal, "spiffe://enforcer", &pres_pubkey, 1, "00000000-0000-0000-0000-000000000092", 1_000_000_500, 5000)
        .unwrap();

    // Attacker inflates blast radius from 1 to 100 in token
    token.blast_radius_max_nodes = 100;

    let ctx = standard_context(&auth_pubkey);
    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);

    let outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(outcome, ExecutionOutcome::RejectedSignatureInvalid);
}

// -----------------------------------------------------------------------------
// V2 Regression: Symmetric Clock Skew Tolerance on Lease Expiry
// -----------------------------------------------------------------------------
#[test]
fn test_v2_symmetric_clock_skew_tolerance_at_expiry_boundary() {
    let (_, auth_pubkey, pres_key, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = valid_proposal();
    let issue_time = 1_000_000_000u64;
    let lease_duration_ms = 5000u64;
    let (token, envelope) = minter
        .mint_capability(&proposal, "spiffe://enforcer", &pres_pubkey, 1, "00000000-0000-0000-0000-000000000093", issue_time, lease_duration_ms)
        .unwrap();

    let not_after_ns = token.validity.as_ref().unwrap().not_after_ns;

    // 1. Evaluated at not_after_ns + 50ms (within 100ms tolerance) -> ADMITTED
    let mut ctx = standard_context(&auth_pubkey);
    ctx.current_time_ns = not_after_ns + 50_000_000;
    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);

    let outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
    );
    assert_eq!(outcome, ExecutionOutcome::AdmittedAndEnforced);

    // 2. Evaluated at not_after_ns + 150ms (beyond 100ms tolerance) -> REJECTED
    let mut tracker2 = SlidingBitmaskReplayTracker::new(1);
    ctx.current_time_ns = not_after_ns + 150_000_000;
    let dpop_sig2 = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);

    let outcome2 = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig2),
        Some(&pres_pubkey),
        &mut tracker2,
        &ctx,
    );
    assert_eq!(outcome2, ExecutionOutcome::RejectedLeaseExpired);
}
