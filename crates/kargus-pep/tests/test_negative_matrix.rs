//! # test_negative_matrix.rs
//! Comprehensive 16-Threat Verification Suite (T12 to T27) testing deny-by-default
//! behavior and target admission gate Phi_admit invariants (INV-AUTH-03, INV-AUTH-15).

use ed25519_dalek::{Signer, SigningKey};
use kargus_auth::{CapabilityMinter, PolicyEngine, PolicyRuleSet};
use kargus_common::{ActionProposalObject, ContainmentActionType, ExecutionOutcome, ProcessAnchor};
use kargus_pep::{evaluate_admission, AdmissionContext, SlidingBitmaskReplayTracker};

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
    (
        auth_key,
        auth_pubkey,
        pres_key,
        pres_pubkey,
        minter,
        tracker,
    )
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
        consequence_certificate_hash:
            "a1b2c3d4e5f67890123456789abcdef0123456789abcdef0123456789abcdef0".to_string(),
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
        expected_consequence_cert_hash: None,
        require_consequence_certificate: false,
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
        .mint_capability(
            &proposal,
            "spiffe://enforcer",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000013",
            1_000_000_500,
            5000,
        )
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
        .mint_capability(
            &proposal,
            "spiffe://enforcer",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000014",
            1_000_000_000,
            5000,
        )
        .unwrap();

    let mut ctx = standard_context(&auth_pubkey);
    ctx.current_time_ns = 1_000_000_000 + 6_000_000_000; // 6s later (lease expired after 5s)
    ctx.current_wall_time_unix_ns = ctx.current_time_ns;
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
        .mint_capability(
            &proposal,
            "spiffe://enforcer",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000015",
            1_000_000_500,
            5000,
        )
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
        .mint_capability(
            &proposal,
            "spiffe://enforcer",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000016",
            1_000_000_500,
            5000,
        )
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
        .mint_capability(
            &proposal,
            "spiffe://enforcer",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000017",
            1_000_000_500,
            5000,
        )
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
        .mint_capability(
            &proposal,
            "spiffe://enforcer",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000018",
            1_000_000_500,
            5000,
        )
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
        .mint_capability(
            &proposal,
            "spiffe://enforcer",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000019",
            1_000_000_500,
            5000,
        )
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
        .mint_capability(
            &proposal,
            "spiffe://enforcer",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000020",
            1_000_000_500,
            5000,
        )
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
        .mint_capability(
            &proposal,
            "spiffe://enforcer",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000022",
            1_000_000_500,
            5000,
        )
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
        .mint_capability(
            &proposal,
            "spiffe://enforcer",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000022",
            1_000_000_500,
            5000,
        )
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
        .mint_capability(
            &proposal,
            "spiffe://enforcer",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000023",
            1_000_000_500,
            5000,
        )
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
        .mint_capability(
            &proposal,
            "spiffe://enforcer",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000024",
            1_000_000_500,
            5000,
        )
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
        .mint_capability(
            &proposal,
            "spiffe://enforcer",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000025",
            1_000_000_500,
            5000,
        )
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
        .mint_capability(
            &proposal,
            "spiffe://enforcer",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000026",
            1_000_000_500,
            5000,
        )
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
        .mint_capability(
            &proposal,
            "spiffe://enforcer",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000027",
            1_000_000_500,
            5000,
        )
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
        .mint_capability(
            &proposal,
            "spiffe://enforcer",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000099",
            1_000_000_500,
            5000,
        )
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
        .mint_capability(
            &proposal,
            "spiffe://enforcer",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000091",
            1_000_000_500,
            5000,
        )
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
        .mint_capability(
            &proposal,
            "spiffe://enforcer",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000092",
            1_000_000_500,
            5000,
        )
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
        .mint_capability(
            &proposal,
            "spiffe://enforcer",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000093",
            issue_time,
            lease_duration_ms,
        )
        .unwrap();

    let not_after_ns = token.validity.as_ref().unwrap().not_after_ns;

    // 1. Evaluated at not_after_ns + 50ms (within 100ms tolerance) -> ADMITTED
    let mut ctx = standard_context(&auth_pubkey);
    ctx.current_time_ns = not_after_ns + 50_000_000;
    ctx.current_wall_time_unix_ns = not_after_ns + 50_000_000;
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
    ctx.current_wall_time_unix_ns = not_after_ns + 150_000_000;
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

// =============================================================================
// PHASE ENG-10: EXHAUSTIVE NEGATIVE & BOUNDARY TEST MATRIX (TEST-NEG-01..08)
// Conforms to 03_STEP_BY_STEP_IMPLEMENTATION_PLAN.md §3.1 & Invariants P5.6, P5.7
// =============================================================================

#[allow(unused_imports)]
use kargus_common::enforcement::{
    ActionContract, ContainmentInstruction, ContainmentTier, EpistemicConfirmationLevel,
    IdempotencyClass,
};
use kargus_pep::{
    BpfLsmActuator, CgroupFreezerActuator, ConflictDomainLockTable, DedupCheckResult,
    DeduplicationStore, ExecutionReceipt, ObservationOracle, RecheckResult,
    RollbackSagaCoordinator, SagaOutcome, StateRechecker, TargetPepPipeline,
    ERR_CONFLICT_CONCURRENT, ERR_FENCE_SUPERSEDED,
};
use std::fs;
use std::time::Duration;

// -----------------------------------------------------------------------------
// TEST-NEG-01: Procfs Comm Injection (CVE-2018-1124 Class)
// -----------------------------------------------------------------------------
#[test]
fn test_neg_01_procfs_comm_injection_cve_2018_1124() {
    // Adversarial process sets comm containing spaces, closing paren, and fake stat numbers
    let adversarial_stat = "4242 (worker) 0 0 0 0 0) S 1 4242 4242 0 0 4194304 300 0 0 0 10 20 0 0 20 0 1 0 777888 100000 500 18446744073709551615";

    let (comm, starttime_ticks) = StateRechecker::parse_proc_stat_content(adversarial_stat)
        .expect("StateRechecker must parse correctly even with parentheses in comm");

    assert_eq!(comm, "worker) 0 0 0 0 0");
    // True starttime (field 22 in stat, token 19 after ')') is 777888
    assert_eq!(starttime_ticks, 777888);
}

// -----------------------------------------------------------------------------
// TEST-NEG-02: Jiffies Dimensionality & Exact USER_HZ Bucket
// -----------------------------------------------------------------------------
#[test]
fn test_neg_02_jiffies_dimensionality_and_exact_tick_bucket() {
    let clk_tck = 100u64; // 10 ms (10,000,000 ns) per tick
    let starttime_ticks = 5_000u64; // Approx 50,000,000,000 ns

    // 1. Same quantized USER_HZ bucket -> accepted as a consistency check.
    let anchor_birth_same_bucket = 50_009_999_999u64;
    assert!(StateRechecker::verify_process_timing(
        anchor_birth_same_bucket,
        starttime_ticks,
        clk_tck
    )
    .is_ok());

    // 2. The next USER_HZ bucket must be rejected; there is no multi-tick tolerance.
    let anchor_birth_next_bucket = 50_010_000_000u64;
    let err =
        StateRechecker::verify_process_timing(anchor_birth_next_bucket, starttime_ticks, clk_tck)
            .unwrap_err();
    assert!(err.contains("bucket mismatch"));
}

#[test]
fn test_sec_flow_01_user_hz_parameterization() {
    // 1. Standard 250 Hz kernel (4 ms per tick)
    {
        let clk_tck = 250u64;
        let starttime_ticks = 12_500u64; // 50 seconds since boot
        let same_bucket = 50_003_999_999u64;
        assert!(
            StateRechecker::verify_process_timing(same_bucket, starttime_ticks, clk_tck).is_ok()
        );

        let next_bucket = 50_004_000_000u64;
        let err = StateRechecker::verify_process_timing(next_bucket, starttime_ticks, clk_tck)
            .unwrap_err();
        assert!(err.contains("bucket mismatch"));
    }

    // 2. Standard 300 Hz kernel (non-divisor of 10^9: 3,333,333.33 ns per tick)
    {
        let clk_tck = 300u64;
        let starttime_ticks = 15_000u64; // 50 seconds since boot
        let same_bucket = 50_003_333_333u64;
        assert!(
            StateRechecker::verify_process_timing(same_bucket, starttime_ticks, clk_tck).is_ok()
        );

        let next_bucket = 50_003_333_334u64;
        let err = StateRechecker::verify_process_timing(next_bucket, starttime_ticks, clk_tck)
            .unwrap_err();
        assert!(err.contains("bucket mismatch"));
    }

    // 3. High-resolution 1000 Hz kernel (1 ms per tick)
    {
        let clk_tck = 1000u64;
        let starttime_ticks = 50_000u64; // 50 seconds since boot
        let same_bucket = 50_000_999_999u64;
        assert!(
            StateRechecker::verify_process_timing(same_bucket, starttime_ticks, clk_tck).is_ok()
        );

        let next_bucket = 50_001_000_000u64;
        let err = StateRechecker::verify_process_timing(next_bucket, starttime_ticks, clk_tck)
            .unwrap_err();
        assert!(err.contains("bucket mismatch"));
    }

    // 4. Binary power 1024 Hz kernel (non-divisor of 10^9)
    {
        let clk_tck = 1024u64;
        let starttime_ticks = 51_200u64; // 50 seconds since boot
        let base_ns = 50_000_000_000u64;
        assert!(StateRechecker::verify_process_timing(base_ns, starttime_ticks, clk_tck).is_ok());
    }

    // 5. Zero clock tick rate fails closed
    {
        let err =
            StateRechecker::verify_process_timing(50_000_000_000u64, 5_000u64, 0).unwrap_err();
        assert!(err.contains("zero clock-tick rate"));
    }
}

// -----------------------------------------------------------------------------
// TEST-NEG-03: PID Recycling & Handle Pinning (P5.6-02)
// -----------------------------------------------------------------------------
#[test]
fn test_neg_03_pid_recycling_and_handle_pinning() {
    // Synthetic anchor targeting non-existent or recycled process
    let anchor = ProcessAnchor {
        host_boot_uuid: TEST_BOOT_UUID.to_string(),
        cgroup_uuid: TEST_CGROUP_UUID.to_string(),
        pidfd_birth_nsec: 99_999_999,
        host_pid: 999_999, // Unallocated PID
        mnt_ns_id: 4026531840,
    };

    let temp_dir = std::env::temp_dir().join(format!("kargus_test_proc_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);

    // If target process does not exist in procfs, must return TargetExited without side effects
    let res = StateRechecker::verify_and_pin_target_with_root(&anchor, &temp_dir).unwrap();
    match res {
        RecheckResult::TargetExited => {}
        other => panic!("Expected TargetExited for missing process, got {:?}", other),
    }

    let _ = fs::remove_dir_all(&temp_dir);
}

// -----------------------------------------------------------------------------
// TEST-NEG-04: Cgroup fake markers and untrusted paths are not accepted
// -----------------------------------------------------------------------------
#[test]
fn test_neg_04_cgroup_mount_spoofing_rejected() {
    let temp_cgroup =
        std::env::temp_dir().join(format!("kargus_spoof_cgroup_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_cgroup);

    // Marker files are data, not proof of the mounted kernel filesystem.
    let magic_file = temp_cgroup.join(".cgroup2_magic");
    fs::write(&magic_file, "0x01021994\n").unwrap();

    let res = CgroupFreezerActuator::verify_cgroup2_filesystem(&temp_cgroup);
    assert!(res.is_err());
    let _err_msg = res.unwrap_err().to_string();

    // A forged "genuine" marker must not make an arbitrary /tmp directory valid.
    fs::write(&magic_file, "0x63677270\n").unwrap();
    assert!(CgroupFreezerActuator::verify_cgroup2_filesystem(&temp_cgroup).is_err());

    let _ = fs::remove_dir_all(&temp_cgroup);
}

// -----------------------------------------------------------------------------
// TEST-NEG-05: D-State Freeze Hang Timeout (P5.7-05)
// -----------------------------------------------------------------------------
#[test]
fn test_neg_05_d_state_freeze_hang_timeout() {
    let temp_cgroup =
        std::env::temp_dir().join(format!("kargus_dstate_cgroup_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_cgroup);

    // cgroup.events indicates workload is NOT frozen ("frozen 0")
    let events_file = temp_cgroup.join("cgroup.events");
    fs::write(&events_file, "populated 1\nfrozen 0\n").unwrap();

    // Path-only observation is unavailable; only the descriptor-pinned oracle
    // used by the admitted pipeline may inspect kernel cgroup state.
    let res =
        ObservationOracle::verify_frozen_postcondition(&temp_cgroup, Duration::from_millis(30));
    assert_eq!(res.unwrap_err().kind(), std::io::ErrorKind::Unsupported);

    let _ = fs::remove_dir_all(&temp_cgroup);
}

// -----------------------------------------------------------------------------
// TEST-NEG-06: Epoll Zero-Spin & Read-before-Wait (P5.7-04, P5.7-07)
// -----------------------------------------------------------------------------
#[test]
fn test_neg_06_epoll_zero_spin_and_read_before_wait() {
    let temp_cgroup =
        std::env::temp_dir().join(format!("kargus_readbeforewait_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_cgroup);

    // cgroup.events ALREADY asserts "frozen 1"
    let events_file = temp_cgroup.join("cgroup.events");
    fs::write(&events_file, "populated 1\nfrozen 1\n").unwrap();

    // Even a plausible `cgroup.events` file is not evidence of kernel state.
    let res = ObservationOracle::verify_frozen_postcondition(&temp_cgroup, Duration::from_secs(1));
    assert_eq!(res.unwrap_err().kind(), std::io::ErrorKind::Unsupported);

    let _ = fs::remove_dir_all(&temp_cgroup);
}

// -----------------------------------------------------------------------------
// TEST-NEG-07: Monotonic Fencing Split-Brain (P5.7-09, P5.6-11)
// -----------------------------------------------------------------------------
#[test]
fn test_neg_07_monotonic_fencing_split_brain() {
    let lock_table = ConflictDomainLockTable::new();
    let domain = "cgroup:/system.slice/payment.service";

    // Epoch 10 acquires lock successfully
    assert!(lock_table.try_acquire(domain, 10).is_ok());
    assert_eq!(lock_table.current_token(domain), Some(10));

    // Stale or duplicate Epoch <= 10 rejected with REJECTED_FENCE_SUPERSEDED
    let err_stale = lock_table.try_acquire(domain, 8).unwrap_err();
    assert_eq!(err_stale, ERR_FENCE_SUPERSEDED);

    let err_dup = lock_table.try_acquire(domain, 10).unwrap_err();
    assert_eq!(err_dup, ERR_FENCE_SUPERSEDED);

    // Active in-flight reservation blocks concurrent acquisition (P5.7-09)
    let err_concurrent = lock_table.try_acquire(domain, 11).unwrap_err();
    assert_eq!(err_concurrent, ERR_CONFLICT_CONCURRENT);

    // Release in-flight lock (preserving watermark)
    lock_table.release(domain);

    // Monotonically higher Epoch 11 supersedes previous reservation
    assert!(lock_table.try_acquire(domain, 11).is_ok());
    assert_eq!(lock_table.current_token(domain), Some(11));

    // Release clears lock
    lock_table.release(domain);
    assert!(!lock_table.is_locked(domain));
}

// -----------------------------------------------------------------------------
// TEST-NEG-08: BPF LSM operations fail closed without a verified kernel backend.
// -----------------------------------------------------------------------------
#[test]
fn test_neg_08_ebpf_lsm_backend_unavailable_is_not_reported_as_enforced() {
    let bpf_actuator = BpfLsmActuator::new();
    let target_cgroup_id = 123456789u64;

    // Multi-hook containment: block execution, outbound sockets, and file writes
    let flags = kargus_pep::actuator::bpf::KARGUS_DENY_EXEC
        | kargus_pep::actuator::bpf::KARGUS_DENY_SOCKET
        | kargus_pep::actuator::bpf::KARGUS_DENY_FILE;

    assert!(bpf_actuator
        .set_containment_flags(target_cgroup_id, flags)
        .is_err());
    assert!(bpf_actuator
        .get_containment_flags(target_cgroup_id)
        .is_err());

    // Rollback also refuses to claim success without the kernel backend.
    assert!(bpf_actuator.remove_containment(target_cgroup_id).is_err());
}

// -----------------------------------------------------------------------------
// Deduplication Store: Class I, II, III Semantics (P5.6-04, P5.6-06, P5.7-06)
// -----------------------------------------------------------------------------
#[test]
fn test_dedup_store_class_i_ii_iii_semantics() {
    let dedup = DeduplicationStore::new(1024);
    let cap_id = "00000000-0000-0000-0000-000000000099";
    let action_digest = [0x5au8; 32];
    let key = DeduplicationStore::derive_key(cap_id, &action_digest);

    // 1. Initial check: NewExecution
    assert_eq!(
        dedup.check(&key, IdempotencyClass::ClassI),
        DedupCheckResult::NewExecution
    );

    // Record receipt
    let receipt = ExecutionReceipt {
        execution_id: "exec-1".to_string(),
        capability_id: cap_id.to_string(),
        timestamp_ns: 1_000_000,
        outcome_code: 0,
        message: "COMMITTED".to_string(),
    };
    dedup.record(key, IdempotencyClass::ClassI, receipt.clone());

    // 2. Class I repeated check: CachedReceipt
    match dedup.check(&key, IdempotencyClass::ClassI) {
        DedupCheckResult::CachedReceipt(cached) => assert_eq!(cached, receipt),
        other => panic!("Expected CachedReceipt for Class I, got {:?}", other),
    }

    // 3. Class III repeated check: RejectedDuplicateClassIII (P5.6-06)
    assert_eq!(
        dedup.check(&key, IdempotencyClass::ClassIII),
        DedupCheckResult::RejectedDuplicateClassIII
    );
}

// -----------------------------------------------------------------------------
// Rollback Sagas & Fail-Closed SAFE_HOLD (P5.7-10, P5.7-16, ADR-0024)
// -----------------------------------------------------------------------------
#[test]
fn test_rollback_saga_does_not_claim_unavailable_safe_hold() {
    let temp_cgroup = std::env::temp_dir().join(format!("kargus_saga_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_cgroup);

    // Provide mock magic and freeze file
    fs::write(temp_cgroup.join(".cgroup2_magic"), "0x63677270\n").unwrap();
    let freeze_file = temp_cgroup.join("cgroup.freeze");
    fs::write(&freeze_file, "1\n").unwrap();

    // Temporary directories are not authoritative cgroup handles and must not
    // be writable through the production actuator.
    let outcome = RollbackSagaCoordinator::rollback_freeze(&temp_cgroup);
    match outcome {
        SagaOutcome::CompensationFailed { reason } => {
            assert!(reason.contains("SAFE_HOLD could not be engaged"));
        }
        SagaOutcome::CompensatedSuccessfully { .. } => {
            panic!("unverified cgroup path was accepted")
        }
    }

    // Failure on a nonexistent target must report failure, not a fabricated
    // SAFE_HOLD transition.
    let invalid_path = temp_cgroup.join("non_existent_subdir");
    let failure_outcome = RollbackSagaCoordinator::rollback_freeze(&invalid_path);
    match failure_outcome {
        SagaOutcome::CompensationFailed { reason } => {
            assert!(reason.contains("P5.7-16"));
            assert!(reason.contains("SAFE_HOLD could not be engaged"));
        }
        SagaOutcome::CompensatedSuccessfully { .. } => panic!("nonexistent target was accepted"),
    }

    let _ = fs::remove_dir_all(&temp_cgroup);
}

// -----------------------------------------------------------------------------
// TEST-NEG-09: Concurrent In-Flight Mutation Lock Conflict (P5.7-09)
// -----------------------------------------------------------------------------
#[test]
fn test_conflict_domain_concurrent_in_flight_rejection() {
    let lock_table = ConflictDomainLockTable::new();
    let domain = "cgroup:/system.slice/auth.service";

    // First operation acquires lock with fencing token 10
    assert!(lock_table.try_acquire(domain, 10).is_ok());

    // Concurrent in-flight attempt with higher fencing token 11 is rejected
    let err_concurrent = lock_table.try_acquire(domain, 11).unwrap_err();
    assert_eq!(err_concurrent, ERR_CONFLICT_CONCURRENT);

    // Release active lock
    lock_table.release(domain);

    // Now attempt with higher token 11 succeeds
    assert!(lock_table.try_acquire(domain, 11).is_ok());

    // Stale token <= 11 rejected even after release
    lock_table.release(domain);
    let err_stale = lock_table.try_acquire(domain, 10).unwrap_err();
    assert_eq!(err_stale, ERR_FENCE_SUPERSEDED);
}

// -----------------------------------------------------------------------------
// TEST-NEG-10: Uninitialized Target Birth Timestamp Rejection
// -----------------------------------------------------------------------------
#[test]
fn test_uninitialized_target_birth_time_rejected() {
    let clk_tck = 100u64;
    let starttime_ticks = 5_000u64;
    let err = StateRechecker::verify_process_timing(0, starttime_ticks, clk_tck).unwrap_err();
    assert!(err.contains("Uninitialized target birth nsec (0)"));
}

// -----------------------------------------------------------------------------
// TEST-NEG-11: Full Target PEP Pipeline End-to-End Execution
// -----------------------------------------------------------------------------
#[test]
fn test_target_pep_pipeline_end_to_end() {
    use kargus_pep::AuditLogger;

    let (_, auth_pubkey, pres_key, pres_pubkey, minter, mut tracker) = setup_test_rig();
    let proposal = valid_proposal();
    let (token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://enforcer",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000088",
            1_000_000_500,
            5000,
        )
        .unwrap();

    let ctx = standard_context(&auth_pubkey);
    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);

    let conflict_table = ConflictDomainLockTable::new();
    let dedup_store = DeduplicationStore::new(1024);
    let mut audit_logger = AuditLogger::new("pep-test-node".to_string());
    let bpf_actuator = BpfLsmActuator::new();

    let mut pipeline = TargetPepPipeline::new(
        &conflict_table,
        &dedup_store,
        &mut audit_logger,
        &bpf_actuator,
    );

    let temp_cgroup_root =
        std::env::temp_dir().join(format!("kargus_pipeline_{}", std::process::id()));
    let target_cg_dir = temp_cgroup_root.join(TEST_CGROUP_UUID);
    let _ = fs::create_dir_all(&target_cg_dir);
    fs::write(
        target_cg_dir.join(".cgroup2_magic"),
        "0x63677270
",
    )
    .unwrap();
    fs::write(
        target_cg_dir.join("cgroup.freeze"),
        "0
",
    )
    .unwrap();
    fs::write(
        target_cg_dir.join("cgroup.events"),
        "populated 1
frozen 1
",
    )
    .unwrap();

    let result = pipeline.execute_containment(
        "audit-pip-01".to_string(),
        proposal.proposal_id.clone(),
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut tracker,
        &ctx,
        &temp_cgroup_root,
    );

    // Numeric cgroup IDs must not be converted to cgroupfs paths.
    // Target PID 42 is unanchored in synthetic testbed, so Stage 3 fails closed.
    assert_eq!(result.outcome, ExecutionOutcome::RejectedTargetMismatch);
    assert_eq!(
        result.confirmation_level,
        kargus_common::ConfirmationLevel::Accepted
    );
    assert_eq!(result.audit_record.audit_id, "audit-pip-01");

    let _ = fs::remove_dir_all(&temp_cgroup_root);
}

// -----------------------------------------------------------------------------
// TEST-NEG-12: Target PEP Pipeline Path Traversal Sanitization (Stage 5 Escape Defense)
// -----------------------------------------------------------------------------
#[test]
fn test_pipeline_cgroup_traversal_sanitization() {
    let (_, _auth_pubkey, _pres_key, pres_pubkey, minter, _tracker) = setup_test_rig();
    let mut proposal = valid_proposal();
    if let Some(ref mut target) = proposal.target_process {
        target.cgroup_uuid = "../escape_attempt".to_string();
    }

    let mint_result = minter.mint_capability(
        &proposal,
        "spiffe://enforcer",
        &pres_pubkey,
        1,
        "00000000-0000-0000-0000-000000000088",
        1_000_000_500,
        5000,
    );

    // The authority rejects path-shaped cgroup input; no signed capability can
    // reach the PEP with a filesystem traversal string.
    assert!(mint_result.is_err());
}

#[test]
fn test_sec_flow_02_verify_process_timing_overflow_rejected() {
    use kargus_pep::StateRechecker;

    // 1. Underflowed anchor birth nsec (u64::MAX)
    let res_max = StateRechecker::verify_process_timing(u64::MAX, 100, 100);
    assert!(res_max.is_err());
    assert!(res_max
        .unwrap_err()
        .contains("exceeds maximum sane ceiling"));

    // 2. Ceiling boundary: 10_000_000_000_000_000_000
    let res_ceiling = StateRechecker::verify_process_timing(10_000_000_000_000_000_000, 100, 100);
    assert!(res_ceiling.is_err());
    assert!(res_ceiling
        .unwrap_err()
        .contains("exceeds maximum sane ceiling"));

    // 3. Normal valid timing (1 second uptime at 100 Hz -> 100 ticks)
    let res_valid = StateRechecker::verify_process_timing(1_000_000_000, 100, 100);
    assert!(res_valid.is_ok());
}
