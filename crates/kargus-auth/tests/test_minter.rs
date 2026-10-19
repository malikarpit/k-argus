use ed25519_dalek::SigningKey;
use kargus_auth::{CapabilityMinter, PolicyEngine, PolicyRuleSet, CAPABILITY_PAYLOAD_TYPE};
use kargus_common::{ActionProposalObject, ContainmentActionType, ProcessAnchor};

#[test]
fn test_mint_capability_roundtrip() {
    let auth_signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let auth_pubkey = auth_signing_key.verifying_key().to_bytes();

    let presenter_signing_key = SigningKey::from_bytes(&[0x77u8; 32]);
    let presenter_pubkey = presenter_signing_key.verifying_key().to_bytes();

    let minter = CapabilityMinter::new(
        "auth-zone-3a-node-01".to_string(),
        &auth_signing_key.to_bytes(),
        "key-auth-01".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let mut proposal = ActionProposalObject {
        proposal_id: "prop-4a7b-8c9d".to_string(),
        target_process: Some(ProcessAnchor {
            host_boot_uuid: "11111111-2222-3333-4444-555555555555".to_string(),
            cgroup_uuid: "24576".to_string(),
            pidfd_birth_nsec: 123456789,
            host_pid: 42,
            mnt_ns_id: 4026531840,
        }),
        action_type: ContainmentActionType::ActionTypeCgroupFreeze as i32,
        estimated_availability_impact: 0.05,
        estimated_security_benefit: 0.90,
        supporting_evidence_ids: vec!["ev-001".to_string()],
        consequence_certificate_hash: String::new(),
        proposal_time_ns: 1_700_000_000_000,
        analytical_model_version: "T1-v2.1.0".to_string(),
        target_resource: String::new(),
        target_challenge_nonce: Vec::new(),
        required_target_incarnation: 1,
        require_human_override: false,
    };
    proposal.consequence_certificate_hash =
        kargus_auth::compute_consequence_certificate_hash(&proposal);

    let result = minter.mint_capability(
        &proposal,
        "spiffe://kargus.cluster.local/ns/default/sa/enforcer",
        &presenter_pubkey,
        1,
        "d8e7f6a5-b4c3-2d1e-0f9a-8b7c6d5e4f3a",
        1_700_000_000_500,
        5000,
    );

    assert!(result.is_ok());
    let (token, envelope) = result.unwrap();

    assert_eq!(envelope.payload_type, CAPABILITY_PAYLOAD_TYPE);
    assert_eq!(envelope.signatures.len(), 1);
    assert_eq!(
        token.action_type(),
        ContainmentActionType::ActionTypeCgroupFreeze
    );
    assert_eq!(token.target_sequence_number, 1);
    assert_eq!(token.nonce_uuid, "d8e7f6a5-b4c3-2d1e-0f9a-8b7c6d5e4f3a");
    assert_eq!(minter.authority_public_key_bytes(), auth_pubkey);
}

#[test]
fn test_sec_flow_02_anchor_birth_overflow_rejected() {
    let auth_signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let presenter_signing_key = SigningKey::from_bytes(&[0x77u8; 32]);
    let presenter_pubkey = presenter_signing_key.verifying_key().to_bytes();

    let minter = CapabilityMinter::new(
        "auth-zone-3a-node-01".to_string(),
        &auth_signing_key.to_bytes(),
        "key-auth-01".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let mut proposal = ActionProposalObject {
        proposal_id: "prop-overflow-anchor".to_string(),
        target_process: Some(ProcessAnchor {
            host_boot_uuid: "11111111-2222-3333-4444-555555555555".to_string(),
            cgroup_uuid: "24576".to_string(),
            pidfd_birth_nsec: u64::MAX, // underflowed timestamp
            host_pid: 42,
            mnt_ns_id: 4026531840,
        }),
        action_type: ContainmentActionType::ActionTypeCgroupFreeze as i32,
        estimated_availability_impact: 0.05,
        estimated_security_benefit: 0.90,
        supporting_evidence_ids: vec!["ev-001".to_string()],
        consequence_certificate_hash: String::new(),
        proposal_time_ns: 1_700_000_000_000,
        analytical_model_version: "T1-v2.1.0".to_string(),
        target_resource: String::new(),
        target_challenge_nonce: Vec::new(),
        required_target_incarnation: 1,
        require_human_override: false,
    };
    proposal.consequence_certificate_hash =
        kargus_auth::compute_consequence_certificate_hash(&proposal);

    let result = minter.mint_capability(
        &proposal,
        "spiffe://kargus.cluster.local/ns/default/sa/enforcer",
        &presenter_pubkey,
        1,
        "d8e7f6a5-b4c3-2d1e-0f9a-8b7c6d5e4f3a",
        1_700_000_000_500,
        5000,
    );

    assert!(matches!(
        result,
        Err(kargus_auth::MintingError::PolicyRejected(
            kargus_auth::PolicyEvaluationError::InvalidTargetAnchor
        ))
    ));
}
