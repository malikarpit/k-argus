//! # minter.rs
//! Zone 3A Capability Token Minter and DSSE Ed25519 Signer.
//! Conforms to ADR-0004, ADR-0005, and Problem 5 §3.

use crate::canonical::{
    action_type_subsystem, compute_canonical_action_digest, dsse_pre_authentication_encoding,
    CanonicalError,
};
use crate::policy::{PolicyEngine, PolicyEvaluationError};
use crate::sequences::PersistentTargetSequenceStore;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use kargus_common::{
    conflict_domain_key, parse_cgroup_id, parse_uuid_to_bytes, process_anchor_replay_key,
    ActionProposalObject, CapabilityEnvelope, CapabilityToken, ContainmentActionType,
    FreshnessEpochs, ParameterBounds, SignatureEntry, ValidityWindow,
};
use prost::Message;
use thiserror::Error;

pub const CAPABILITY_PAYLOAD_TYPE: &str = "application/vnd.kargus.capability+proto";

#[derive(Debug, Error)]
pub enum MintingError {
    #[error("policy evaluation failed: {0}")]
    PolicyRejected(#[from] PolicyEvaluationError),
    #[error("canonical computation failed: {0}")]
    CanonicalFailed(#[from] CanonicalError),
    #[error("target process anchor is missing from proposal")]
    MissingTargetProcess,
    #[error("target process anchor is invalid or incomplete")]
    InvalidTargetAnchor,
    #[error("durable target sequence allocation failed: {0}")]
    SequenceStoreUnavailable(String),
    #[error("action conversion failed: {0}")]
    ActionConversionFailed(#[from] kargus_common::ActionConversionError),
    #[error("scope validation failed: {0}")]
    ScopeValidationFailed(#[from] kargus_common::ScopeValidationError),
    #[error("serialization error: {0}")]
    SerializationError(#[from] prost::EncodeError),
}

pub struct CapabilityMinter {
    authority_id: String,
    signing_key: SigningKey,
    key_id: String,
    policy_engine: PolicyEngine,
}

// CapabilityMinter relies on SigningKey's automatic ZeroizeOnDrop implementation
// (enabled via the "zeroize" feature in ed25519-dalek) to sanitize private key material in RAM upon drop (ADR-0016).

impl CapabilityMinter {
    pub fn validate_proposal(
        &self,
        proposal: &ActionProposalObject,
        now_unix_ns: u64,
    ) -> Result<(), PolicyEvaluationError> {
        self.policy_engine.evaluate_at(proposal, now_unix_ns)
    }

    /// Derive a one-request minter only after the original independent basis
    /// has passed policy. Durable sequence reservation remains in the mint API.
    pub fn bind_target_challenge(
        &self,
        proposal: &ActionProposalObject,
        nonce: &[u8],
        now_unix_ns: u64,
    ) -> Result<(Self, ActionProposalObject), PolicyEvaluationError> {
        let (policy_engine, challenged) =
            self.policy_engine
                .bind_target_challenge(proposal, nonce, now_unix_ns)?;
        Ok((
            Self {
                authority_id: self.authority_id.clone(),
                signing_key: self.signing_key.clone(),
                key_id: self.key_id.clone(),
                policy_engine,
            },
            challenged,
        ))
    }

    pub fn new(
        authority_id: String,
        signing_key_bytes: &[u8; 32],
        key_id: String,
        policy_engine: PolicyEngine,
    ) -> Self {
        let signing_key = SigningKey::from_bytes(signing_key_bytes);
        Self {
            authority_id,
            signing_key,
            key_id,
            policy_engine,
        }
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn authority_public_key_bytes(&self) -> [u8; 32] {
        self.verifying_key().to_bytes()
    }

    /// Evaluates policy and durably reserves a monotonically increasing
    /// sequence for the exact ADR-0017 target before signing the capability.
    /// Gaps caused by later signing or IPC errors are safe; reusing a sequence
    /// after restart is not.
    #[expect(
        clippy::too_many_arguments,
        reason = "Preserve the public mint API: proposal, presenter binding, replay state, nonce, clock and lease are explicit security inputs"
    )]
    pub fn mint_capability_with_persistent_sequence(
        &self,
        proposal: &ActionProposalObject,
        presenter_spiffe_id: &str,
        presenter_public_key: &[u8; 32],
        sequence_store: &mut PersistentTargetSequenceStore,
        nonce_uuid: &str,
        current_wall_time_unix_ns: u64,
        lease_duration_ms: u64,
    ) -> Result<(CapabilityToken, CapabilityEnvelope), MintingError> {
        self.policy_engine
            .evaluate_at(proposal, current_wall_time_unix_ns)?;
        let anchor = proposal
            .target_process
            .as_ref()
            .ok_or(MintingError::MissingTargetProcess)?;
        if anchor.host_boot_uuid.len() != 36
            || anchor.host_boot_uuid.as_bytes().get(8) != Some(&b'-')
            || anchor.host_boot_uuid.as_bytes().get(13) != Some(&b'-')
            || anchor.host_boot_uuid.as_bytes().get(18) != Some(&b'-')
            || anchor.host_boot_uuid.as_bytes().get(23) != Some(&b'-')
            || anchor
                .host_boot_uuid
                .bytes()
                .enumerate()
                .any(|(index, byte)| matches!(index, 8 | 13 | 18 | 23) != (byte == b'-'))
        {
            return Err(MintingError::InvalidTargetAnchor);
        }
        let boot_uuid =
            parse_uuid_to_bytes(&anchor.host_boot_uuid).ok_or(MintingError::InvalidTargetAnchor)?;
        let cgroup_id =
            parse_cgroup_id(&anchor.cgroup_uuid).ok_or(MintingError::InvalidTargetAnchor)?;
        if boot_uuid.iter().all(|byte| *byte == 0)
            || anchor.pidfd_birth_nsec == 0
            || anchor.host_pid == 0
            || anchor.mnt_ns_id == 0
        {
            return Err(MintingError::InvalidTargetAnchor);
        }
        let target_key = process_anchor_replay_key(
            &boot_uuid,
            cgroup_id,
            anchor.pidfd_birth_nsec,
            anchor.host_pid,
            anchor.mnt_ns_id,
        );
        let target_sequence = sequence_store
            .allocate(&target_key)
            .map_err(|error| MintingError::SequenceStoreUnavailable(error.to_string()))?;
        let fence_key = conflict_domain_key(&boot_uuid, cgroup_id, &proposal.target_resource);
        let fence = sequence_store
            .allocate(&fence_key)
            .map_err(|error| MintingError::SequenceStoreUnavailable(error.to_string()))?;

        self.mint(
            proposal,
            presenter_spiffe_id,
            presenter_public_key,
            target_sequence,
            fence,
            nonce_uuid,
            current_wall_time_unix_ns,
            lease_duration_ms,
        )
    }

    /// Mints a signed CapabilityEnvelope (O5) from a validated ActionProposalObject (O4).
    #[expect(
        clippy::too_many_arguments,
        reason = "Preserve the public mint API: proposal, presenter binding, replay state, nonce, clock and lease are explicit security inputs"
    )]
    pub fn mint_capability(
        &self,
        proposal: &ActionProposalObject,
        presenter_spiffe_id: &str,
        presenter_public_key: &[u8; 32],
        target_seq: u64,
        nonce_uuid: &str,
        current_wall_time_unix_ns: u64,
        lease_duration_ms: u64,
    ) -> Result<(CapabilityToken, CapabilityEnvelope), MintingError> {
        self.mint(
            proposal,
            presenter_spiffe_id,
            presenter_public_key,
            target_seq,
            0,
            nonce_uuid,
            current_wall_time_unix_ns,
            lease_duration_ms,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Capability signing binds explicit sequence, fence, presenter, and lease inputs"
    )]
    fn mint(
        &self,
        proposal: &ActionProposalObject,
        presenter_spiffe_id: &str,
        presenter_public_key: &[u8; 32],
        target_seq: u64,
        conflict_domain_fence: u64,
        nonce_uuid: &str,
        current_wall_time_unix_ns: u64,
        lease_duration_ms: u64,
    ) -> Result<(CapabilityToken, CapabilityEnvelope), MintingError> {
        // 1. Evaluate proposal under policy rules
        self.policy_engine
            .evaluate_at(proposal, current_wall_time_unix_ns)?;

        let target_process = proposal
            .target_process
            .as_ref()
            .ok_or(MintingError::MissingTargetProcess)?;

        let action = proposal.action_type();
        if action == ContainmentActionType::ActionTypeUnspecified {
            return Err(MintingError::CanonicalFailed(
                CanonicalError::UnsupportedActionType,
            ));
        }

        // Scope validation: disallow wildcard release or invalid resource formats (C09-B02)
        kargus_common::validate_resource_scope(action, &proposal.target_resource)?;

        // Derive exact authorized symmetric undo action and fallback (ADR-0024)
        let authorized_undo = kargus_common::paired_recovery_action(action)?;
        let fallback_action = ContainmentActionType::ActionTypeSafeHold;

        let subsystem = action_type_subsystem(action)?;

        let parameter_bounds = ParameterBounds {
            max_duration_ms: lease_duration_ms.min(10_000), // Max 10s lease ceiling (INV-AUTH-11)
            allow_kill_signal: false, // Strictly false for autonomous containment
            preserve_volatile_state: true,
            bandwidth_floor_kbps: 0,
        };

        // 2. Compute canonical action digest
        let action_digest = compute_canonical_action_digest(
            action,
            subsystem,
            target_process.host_pid,
            &parameter_bounds,
            &proposal.target_resource,
        )?;

        // 3. Bind Presenter DPoP hash (BLAKE3-256 of presenter public key)
        let presenter_key_hash = blake3::hash(presenter_public_key).as_bytes().to_vec();

        let lease_duration_ns = parameter_bounds.max_duration_ms * 1_000_000;
        let validity = ValidityWindow {
            not_before_ns: current_wall_time_unix_ns,
            not_after_ns: current_wall_time_unix_ns.saturating_add(lease_duration_ns),
        };

        let epochs = FreshnessEpochs {
            policy_epoch: self.policy_engine.rules().min_policy_epoch,
            topology_epoch: self.policy_engine.rules().current_topology_epoch,
        };

        let capability_id = format!("cap-{}", nonce_uuid);
        let undo_saga_id = format!("saga-{}", nonce_uuid);

        // 4. Assemble 10-Tuple CapabilityToken with Frozen Recovery Scope
        let token = CapabilityToken {
            capability_id,
            issuer_authority_id: self.authority_id.clone(),
            presenter_spiffe_id: presenter_spiffe_id.to_string(),
            presenter_key_hash,
            target_process: Some(target_process.clone()),
            action_type: action as i32,
            canonical_action_digest: action_digest.to_vec(),
            parameter_bounds: Some(parameter_bounds),
            consequence_cert_hash: proposal.consequence_certificate_hash.clone(),
            epochs: Some(epochs),
            validity: Some(validity),
            target_sequence_number: target_seq,
            nonce_uuid: nonce_uuid.to_string(),
            blast_radius_max_nodes: 1,
            undo_saga_id,
            target_resource: proposal.target_resource.clone(),
            target_challenge_nonce: proposal.target_challenge_nonce.clone(),
            minter_clock_quality: None,
            required_target_incarnation: proposal.required_target_incarnation,
            challenge_coordinate: None,
            authorized_undo_action: authorized_undo as i32,
            fallback_action: fallback_action as i32,
            token_schema_version: kargus_common::CAPABILITY_TOKEN_SCHEMA_VERSION,
            conflict_domain_fence,
        };

        // 5. Deterministically serialize token
        let mut payload = Vec::new();
        token.encode(&mut payload)?;

        // 6. Sign over DSSE Pre-Authentication Encoding (PAE)
        let pae = dsse_pre_authentication_encoding(CAPABILITY_PAYLOAD_TYPE, &payload);
        let signature = self.signing_key.sign(&pae);

        let envelope = CapabilityEnvelope {
            payload_type: CAPABILITY_PAYLOAD_TYPE.to_string(),
            payload,
            signatures: vec![SignatureEntry {
                key_id: self.key_id.clone(),
                sig: signature.to_vec(),
            }],
        };

        Ok((token, envelope))
    }
}
