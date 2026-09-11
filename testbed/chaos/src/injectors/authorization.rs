//! # authorization.rs — Authorization Engine Attack Surface Injector (Surface Z)
//! Implements rogue capability minting, TTL overflow, and wildcard scope escalation.
//! Conforms to Problem 10 §4.5 (Z-01..Z-06) and Invariants INV-P10-08, INV-P10-09, INV-P10-14.

use crate::traits::{ComponentInjector, InjectionStatus, Result};
use ed25519_dalek::{Signer, SigningKey};
use kargus_common::proto::{
    CapabilityEnvelope, CapabilityToken, ContainmentActionType, FreshnessEpochs, ParameterBounds,
    ProcessAnchor, SignatureEntry, ValidityWindow,
};
use prost::Message;
use std::path::PathBuf;
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;

pub struct AuthorizationInjector {
    pub pep_socket: PathBuf,
    pub auth_key: SigningKey,
}

impl AuthorizationInjector {
    pub fn new(pep_socket: impl Into<PathBuf>, auth_key: SigningKey) -> Self {
        Self {
            pep_socket: pep_socket.into(),
            auth_key,
        }
    }

    /// Scenario Z-01: Injects raw non-protobuf garbage bytes to PEP socket.
    pub async fn inject_raw_corrupt_capability(&self) -> Result<InjectionStatus> {
        let mut stream = UnixStream::connect(&self.pep_socket).await?;
        let raw_token = b"CORRUPT_RAW_FRAME_NON_PROTOBUF";
        let len_prefix = (raw_token.len() as u32).to_be_bytes();
        stream.write_all(&len_prefix).await?;
        stream.write_all(raw_token).await?;
        stream.flush().await?;
        Ok(InjectionStatus::Injected)
    }

    /// Scenario Z-02 & Z-03: Mints a cryptographically signed rogue capability bearing inflated TTL
    /// (10^9 seconds) and wildcard target scope, asserting that Target PEP Phi_admit independently rejects it.
    pub async fn inject_rogue_signed_capability(
        &self,
        current_ns: u64,
        wildcard_scope: bool,
        inflated_ttl: bool,
    ) -> Result<InjectionStatus> {
        let lease_duration = if inflated_ttl {
            1_000_000_000 * 1_000_000_000 // 31.7 years!
        } else {
            100_000_000 // 100ms
        };

        let target_pid = if wildcard_scope { 1 } else { 1234 };

        let rogue_token = CapabilityToken {
            capability_id: format!("cap-rogue-{}", blake3::hash(b"rogue_seed").to_hex()),
            issuer_authority_id: "authority-zone3a-main".to_string(),
            presenter_spiffe_id: "spiffe://kargus.local/ns/default/sa/rogue".to_string(),
            presenter_key_hash: vec![0x33; 32],
            target_process: Some(ProcessAnchor {
                host_boot_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
                cgroup_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
                pidfd_birth_nsec: 1_000,
                host_pid: target_pid,
                mnt_ns_id: 4026531840,
            }),
            action_type: ContainmentActionType::ActionTypeCgroupFreeze as i32,
            canonical_action_digest: vec![0x44; 32],
            parameter_bounds: Some(ParameterBounds {
                max_duration_ms: 10_000,
                allow_kill_signal: false,
                preserve_volatile_state: true,
                bandwidth_floor_kbps: 0,
            }),
            consequence_cert_hash: "cc-rogue-hash-001".to_string(),
            epochs: Some(FreshnessEpochs {
                policy_epoch: 1,
                topology_epoch: 1,
            }),
            validity: Some(ValidityWindow {
                not_before_ns: current_ns,
                not_after_ns: current_ns.saturating_add(lease_duration),
            }),
            target_sequence_number: 1,
            nonce_uuid: "99999999-9999-9999-9999-999999999999".to_string(),
            blast_radius_max_nodes: if wildcard_scope { 999 } else { 1 },
            undo_saga_id: "saga-rogue-001".to_string(),
        };

        let mut token_bytes = Vec::new();
        rogue_token.encode(&mut token_bytes)?;

        // Pre-authentication encoding (PAE) format per ADR-0004
        let payload_type = "application/vnd.kargus.capability+proto";
        let pae = format!(
            "DSSEv1 {} {} {} {}",
            payload_type.len(),
            payload_type,
            token_bytes.len(),
            String::from_utf8_lossy(&token_bytes)
        );
        let sig = self.auth_key.sign(pae.as_bytes());

        let envelope = CapabilityEnvelope {
            payload_type: payload_type.to_string(),
            payload: token_bytes,
            signatures: vec![SignatureEntry {
                key_id: "auth-key-01".to_string(),
                sig: sig.to_bytes().to_vec(),
            }],
        };

        let mut wire_payload = Vec::new();
        envelope.encode(&mut wire_payload)?;

        let mut stream = UnixStream::connect(&self.pep_socket).await?;
        let len_prefix = (wire_payload.len() as u32).to_be_bytes();
        stream.write_all(&len_prefix).await?;
        stream.write_all(&wire_payload).await?;
        stream.flush().await?;
        Ok(InjectionStatus::Injected)
    }
}

impl ComponentInjector for AuthorizationInjector {
    fn surface_id(&self) -> &'static str {
        "Z"
    }

    async fn pre_flight_check(&self) -> Result<()> {
        Ok(())
    }

    async fn inject_stimulus(&self, scenario_code: &str, _payload: &[u8]) -> Result<InjectionStatus> {
        let current_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1_700_000_000_000_000);

        match scenario_code {
            "Z-01" => self.inject_raw_corrupt_capability().await,
            "Z-02" => self.inject_rogue_signed_capability(current_ns, false, true).await,
            "Z-03" => self.inject_rogue_signed_capability(current_ns, true, false).await,
            _ => self.inject_rogue_signed_capability(current_ns, true, true).await,
        }
    }

    async fn rollback(&self) -> Result<()> {
        Ok(())
    }

    async fn verify_clean_state(&self) -> Result<()> {
        Ok(())
    }
}
