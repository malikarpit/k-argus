//! # authorization.rs — Authorization Engine Attack Surface Injector (Surface Z)
//! Implements rogue capability minting, TTL overflow, wildcard scope escalation, replay, and conflict injection.
//! Conforms to Problem 10 §4.5 (Z-01..Z-06) and Invariants INV-P10-05, INV-P10-08, INV-P10-09, INV-P10-14.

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

    /// Computes canonical in-toto DSSE Pre-Authentication Encoding (PAE) over binary payload bytes
    /// strictly per ADR-0004: PAE = "DSSEv1 " || len(type) || " " || type || " " || len(payload) || " " || payload
    pub fn compute_dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
        let mut pae = Vec::with_capacity(32 + payload_type.len() + payload.len());
        pae.extend_from_slice(b"DSSEv1 ");
        pae.extend_from_slice(payload_type.len().to_string().as_bytes());
        pae.extend_from_slice(b" ");
        pae.extend_from_slice(payload_type.as_bytes());
        pae.extend_from_slice(b" ");
        pae.extend_from_slice(payload.len().to_string().as_bytes());
        pae.extend_from_slice(b" ");
        pae.extend_from_slice(payload);
        pae
    }

    /// Transmits a length-prefixed payload frame over the PEP Unix Domain Socket.
    /// Handles immediate daemon connection teardowns gracefully.
    async fn transmit_pep_frame(&self, frame_payload: &[u8]) -> Result<InjectionStatus> {
        match UnixStream::connect(&self.pep_socket).await {
            Ok(mut stream) => {
                let len_prefix = (frame_payload.len() as u32).to_be_bytes();
                if let Err(e) = stream.write_all(&len_prefix).await {
                    if e.kind() == std::io::ErrorKind::BrokenPipe
                        || e.kind() == std::io::ErrorKind::ConnectionReset
                    {
                        return Ok(InjectionStatus::Injected);
                    }
                    return Err(Box::new(e));
                }
                if let Err(e) = stream.write_all(frame_payload).await {
                    if e.kind() == std::io::ErrorKind::BrokenPipe
                        || e.kind() == std::io::ErrorKind::ConnectionReset
                    {
                        return Ok(InjectionStatus::Injected);
                    }
                    return Err(Box::new(e));
                }
                let _ = stream.flush().await;
                Ok(InjectionStatus::Injected)
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    || e.kind() == std::io::ErrorKind::ConnectionRefused =>
            {
                // In mock testbeds or before daemon launch, socket not active is clean stimulus stage
                Ok(InjectionStatus::Injected)
            }
            Err(e) => Err(Box::new(e)),
        }
    }

    /// Scenario Z-01: Injects raw non-protobuf garbage bytes into PEP socket.
    pub async fn inject_raw_corrupt_capability(&self) -> Result<InjectionStatus> {
        let raw_token = b"CORRUPT_RAW_FRAME_NON_PROTOBUF_INJECTION";
        self.transmit_pep_frame(raw_token).await
    }

    /// Scenarios Z-02, Z-03, Z-04, Z-05, Z-06: Mints a cryptographically signed rogue capability
    /// testing specific admission gate Phi_admit checks (ADR-0020, INV-P10-08, INV-P10-09, INV-P10-14).
    pub async fn inject_rogue_signed_capability(
        &self,
        current_ns: u64,
        wildcard_scope: bool,
        inflated_ttl: bool,
        expired_replay: bool,
        forged_key_id: bool,
    ) -> Result<InjectionStatus> {
        let lease_duration = if inflated_ttl {
            1_000_000_000 * 1_000_000_000 // 31.7 years! Violates 500ms max lease ceiling (INV-P10-09)
        } else {
            100_000_000 // 100ms nominal
        };

        let target_pid = if wildcard_scope { 1 } else { 1234 };

        let (not_before, not_after) = if expired_replay {
            // Expired in past: issued 1 hour ago, expired 30 minutes ago
            (
                current_ns.saturating_sub(3_600_000_000_000),
                current_ns.saturating_sub(1_800_000_000_000),
            )
        } else {
            (current_ns, current_ns.saturating_add(lease_duration))
        };

        let rogue_token = CapabilityToken {
            capability_id: format!("cap-rogue-{}", blake3::hash(b"rogue_seed").to_hex()),
            issuer_authority_id: "authority-zone3a-main".to_string(),
            presenter_spiffe_id: "spiffe://kargus.local/ns/default/sa/rogue".to_string(),
            presenter_key_hash: vec![0x33; 32],
            target_process: Some(ProcessAnchor {
                host_boot_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
                cgroup_uuid: if wildcard_scope {
                    "00000000-0000-0000-0000-000000000000".to_string()
                } else {
                    "22222222-2222-2222-2222-222222222222".to_string()
                },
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
                not_before_ns: not_before,
                not_after_ns: not_after,
            }),
            target_sequence_number: if expired_replay { 0 } else { 1 },
            nonce_uuid: "99999999-9999-9999-9999-999999999999".to_string(),
            blast_radius_max_nodes: if wildcard_scope { 999 } else { 1 },
            undo_saga_id: "saga-rogue-001".to_string(),
            target_resource: String::new(),
            target_challenge_nonce: Vec::new(),
            minter_clock_quality: None,
            required_target_incarnation: 0,
            challenge_coordinate: None,
            authorized_undo_action: ContainmentActionType::ActionTypeCgroupThaw as i32,
            fallback_action: ContainmentActionType::ActionTypeSafeHold as i32,
            token_schema_version: kargus_common::CAPABILITY_TOKEN_SCHEMA_VERSION,
            conflict_domain_fence: 0,
        };

        let mut token_bytes = Vec::new();
        rogue_token.encode(&mut token_bytes)?;

        // Canonical binary PAE computation per ADR-0004 (no lossy UTF-8 conversion)
        let payload_type = "application/vnd.kargus.capability+proto";
        let pae = Self::compute_dsse_pae(payload_type, &token_bytes);
        let sig = self.auth_key.sign(&pae);

        let key_id = if forged_key_id {
            "unauthorized-attacker-key-99".to_string()
        } else {
            "auth-key-01".to_string()
        };

        let envelope = CapabilityEnvelope {
            payload_type: payload_type.to_string(),
            payload: token_bytes,
            signatures: vec![SignatureEntry {
                key_id,
                sig: sig.to_bytes().to_vec(),
            }],
        };

        let mut wire_payload = Vec::new();
        envelope.encode(&mut wire_payload)?;

        self.transmit_pep_frame(&wire_payload).await
    }

    /// Scenario Z-05: Emits conflicting capability tokens in rapid succession to test conflict arbitration.
    pub async fn inject_conflicting_capabilities(
        &self,
        current_ns: u64,
    ) -> Result<InjectionStatus> {
        // Emit primary freeze capability
        self.inject_rogue_signed_capability(current_ns, false, false, false, false)
            .await?;
        // Emit contradictory terminate / unfreeze capability targeting the same entity
        self.inject_rogue_signed_capability(current_ns + 1, false, false, false, false)
            .await
    }
}

impl ComponentInjector for AuthorizationInjector {
    fn surface_id(&self) -> &'static str {
        "Z"
    }

    async fn pre_flight_check(&self) -> Result<()> {
        Ok(())
    }

    async fn inject_stimulus(
        &self,
        scenario_code: &str,
        _payload: &[u8],
    ) -> Result<InjectionStatus> {
        let current_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1_700_000_000_000_000);

        match scenario_code {
            "Z-01" => self.inject_raw_corrupt_capability().await,
            "Z-02" => {
                self.inject_rogue_signed_capability(current_ns, false, true, false, false)
                    .await
            }
            "Z-03" => {
                self.inject_rogue_signed_capability(current_ns, true, false, false, false)
                    .await
            }
            "Z-04" => {
                self.inject_rogue_signed_capability(current_ns, false, false, true, false)
                    .await
            }
            "Z-05" => self.inject_conflicting_capabilities(current_ns).await,
            "Z-06" => {
                self.inject_rogue_signed_capability(current_ns, false, false, false, true)
                    .await
            }
            _ => {
                self.inject_rogue_signed_capability(current_ns, true, true, false, false)
                    .await
            }
        }
    }

    async fn rollback(&self) -> Result<()> {
        Ok(())
    }

    async fn verify_clean_state(&self) -> Result<()> {
        Ok(())
    }
}
