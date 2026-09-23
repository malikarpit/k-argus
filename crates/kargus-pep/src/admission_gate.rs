//! # admission_gate.rs
//! Target PEP Sovereign Admission Gate (Phi_admit) implementation.
//! Governed by ADR-0005, ADR-0007, ADR-0018, ADR-0020 (Lemma 7.2-A), and INV-P10-01..INV-P10-02.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use kargus_auth::rotation::{KeyState, RotatablePublicKeyRing};

pub const MAX_LEASE_TTL_SECS: u64 = 10;
pub const MAX_BLAST_RADIUS_TARGETS: usize = 32;
pub const MAX_SEEN_NONCES_CAPACITY: usize = 65_536;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionResult {
    Allowed,
    Vetoed(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessAnchor {
    pub host_boot_uuid: String,
    pub cgroup_uuid: String,
    pub pidfd_birth_nsec: u64,
    pub host_pid: u32,
    pub mnt_ns_id: u64,
}

#[derive(Debug, Clone)]
pub struct CapabilityTokenPayload {
    pub token_id: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub action_type: String,
    pub process_anchor: ProcessAnchor,
    pub nonce: Vec<u8>,
    pub canonical_payload: Vec<u8>,
    pub signature: Vec<u8>,
    pub key_id: Option<String>,
    pub policy_epoch: Option<u32>,
}

/// Deterministically computes canonical byte representation binding all capability fields (ADR-0004, ADR-0005, INV-E03)
pub fn compute_canonical_payload(
    token_id: &str,
    issued_at_unix: u64,
    expires_at_unix: u64,
    action_type: &str,
    process_anchor: &ProcessAnchor,
    nonce: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"KARGUS_CAP_V1:");
    buf.extend_from_slice(token_id.as_bytes());
    buf.push(b':');
    buf.extend_from_slice(&issued_at_unix.to_be_bytes());
    buf.push(b':');
    buf.extend_from_slice(&expires_at_unix.to_be_bytes());
    buf.push(b':');
    buf.extend_from_slice(action_type.as_bytes());
    buf.push(b':');
    buf.extend_from_slice(process_anchor.host_boot_uuid.as_bytes());
    buf.push(b':');
    buf.extend_from_slice(process_anchor.cgroup_uuid.as_bytes());
    buf.push(b':');
    buf.extend_from_slice(&process_anchor.pidfd_birth_nsec.to_be_bytes());
    buf.push(b':');
    buf.extend_from_slice(&process_anchor.host_pid.to_be_bytes());
    buf.push(b':');
    buf.extend_from_slice(&process_anchor.mnt_ns_id.to_be_bytes());
    buf.push(b':');
    buf.extend_from_slice(nonce);
    buf
}

/// DEPRECATED: `SovereignAdmissionGate` is a legacy prototype admission gate.
/// The canonical, specification-compliant admission gate is `evaluate_admission()` in `admission.rs`
/// which natively evaluates Protobuf DSSE envelopes, 10-point predicate, and sliding bitmask replay tracking.
#[deprecated(
    since = "2.1.0",
    note = "SovereignAdmissionGate is superseded by canonical evaluate_admission() in admission.rs (ADR-0020, FIX-004)"
)]
pub struct SovereignAdmissionGate {
    auth_public_key: VerifyingKey,
    key_ring: Option<RotatablePublicKeyRing>,
    current_policy_epoch: u32,
    seen_nonces: HashMap<Vec<u8>, u64>,
    host_boot_uuid: String,
}

impl SovereignAdmissionGate {
    pub fn new(auth_public_key: VerifyingKey, host_boot_uuid: String) -> Self {
        Self {
            auth_public_key,
            key_ring: None,
            current_policy_epoch: 1,
            seen_nonces: HashMap::new(),
            host_boot_uuid,
        }
    }

    pub fn new_with_ring(key_ring: RotatablePublicKeyRing, host_boot_uuid: String) -> Self {
        // Fallback default verifying key
        let fallback_vk = key_ring
            .keys
            .values()
            .find(|e| e.state == KeyState::Active)
            .and_then(|e| VerifyingKey::from_bytes(&e.verifying_key_bytes).ok())
            .unwrap_or_else(|| {
                ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]).verifying_key()
            });
        let epoch = key_ring.current_epoch;
        Self {
            auth_public_key: fallback_vk,
            key_ring: Some(key_ring),
            current_policy_epoch: epoch,
            seen_nonces: HashMap::new(),
            host_boot_uuid,
        }
    }

    pub fn set_key_ring(&mut self, key_ring: RotatablePublicKeyRing) {
        self.current_policy_epoch = key_ring.current_epoch;
        self.key_ring = Some(key_ring);
    }

    pub fn set_policy_epoch(&mut self, epoch: u32) {
        self.current_policy_epoch = epoch;
    }

    /// Evaluates the sovereign 10-point admission function Phi_admit (ADR-0020, INV-P10-02)
    pub fn admit(
        &mut self,
        token: &CapabilityTokenPayload,
        target_process: &ProcessAnchor,
        active_containment_count: usize,
    ) -> AdmissionResult {
        let now_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // 0. Nonce TTL Pruning & Anti-DoS Capacity Control (INV-AUTH-05)
        self.seen_nonces.retain(|_, &mut exp| exp >= now_sec);
        if self.seen_nonces.len() >= MAX_SEEN_NONCES_CAPACITY {
            return AdmissionResult::Vetoed("NONCE_CAPACITY_EXCEEDED");
        }

        // 1. Cryptographic Signature Verification (Ed25519 / Rotatable Key Ring)
        if token.signature.len() != 64 {
            return AdmissionResult::Vetoed("SIGNATURE_MALFORMED");
        }
        let signature_bytes: [u8; 64] = match token.signature.as_slice().try_into() {
            Ok(arr) => arr,
            Err(_) => return AdmissionResult::Vetoed("SIGNATURE_MALFORMED"),
        };

        if let Some(ref ring) = self.key_ring {
            let kid = match token.key_id.as_deref() {
                Some(k) => k,
                None => return AdmissionResult::Vetoed("KEY_ID_MISSING"),
            };
            if let Err(err_reason) = ring.verify_signature(
                kid,
                &token.canonical_payload,
                &signature_bytes,
                now_sec,
            ) {
                return AdmissionResult::Vetoed(err_reason);
            }
        } else {
            let sig = Signature::from_bytes(&signature_bytes);
            if self.auth_public_key.verify(&token.canonical_payload, &sig).is_err() {
                return AdmissionResult::Vetoed("SIGNATURE_INVALID");
            }
        }

        // 1b. Cryptographic Payload Binding (Defeating Confused Deputy & Subversion)
        let expected_payload = compute_canonical_payload(
            &token.token_id,
            token.issued_at_unix,
            token.expires_at_unix,
            &token.action_type,
            &token.process_anchor,
            &token.nonce,
        );
        if token.canonical_payload != expected_payload {
            return AdmissionResult::Vetoed("CANONICAL_PAYLOAD_MISMATCH");
        }

        // 1c. Policy Epoch Monotonic Fencing (INV-KEY-04)
        if let Some(token_epoch) = token.policy_epoch {
            if token_epoch < self.current_policy_epoch {
                return AdmissionResult::Vetoed("STALE_POLICY_EPOCH");
            }
            if token_epoch > self.current_policy_epoch.saturating_add(10) {
                return AdmissionResult::Vetoed("FUTURE_POLICY_EPOCH");
            }
        }

        // 2. Temporal Lease Freshness & Underflow Protection (INV-AUTH-05)
        if token.expires_at_unix <= token.issued_at_unix {
            return AdmissionResult::Vetoed("LEASE_INTERVAL_INVALID");
        }
        let lease_duration = token.expires_at_unix - token.issued_at_unix;
        if lease_duration > MAX_LEASE_TTL_SECS {
            return AdmissionResult::Vetoed("LEASE_DURATION_EXCEEDED");
        }
        if now_sec > token.expires_at_unix {
            return AdmissionResult::Vetoed("LEASE_EXPIRED");
        }
        if token.issued_at_unix > now_sec.saturating_add(2) {
            return AdmissionResult::Vetoed("TOKEN_FROM_FUTURE");
        }

        // 3. Monotonic Nonce Freshness & Length Enforcement (INV-E04)
        if token.nonce.is_empty() || token.nonce.len() > 128 {
            return AdmissionResult::Vetoed("NONCE_LENGTH_INVALID");
        }
        if self.seen_nonces.contains_key(&token.nonce) {
            return AdmissionResult::Vetoed("NONCE_REPLAY_DETECTED");
        }

        // 4. Canonical 5-Tuple Process Anchor Matching (INV-AUTH-06)
        if token.process_anchor.host_boot_uuid != self.host_boot_uuid {
            return AdmissionResult::Vetoed("HOST_BOOT_UUID_MISMATCH");
        }
        if token.process_anchor.cgroup_uuid != target_process.cgroup_uuid {
            return AdmissionResult::Vetoed("CGROUP_UUID_MISMATCH");
        }
        if token.process_anchor.pidfd_birth_nsec != target_process.pidfd_birth_nsec {
            return AdmissionResult::Vetoed("PIDFD_BIRTH_MISMATCH");
        }
        if token.process_anchor.host_pid != target_process.host_pid {
            return AdmissionResult::Vetoed("HOST_PID_MISMATCH");
        }
        if token.process_anchor.mnt_ns_id != target_process.mnt_ns_id {
            return AdmissionResult::Vetoed("MNT_NS_MISMATCH");
        }

        // 5. Action Scope & Cgroup Path Validation (INV-AUTH-06, NEG-P10-07)
        match token.action_type.as_str() {
            "CGROUP_FREEZE" | "CGROUP_THAW" | "NETWORK_ISOLATE" | "PROCESS_KILL" => (),
            _ => return AdmissionResult::Vetoed("UNSUPPORTED_ACTION_TYPE"),
        }
        if token.process_anchor.cgroup_uuid.is_empty()
            || token.process_anchor.cgroup_uuid == "NON_EXISTENT"
            || token.process_anchor.cgroup_uuid.contains("..")
        {
            return AdmissionResult::Vetoed("TARGET_CGROUP_NONEXISTENT");
        }

        // 6. Blast-Radius Boundary Check
        if active_containment_count >= MAX_BLAST_RADIUS_TARGETS {
            return AdmissionResult::Vetoed("BLAST_RADIUS_EXCEEDED");
        }

        // 7. Local Invariant Safety Shield (Protected PID Check - NEG-P10-06)
        if target_process.host_pid <= 1
            || target_process.cgroup_uuid == "/"
            || target_process.cgroup_uuid.is_empty()
            || target_process.cgroup_uuid.contains("..")
        {
            return AdmissionResult::Vetoed("CRITICAL_PROCESS_PROTECTED");
        }

        // Successfully admitted: register nonce with expiration timestamp for TTL pruning
        self.seen_nonces.insert(token.nonce.clone(), token.expires_at_unix);
        AdmissionResult::Allowed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn setup_test_fixture() -> (SigningKey, SovereignAdmissionGate, ProcessAnchor) {
        let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
        let host_boot = "boot-uuid-001".to_string();
        let gate = SovereignAdmissionGate::new(signing_key.verifying_key(), host_boot.clone());
        let anchor = ProcessAnchor {
            host_boot_uuid: host_boot,
            cgroup_uuid: "/sys/fs/cgroup/kargus/victim_01".to_string(),
            pidfd_birth_nsec: 1000000,
            host_pid: 4096,
            mnt_ns_id: 4026531840,
        };
        (signing_key, gate, anchor)
    }

    #[test]
    fn test_admit_valid_token() {
        let (signing_key, mut gate, anchor) = setup_test_fixture();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let nonce = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        let payload_bytes = compute_canonical_payload(
            "token-001",
            now,
            now + 5,
            "CGROUP_FREEZE",
            &anchor,
            &nonce,
        );
        let signature = signing_key.sign(&payload_bytes).to_bytes().to_vec();

        let token = CapabilityTokenPayload {
            token_id: "token-001".to_string(),
            issued_at_unix: now,
            expires_at_unix: now + 5,
            action_type: "CGROUP_FREEZE".to_string(),
            process_anchor: anchor.clone(),
            nonce,
            canonical_payload: payload_bytes,
            signature,
            key_id: None,
            policy_epoch: None,
        };

        let result = gate.admit(&token, &anchor, 0);
        assert_eq!(result, AdmissionResult::Allowed);
    }

    #[test]
    fn test_veto_disconnected_canonical_payload_mismatch() {
        let (signing_key, mut gate, anchor) = setup_test_fixture();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let nonce = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        // Sign harmless CGROUP_THAW action payload
        let signed_harmless_payload = compute_canonical_payload(
            "token-001",
            now,
            now + 5,
            "CGROUP_THAW",
            &anchor,
            &nonce,
        );
        let signature = signing_key.sign(&signed_harmless_payload).to_bytes().to_vec();

        // Attacker attempts confused deputy: presents token with destructive action PROCESS_KILL
        let subverted_token = CapabilityTokenPayload {
            token_id: "token-001".to_string(),
            issued_at_unix: now,
            expires_at_unix: now + 5,
            action_type: "PROCESS_KILL".to_string(), // Mismatch!
            process_anchor: anchor.clone(),
            nonce,
            canonical_payload: signed_harmless_payload,
            signature,
            key_id: None,
            policy_epoch: None,
        };

        let result = gate.admit(&subverted_token, &anchor, 0);
        assert_eq!(result, AdmissionResult::Vetoed("CANONICAL_PAYLOAD_MISMATCH"));
    }

    #[test]
    fn test_veto_underflow_lease_interval() {
        let (signing_key, mut gate, anchor) = setup_test_fixture();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let nonce = vec![1, 2, 3, 4, 5, 6, 7, 8];
        let payload_bytes = compute_canonical_payload(
            "token-underflow",
            now + 10,
            now + 5,
            "CGROUP_FREEZE",
            &anchor,
            &nonce,
        );
        let signature = signing_key.sign(&payload_bytes).to_bytes().to_vec();

        let token = CapabilityTokenPayload {
            token_id: "token-underflow".to_string(),
            issued_at_unix: now + 10,
            expires_at_unix: now + 5, // expires < issued!
            action_type: "CGROUP_FREEZE".to_string(),
            process_anchor: anchor.clone(),
            nonce,
            canonical_payload: payload_bytes,
            signature,
            key_id: None,
            policy_epoch: None,
        };

        let result = gate.admit(&token, &anchor, 0);
        assert_eq!(result, AdmissionResult::Vetoed("LEASE_INTERVAL_INVALID"));
    }

    #[test]
    fn test_veto_critical_process_pid_1() {
        let (signing_key, mut gate, _anchor) = setup_test_fixture();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let root_anchor = ProcessAnchor {
            host_boot_uuid: "boot-uuid-001".to_string(),
            cgroup_uuid: "/".to_string(),
            pidfd_birth_nsec: 1000,
            host_pid: 1,
            mnt_ns_id: 4026531840,
        };
        let nonce = vec![5, 6, 7, 8];
        let payload_bytes = compute_canonical_payload(
            "token-pid1",
            now,
            now + 5,
            "PROCESS_KILL",
            &root_anchor,
            &nonce,
        );
        let signature = signing_key.sign(&payload_bytes).to_bytes().to_vec();

        let token = CapabilityTokenPayload {
            token_id: "token-pid1".to_string(),
            issued_at_unix: now,
            expires_at_unix: now + 5,
            action_type: "PROCESS_KILL".to_string(),
            process_anchor: root_anchor.clone(),
            nonce,
            canonical_payload: payload_bytes,
            signature,
            key_id: None,
            policy_epoch: None,
        };

        let result = gate.admit(&token, &root_anchor, 0);
        assert_eq!(result, AdmissionResult::Vetoed("CRITICAL_PROCESS_PROTECTED"));
    }

    #[test]
    fn test_veto_nonce_replay() {
        let (signing_key, mut gate, anchor) = setup_test_fixture();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let nonce = vec![9, 9, 9, 9];
        let payload_bytes = compute_canonical_payload(
            "token-replay",
            now,
            now + 5,
            "CGROUP_FREEZE",
            &anchor,
            &nonce,
        );
        let signature = signing_key.sign(&payload_bytes).to_bytes().to_vec();

        let token = CapabilityTokenPayload {
            token_id: "token-replay".to_string(),
            issued_at_unix: now,
            expires_at_unix: now + 5,
            action_type: "CGROUP_FREEZE".to_string(),
            process_anchor: anchor.clone(),
            nonce,
            canonical_payload: payload_bytes,
            signature,
            key_id: None,
            policy_epoch: None,
        };

        assert_eq!(gate.admit(&token, &anchor, 0), AdmissionResult::Allowed);
        assert_eq!(gate.admit(&token, &anchor, 0), AdmissionResult::Vetoed("NONCE_REPLAY_DETECTED"));
    }

    #[test]
    fn test_veto_nonce_empty_and_traversal() {
        let (signing_key, mut gate, anchor) = setup_test_fixture();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();

        // 1. Empty nonce
        let empty_nonce = vec![];
        let payload_empty = compute_canonical_payload(
            "token-empty-nonce",
            now,
            now + 5,
            "CGROUP_FREEZE",
            &anchor,
            &empty_nonce,
        );
        let sig_empty = signing_key.sign(&payload_empty).to_bytes().to_vec();
        let token_empty = CapabilityTokenPayload {
            token_id: "token-empty-nonce".to_string(),
            issued_at_unix: now,
            expires_at_unix: now + 5,
            action_type: "CGROUP_FREEZE".to_string(),
            process_anchor: anchor.clone(),
            nonce: empty_nonce,
            canonical_payload: payload_empty,
            signature: sig_empty,
            key_id: None,
            policy_epoch: None,
        };
        assert_eq!(gate.admit(&token_empty, &anchor, 0), AdmissionResult::Vetoed("NONCE_LENGTH_INVALID"));

        // 2. Directory traversal in cgroup
        let traversal_anchor = ProcessAnchor {
            host_boot_uuid: "boot-uuid-001".to_string(),
            cgroup_uuid: "/sys/fs/cgroup/kargus/../victim".to_string(),
            pidfd_birth_nsec: 1000000,
            host_pid: 4096,
            mnt_ns_id: 4026531840,
        };
        let valid_nonce = vec![1, 2, 3, 4];
        let payload_trav = compute_canonical_payload(
            "token-trav",
            now,
            now + 5,
            "CGROUP_FREEZE",
            &traversal_anchor,
            &valid_nonce,
        );
        let sig_trav = signing_key.sign(&payload_trav).to_bytes().to_vec();
        let token_trav = CapabilityTokenPayload {
            token_id: "token-trav".to_string(),
            issued_at_unix: now,
            expires_at_unix: now + 5,
            action_type: "CGROUP_FREEZE".to_string(),
            process_anchor: traversal_anchor.clone(),
            nonce: valid_nonce,
            canonical_payload: payload_trav,
            signature: sig_trav,
            key_id: None,
            policy_epoch: None,
        };
        assert_eq!(gate.admit(&token_trav, &traversal_anchor, 0), AdmissionResult::Vetoed("TARGET_CGROUP_NONEXISTENT"));
    }

    #[test]
    fn test_admit_with_rotatable_key_ring_active_and_retiring() {
        use kargus_auth::rotation::KeyRotationManager;
        let mut key_mgr = KeyRotationManager::new("auth-pep-test".into(), 60);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let anchor = ProcessAnchor {
            host_boot_uuid: "boot-uuid-001".to_string(),
            cgroup_uuid: "/sys/fs/cgroup/kargus/victim_01".to_string(),
            pidfd_birth_nsec: 1000000,
            host_pid: 4096,
            mnt_ns_id: 4026531840,
        };
        let nonce = vec![1, 2, 3, 4, 5, 6, 7, 8];
        let payload = compute_canonical_payload(
            "token-rot-1",
            now,
            now + 5,
            "CGROUP_FREEZE",
            &anchor,
            &nonce,
        );
        let (key1_id, sig1) = key_mgr.sign_payload(&payload);

        // Rotate key
        key_mgr.stage_new_key();
        let (_, key2_id) = key_mgr.rotate_active_key().unwrap();
        let nonce2 = vec![8, 7, 6, 5, 4, 3, 2, 1];
        let payload2 = compute_canonical_payload(
            "token-rot-2",
            now,
            now + 5,
            "CGROUP_FREEZE",
            &anchor,
            &nonce2,
        );
        let (_, sig2) = key_mgr.sign_payload(&payload2);

        let ring = key_mgr.export_public_key_ring();
        let mut gate = SovereignAdmissionGate::new_with_ring(ring, "boot-uuid-001".to_string());

        // Token 1 signed by retiring key succeeds during grace period
        let token1 = CapabilityTokenPayload {
            token_id: "token-rot-1".to_string(),
            issued_at_unix: now,
            expires_at_unix: now + 5,
            action_type: "CGROUP_FREEZE".to_string(),
            process_anchor: anchor.clone(),
            nonce: nonce.clone(),
            canonical_payload: payload.clone(),
            signature: sig1.to_vec(),
            key_id: Some(key1_id),
            policy_epoch: Some(1), // Retiring epoch allowed
        };
        gate.set_policy_epoch(1); // Allow epoch 1
        assert_eq!(gate.admit(&token1, &anchor, 0), AdmissionResult::Allowed);

        // Token 2 signed by active key succeeds
        let token2 = CapabilityTokenPayload {
            token_id: "token-rot-2".to_string(),
            issued_at_unix: now,
            expires_at_unix: now + 5,
            action_type: "CGROUP_FREEZE".to_string(),
            process_anchor: anchor.clone(),
            nonce: nonce2,
            canonical_payload: payload2,
            signature: sig2.to_vec(),
            key_id: Some(key2_id),
            policy_epoch: Some(2),
        };
        gate.set_policy_epoch(2);
        assert_eq!(gate.admit(&token2, &anchor, 0), AdmissionResult::Allowed);
    }

    #[test]
    fn test_veto_stale_policy_epoch() {
        use kargus_auth::rotation::KeyRotationManager;
        let key_mgr = KeyRotationManager::new("auth-pep-test".into(), 60);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let anchor = ProcessAnchor {
            host_boot_uuid: "boot-uuid-001".to_string(),
            cgroup_uuid: "/sys/fs/cgroup/kargus/victim_01".to_string(),
            pidfd_birth_nsec: 1000000,
            host_pid: 4096,
            mnt_ns_id: 4026531840,
        };
        let nonce = vec![1, 2, 3, 4];
        let payload = compute_canonical_payload(
            "token-epoch-stale",
            now,
            now + 5,
            "CGROUP_FREEZE",
            &anchor,
            &nonce,
        );
        let (key_id, sig) = key_mgr.sign_payload(&payload);
        let ring = key_mgr.export_public_key_ring();
        let mut gate = SovereignAdmissionGate::new_with_ring(ring, "boot-uuid-001".to_string());
        gate.set_policy_epoch(5); // PEP is on epoch 5

        let stale_token = CapabilityTokenPayload {
            token_id: "token-epoch-stale".to_string(),
            issued_at_unix: now,
            expires_at_unix: now + 5,
            action_type: "CGROUP_FREEZE".to_string(),
            process_anchor: anchor.clone(),
            nonce,
            canonical_payload: payload,
            signature: sig.to_vec(),
            key_id: Some(key_id),
            policy_epoch: Some(4), // Epoch 4 < Epoch 5 -> Stale!
        };
        assert_eq!(gate.admit(&stale_token, &anchor, 0), AdmissionResult::Vetoed("STALE_POLICY_EPOCH"));
    }

    #[test]
    fn test_veto_future_policy_epoch() {
        // NEG-KEY-07 & INV-KEY-04: Unreasonable forward epoch jump (> epoch + 10) must be vetoed
        use kargus_auth::rotation::KeyRotationManager;
        let key_mgr = KeyRotationManager::new("auth-pep-test".into(), 60);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let anchor = ProcessAnchor {
            host_boot_uuid: "boot-uuid-001".to_string(),
            cgroup_uuid: "/sys/fs/cgroup/kargus/victim_01".to_string(),
            pidfd_birth_nsec: 1000000,
            host_pid: 4096,
            mnt_ns_id: 4026531840,
        };
        let nonce = vec![9, 9, 9, 9];
        let payload = compute_canonical_payload(
            "token-epoch-future",
            now,
            now + 5,
            "CGROUP_FREEZE",
            &anchor,
            &nonce,
        );
        let (key_id, sig) = key_mgr.sign_payload(&payload);
        let ring = key_mgr.export_public_key_ring();
        let mut gate = SovereignAdmissionGate::new_with_ring(ring, "boot-uuid-001".to_string());
        gate.set_policy_epoch(2); // PEP is on epoch 2

        // Token asserts epoch 15 (> 2 + 10 = 12 -> FUTURE_POLICY_EPOCH)
        let future_token = CapabilityTokenPayload {
            token_id: "token-epoch-future".to_string(),
            issued_at_unix: now,
            expires_at_unix: now + 5,
            action_type: "CGROUP_FREEZE".to_string(),
            process_anchor: anchor.clone(),
            nonce,
            canonical_payload: payload,
            signature: sig.to_vec(),
            key_id: Some(key_id),
            policy_epoch: Some(15),
        };
        assert_eq!(
            gate.admit(&future_token, &anchor, 0),
            AdmissionResult::Vetoed("FUTURE_POLICY_EPOCH")
        );
    }

    #[test]
    fn test_veto_missing_or_unknown_key_id_with_ring() {
        // NEG-KEY-03 & NEG-KEY-16: Missing or unknown key ID with rotatable key ring
        use kargus_auth::rotation::KeyRotationManager;
        let key_mgr = KeyRotationManager::new("auth-pep-test".into(), 60);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let anchor = ProcessAnchor {
            host_boot_uuid: "boot-uuid-001".to_string(),
            cgroup_uuid: "/sys/fs/cgroup/kargus/victim_01".to_string(),
            pidfd_birth_nsec: 1000000,
            host_pid: 4096,
            mnt_ns_id: 4026531840,
        };
        let nonce = vec![1, 1, 1, 1];
        let payload = compute_canonical_payload(
            "token-missing-key",
            now,
            now + 5,
            "CGROUP_FREEZE",
            &anchor,
            &nonce,
        );
        let (_key_id, sig) = key_mgr.sign_payload(&payload);
        let ring = key_mgr.export_public_key_ring();
        let mut gate = SovereignAdmissionGate::new_with_ring(ring, "boot-uuid-001".to_string());

        // 1. Missing key_id
        let token_no_kid = CapabilityTokenPayload {
            token_id: "token-missing-key".to_string(),
            issued_at_unix: now,
            expires_at_unix: now + 5,
            action_type: "CGROUP_FREEZE".to_string(),
            process_anchor: anchor.clone(),
            nonce: nonce.clone(),
            canonical_payload: payload.clone(),
            signature: sig.to_vec(),
            key_id: None,
            policy_epoch: Some(1),
        };
        assert_eq!(
            gate.admit(&token_no_kid, &anchor, 0),
            AdmissionResult::Vetoed("KEY_ID_MISSING")
        );

        // 2. Unknown key_id
        let token_unknown_kid = CapabilityTokenPayload {
            token_id: "token-unknown-key".to_string(),
            issued_at_unix: now,
            expires_at_unix: now + 5,
            action_type: "CGROUP_FREEZE".to_string(),
            process_anchor: anchor.clone(),
            nonce,
            canonical_payload: payload,
            signature: sig.to_vec(),
            key_id: Some("unknown_key_999".to_string()),
            policy_epoch: Some(1),
        };
        assert_eq!(
            gate.admit(&token_unknown_kid, &anchor, 0),
            AdmissionResult::Vetoed("KEY_ID_UNKNOWN")
        );
    }

    #[test]
    fn test_veto_revoked_key_in_ring() {
        use kargus_auth::rotation::KeyRotationManager;
        let mut key_mgr = KeyRotationManager::new("auth-pep-test".into(), 60);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let anchor = ProcessAnchor {
            host_boot_uuid: "boot-uuid-001".to_string(),
            cgroup_uuid: "/sys/fs/cgroup/kargus/victim_01".to_string(),
            pidfd_birth_nsec: 1000000,
            host_pid: 4096,
            mnt_ns_id: 4026531840,
        };
        let nonce = vec![1, 2, 3, 4];
        let payload = compute_canonical_payload(
            "token-revoked",
            now,
            now + 5,
            "CGROUP_FREEZE",
            &anchor,
            &nonce,
        );
        let (key_id, sig) = key_mgr.sign_payload(&payload);

        // Revoke the key
        key_mgr.revoke_key(&key_id, now);
        let ring = key_mgr.export_public_key_ring();
        let mut gate = SovereignAdmissionGate::new_with_ring(ring, "boot-uuid-001".to_string());

        let token = CapabilityTokenPayload {
            token_id: "token-revoked".to_string(),
            issued_at_unix: now,
            expires_at_unix: now + 5,
            action_type: "CGROUP_FREEZE".to_string(),
            process_anchor: anchor.clone(),
            nonce,
            canonical_payload: payload,
            signature: sig.to_vec(),
            key_id: Some(key_id),
            policy_epoch: Some(1),
        };
        assert_eq!(gate.admit(&token, &anchor, 0), AdmissionResult::Vetoed("KEY_REVOKED"));
    }

    #[test]
    fn test_veto_nonce_capacity_exceeded_and_pruning() {
        let (signing_key, mut gate, anchor) = setup_test_fixture();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let nonce = vec![42; 16];
        let payload = compute_canonical_payload(
            "token-cap",
            now,
            now + 5,
            "CGROUP_FREEZE",
            &anchor,
            &nonce,
        );
        let sig = signing_key.sign(&payload).to_bytes().to_vec();
        let token = CapabilityTokenPayload {
            token_id: "token-cap".to_string(),
            issued_at_unix: now,
            expires_at_unix: now + 5,
            action_type: "CGROUP_FREEZE".to_string(),
            process_anchor: anchor.clone(),
            nonce,
            canonical_payload: payload,
            signature: sig,
            key_id: None,
            policy_epoch: None,
        };

        // 1. Fill seen_nonces to capacity with active (unexpired) timestamps
        for i in 0..MAX_SEEN_NONCES_CAPACITY {
            gate.seen_nonces.insert(i.to_be_bytes().to_vec(), now + 100);
        }
        assert_eq!(
            gate.admit(&token, &anchor, 0),
            AdmissionResult::Vetoed("NONCE_CAPACITY_EXCEEDED")
        );

        // 2. Re-populate with expired nonces (exp < now); retain() should prune them and allow admission
        gate.seen_nonces.clear();
        for i in 0..MAX_SEEN_NONCES_CAPACITY {
            gate.seen_nonces.insert(i.to_be_bytes().to_vec(), now.saturating_sub(10));
        }
        assert_eq!(gate.admit(&token, &anchor, 0), AdmissionResult::Allowed);
        assert_eq!(gate.seen_nonces.len(), 1); // Only the freshly admitted nonce remains
    }

    #[test]
    fn test_veto_token_from_future() {
        let (signing_key, mut gate, anchor) = setup_test_fixture();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let nonce = vec![7; 16];
        // Issued 10s into the future (> now + 2 skew allowance)
        let future_issued = now + 10;
        let future_expires = now + 15;
        let payload = compute_canonical_payload(
            "token-future",
            future_issued,
            future_expires,
            "CGROUP_FREEZE",
            &anchor,
            &nonce,
        );
        let sig = signing_key.sign(&payload).to_bytes().to_vec();
        let token = CapabilityTokenPayload {
            token_id: "token-future".to_string(),
            issued_at_unix: future_issued,
            expires_at_unix: future_expires,
            action_type: "CGROUP_FREEZE".to_string(),
            process_anchor: anchor.clone(),
            nonce,
            canonical_payload: payload,
            signature: sig,
            key_id: None,
            policy_epoch: None,
        };

        assert_eq!(gate.admit(&token, &anchor, 0), AdmissionResult::Vetoed("TOKEN_FROM_FUTURE"));
    }

    #[test]
    fn test_veto_process_anchor_mismatch_fields() {
        let (signing_key, mut gate, anchor) = setup_test_fixture();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();

        let make_token_with_anchor = |anc: ProcessAnchor, tok_id: &str| -> CapabilityTokenPayload {
            let nonce = vec![1, 2, 3, 4, 5, 6, 7, 8];
            let payload = compute_canonical_payload(
                tok_id,
                now,
                now + 5,
                "CGROUP_FREEZE",
                &anc,
                &nonce,
            );
            let sig = signing_key.sign(&payload).to_bytes().to_vec();
            CapabilityTokenPayload {
                token_id: tok_id.to_string(),
                issued_at_unix: now,
                expires_at_unix: now + 5,
                action_type: "CGROUP_FREEZE".to_string(),
                process_anchor: anc,
                nonce,
                canonical_payload: payload,
                signature: sig,
                key_id: None,
                policy_epoch: None,
            }
        };

        // 1. Host boot UUID mismatch
        let mut bad_boot = anchor.clone();
        bad_boot.host_boot_uuid = "boot-uuid-DIFFERENT".to_string();
        let tok_boot = make_token_with_anchor(bad_boot.clone(), "tok-boot");
        assert_eq!(gate.admit(&tok_boot, &bad_boot, 0), AdmissionResult::Vetoed("HOST_BOOT_UUID_MISMATCH"));

        // 2. Cgroup UUID mismatch
        let mut target_mismatch_cg = anchor.clone();
        target_mismatch_cg.cgroup_uuid = "/sys/fs/cgroup/kargus/victim_02".to_string();
        let tok_cg = make_token_with_anchor(anchor.clone(), "tok-cg");
        assert_eq!(gate.admit(&tok_cg, &target_mismatch_cg, 0), AdmissionResult::Vetoed("CGROUP_UUID_MISMATCH"));

        // 3. Pidfd birth mismatch
        let mut target_mismatch_birth = anchor.clone();
        target_mismatch_birth.pidfd_birth_nsec = 9999999;
        let tok_birth = make_token_with_anchor(anchor.clone(), "tok-birth");
        assert_eq!(gate.admit(&tok_birth, &target_mismatch_birth, 0), AdmissionResult::Vetoed("PIDFD_BIRTH_MISMATCH"));

        // 4. Host PID mismatch
        let mut target_mismatch_pid = anchor.clone();
        target_mismatch_pid.host_pid = 9999;
        let tok_pid = make_token_with_anchor(anchor.clone(), "tok-pid");
        assert_eq!(gate.admit(&tok_pid, &target_mismatch_pid, 0), AdmissionResult::Vetoed("HOST_PID_MISMATCH"));

        // 5. MNT NS mismatch
        let mut target_mismatch_mnt = anchor.clone();
        target_mismatch_mnt.mnt_ns_id = 9999999999;
        let tok_mnt = make_token_with_anchor(anchor.clone(), "tok-mnt");
        assert_eq!(gate.admit(&tok_mnt, &target_mismatch_mnt, 0), AdmissionResult::Vetoed("MNT_NS_MISMATCH"));
    }
}
