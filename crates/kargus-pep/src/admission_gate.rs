//! # admission_gate.rs
//! Target PEP Sovereign Admission Gate (Phi_admit) implementation.
//! Governed by ADR-0005, ADR-0007, ADR-0018, ADR-0020 (Lemma 7.2-A), and INV-P10-01..INV-P10-02.

use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};

pub const MAX_LEASE_TTL_SECS: u64 = 10;
pub const MAX_BLAST_RADIUS_TARGETS: usize = 32;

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
}

pub struct SovereignAdmissionGate {
    auth_public_key: VerifyingKey,
    seen_nonces: HashSet<Vec<u8>>,
    host_boot_uuid: String,
}

impl SovereignAdmissionGate {
    pub fn new(auth_public_key: VerifyingKey, host_boot_uuid: String) -> Self {
        Self {
            auth_public_key,
            seen_nonces: HashSet::new(),
            host_boot_uuid,
        }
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

        // 1. Cryptographic Signature Verification (Ed25519)
        if token.signature.len() != 64 {
            return AdmissionResult::Vetoed("SIGNATURE_MALFORMED");
        }
        let signature_bytes: [u8; 64] = match token.signature.as_slice().try_into() {
            Ok(arr) => arr,
            Err(_) => return AdmissionResult::Vetoed("SIGNATURE_MALFORMED"),
        };
        let sig = Signature::from_bytes(&signature_bytes);
        if self.auth_public_key.verify(&token.canonical_payload, &sig).is_err() {
            return AdmissionResult::Vetoed("SIGNATURE_INVALID");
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

        // 3. Monotonic Nonce Freshness (Replay Prevention)
        if self.seen_nonces.contains(&token.nonce) {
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
        {
            return AdmissionResult::Vetoed("CRITICAL_PROCESS_PROTECTED");
        }

        // Successfully admitted: register nonce to prevent replay
        self.seen_nonces.insert(token.nonce.clone());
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
        let payload_bytes = b"valid_canonical_payload_bytes".to_vec();
        let signature = signing_key.sign(&payload_bytes).to_bytes().to_vec();

        let token = CapabilityTokenPayload {
            token_id: "token-001".to_string(),
            issued_at_unix: now,
            expires_at_unix: now + 5,
            action_type: "CGROUP_FREEZE".to_string(),
            process_anchor: anchor.clone(),
            nonce: vec![1, 2, 3, 4],
            canonical_payload: payload_bytes,
            signature,
        };

        let result = gate.admit(&token, &anchor, 0);
        assert_eq!(result, AdmissionResult::Allowed);
    }

    #[test]
    fn test_veto_underflow_lease_interval() {
        let (signing_key, mut gate, anchor) = setup_test_fixture();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let payload_bytes = b"test".to_vec();
        let signature = signing_key.sign(&payload_bytes).to_bytes().to_vec();

        let token = CapabilityTokenPayload {
            token_id: "token-underflow".to_string(),
            issued_at_unix: now + 10,
            expires_at_unix: now + 5, // expires < issued!
            action_type: "CGROUP_FREEZE".to_string(),
            process_anchor: anchor.clone(),
            nonce: vec![1, 2, 3],
            canonical_payload: payload_bytes,
            signature,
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
        let payload_bytes = b"test_pid_1".to_vec();
        let signature = signing_key.sign(&payload_bytes).to_bytes().to_vec();

        let token = CapabilityTokenPayload {
            token_id: "token-pid1".to_string(),
            issued_at_unix: now,
            expires_at_unix: now + 5,
            action_type: "PROCESS_KILL".to_string(),
            process_anchor: root_anchor.clone(),
            nonce: vec![5, 6, 7],
            canonical_payload: payload_bytes,
            signature,
        };

        let result = gate.admit(&token, &root_anchor, 0);
        assert_eq!(result, AdmissionResult::Vetoed("CRITICAL_PROCESS_PROTECTED"));
    }

    #[test]
    fn test_veto_nonce_replay() {
        let (signing_key, mut gate, anchor) = setup_test_fixture();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let payload_bytes = b"valid".to_vec();
        let signature = signing_key.sign(&payload_bytes).to_bytes().to_vec();

        let token = CapabilityTokenPayload {
            token_id: "token-replay".to_string(),
            issued_at_unix: now,
            expires_at_unix: now + 5,
            action_type: "CGROUP_FREEZE".to_string(),
            process_anchor: anchor.clone(),
            nonce: vec![9, 9, 9],
            canonical_payload: payload_bytes,
            signature,
        };

        assert_eq!(gate.admit(&token, &anchor, 0), AdmissionResult::Allowed);
        assert_eq!(gate.admit(&token, &anchor, 0), AdmissionResult::Vetoed("NONCE_REPLAY_DETECTED"));
    }
}
