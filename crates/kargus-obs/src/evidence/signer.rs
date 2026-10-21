//! crates/kargus-obs/src/evidence/signer.rs
//! Ed25519 DSSE signing and verification with zeroize secret protection (ADR-0005, ADR-0016, ENG-04-B02/03).

use crate::evidence::pae::PaeEncoder;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::fmt::Write;

/// Error types for DSSE signature operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DsseError {
    #[error("ERR_DSSE_INVALID_SIGNATURE: Signature verification failed over PAE")]
    InvalidSignature,

    #[error("ERR_DSSE_KEY_MISMATCH: Key ID does not match expected public key")]
    KeyMismatch,

    #[error("ERR_DSSE_UNENROLLED_SIGNER: Signer key ID '{0}' is not enrolled in trust registry")]
    UnenrolledSigner(String),

    #[error("ERR_DSSE_REVOKED_KEY: Signer key ID '{key_id}' was revoked at {revoked_at_ns} ns: {reason}")]
    RevokedKey {
        key_id: String,
        revoked_at_ns: u64,
        reason: String,
    },

    #[error("ERR_DSSE_EXPIRED_KEY: Signer key ID '{key_id}' expired at {expired_at_ns} ns (current time: {current_time_ns} ns)")]
    ExpiredKey {
        key_id: String,
        expired_at_ns: u64,
        current_time_ns: u64,
    },

    #[error("ERR_DSSE_MALFORMED_PAE: Malformed Pre-Authentication Encoding")]
    MalformedPae,

    #[error("ERR_DSSE_MALFORMED_SIGNATURE_BYTES: Signature length must be exactly 64 bytes")]
    MalformedSignatureBytes,

    #[error("ERR_DSSE_PAYLOAD_TYPE_MISMATCH: Expected payload type '{expected}', got '{actual}'")]
    PayloadTypeMismatch { expected: String, actual: String },

    #[error("ERR_DSSE_NO_SIGNATURES: Envelope contains zero signatures")]
    NoSignatures,
}

/// Status of a cryptographic key in the enrolled signer registry (Phase ENG-04, C03-B04).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyStatus {
    /// Active key: valid for signing and verifying current events.
    Active,
    /// Retiring key: undergoing rotation overlap; valid for verification until `grace_until_ns`.
    Retiring { grace_until_ns: u64 },
    /// Revoked key: immediately invalid for verification regardless of event timestamp.
    Revoked { revoked_at_ns: u64, reason: String },
    /// Expired key: invalid after `expired_at_ns`.
    Expired { expired_at_ns: u64 },
}

/// Entry for an enrolled signer in the trust registry.
#[derive(Debug, Clone)]
pub struct EnrolledKey {
    pub key_id: String,
    pub verifying_key: VerifyingKey,
    pub status: KeyStatus,
}

/// Registry of enrolled signers for independent DSSE verification across Zone boundaries.
/// Enforces key enrollment, rotation overlap grace periods, and fail-closed revocation (C03-B04, INV-E01..E05).
#[derive(Debug, Clone, Default)]
pub struct EnrolledSignerRegistry {
    keys: std::collections::HashMap<String, EnrolledKey>,
}

impl EnrolledSignerRegistry {
    /// Creates a new, empty signer registry.
    pub fn new() -> Self {
        Self {
            keys: std::collections::HashMap::new(),
        }
    }

    /// Computes the canonical KeyID (16 bytes lowercase hex of BLAKE3(verifying_key_bytes)).
    pub fn compute_key_id(verifying_key: &VerifyingKey) -> String {
        let pk_bytes = verifying_key.to_bytes();
        let digest = blake3::hash(&pk_bytes);
        let mut key_id = String::with_capacity(32);
        for b in &digest.as_bytes()[..16] {
            let _ = write!(&mut key_id, "{:02x}", b);
        }
        key_id
    }

    /// Enrolls a verifying key with its initial status and returns its canonical KeyID.
    pub fn enroll(&mut self, verifying_key: VerifyingKey, status: KeyStatus) -> String {
        let key_id = Self::compute_key_id(&verifying_key);
        self.keys.insert(
            key_id.clone(),
            EnrolledKey {
                key_id: key_id.clone(),
                verifying_key,
                status,
            },
        );
        key_id
    }

    /// Looks up an enrolled key by KeyID.
    pub fn get(&self, key_id: &str) -> Option<&EnrolledKey> {
        self.keys.get(key_id)
    }

    /// Number of enrolled keys in the registry.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Returns true if the registry contains no keys.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Updates the status of an enrolled key (e.g. transitioning Active -> Retiring -> Expired, or Revoked).
    pub fn update_status(&mut self, key_id: &str, status: KeyStatus) -> Result<(), DsseError> {
        if let Some(entry) = self.keys.get_mut(key_id) {
            entry.status = status;
            Ok(())
        } else {
            Err(DsseError::UnenrolledSigner(key_id.to_string()))
        }
    }

    /// Verifies an EvidenceObject against the enrolled keys.
    /// Defends against:
    /// - Unenrolled keys (forged keys)
    /// - Revoked keys (compromised keys)
    /// - Expired keys or retiring keys past grace period
    /// - Payload type mismatch (cross-protocol substitution attacks)
    /// - Cryptographic signature tampering over PAE
    pub fn verify_evidence(
        &self,
        evidence: &crate::evidence::EvidenceObject,
        expected_payload_type: &str,
        current_time_ns: u64,
    ) -> Result<&EnrolledKey, DsseError> {
        if evidence.signatures.is_empty() {
            return Err(DsseError::NoSignatures);
        }
        if evidence.payload_type != expected_payload_type {
            return Err(DsseError::PayloadTypeMismatch {
                expected: expected_payload_type.to_string(),
                actual: evidence.payload_type.clone(),
            });
        }
        let sig_entry = &evidence.signatures[0];
        let key_entry = self
            .keys
            .get(&sig_entry.key_id)
            .ok_or_else(|| DsseError::UnenrolledSigner(sig_entry.key_id.clone()))?;

        match &key_entry.status {
            KeyStatus::Active => {}
            KeyStatus::Retiring { grace_until_ns } => {
                if current_time_ns > *grace_until_ns {
                    return Err(DsseError::ExpiredKey {
                        key_id: key_entry.key_id.clone(),
                        expired_at_ns: *grace_until_ns,
                        current_time_ns,
                    });
                }
            }
            KeyStatus::Revoked {
                revoked_at_ns,
                reason,
            } => {
                return Err(DsseError::RevokedKey {
                    key_id: key_entry.key_id.clone(),
                    revoked_at_ns: *revoked_at_ns,
                    reason: reason.clone(),
                });
            }
            KeyStatus::Expired { expired_at_ns } => {
                return Err(DsseError::ExpiredKey {
                    key_id: key_entry.key_id.clone(),
                    expired_at_ns: *expired_at_ns,
                    current_time_ns,
                });
            }
        }

        EvidenceVerifier::verify_dsse(
            &key_entry.verifying_key,
            &evidence.payload_type,
            &evidence.payload,
            &sig_entry.sig,
        )?;

        Ok(key_entry)
    }
}

/// Cryptographic signer for in-toto DSSE envelopes.
/// Note: `ed25519_dalek::SigningKey` automatically scrubs sensitive private key bytes upon drop.
pub struct EvidenceSigner {
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
    key_id: String,
}

impl EvidenceSigner {
    /// Creates a new signer from an Ed25519 signing key.
    pub fn new(signing_key: SigningKey) -> Self {
        let verifying_key = signing_key.verifying_key();
        let pk_bytes = verifying_key.to_bytes();
        let digest = blake3::hash(&pk_bytes);

        // Zero-dependency, single-allocation lowercase hex formatting (eliminates external 'hex' crate)
        let mut key_id = String::with_capacity(32);
        for b in &digest.as_bytes()[..16] {
            let _ = write!(&mut key_id, "{:02x}", b);
        }

        Self {
            signing_key,
            verifying_key,
            key_id,
        }
    }

    /// Creates a signer from raw 32-byte seed/key material (deterministic for tests & production).
    pub fn from_bytes(key_bytes: &[u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(key_bytes);
        Self::new(signing_key)
    }

    /// Returns the public KeyID string.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Accesses the public verifying key.
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying_key
    }

    /// Signs the unambiguous PAE string and returns raw 64-byte Ed25519 signature.
    pub fn sign_pae(&self, pae_bytes: &[u8]) -> Vec<u8> {
        let signature: Signature = self.signing_key.sign(pae_bytes);
        signature.to_bytes().to_vec()
    }
}

/// Cryptographic verifier for in-toto DSSE envelopes.
pub struct EvidenceVerifier;

impl EvidenceVerifier {
    /// Verifies an Ed25519 DSSE signature over PAE(payload_type, payload).
    pub fn verify_dsse(
        verifying_key: &VerifyingKey,
        payload_type: &str,
        payload: &[u8],
        sig_bytes: &[u8],
    ) -> Result<(), DsseError> {
        let mut pae = Vec::new();
        PaeEncoder::encode(payload_type, payload, &mut pae);

        let sig_array: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| DsseError::MalformedSignatureBytes)?;
        let sig = Signature::from_bytes(&sig_array);

        verifying_key
            .verify(&pae, &sig)
            .map_err(|_| DsseError::InvalidSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signer_deterministic_key_id() {
        let key_bytes = [0x55u8; 32];
        let signer1 = EvidenceSigner::from_bytes(&key_bytes);
        let signer2 = EvidenceSigner::from_bytes(&key_bytes);

        assert_eq!(signer1.key_id(), signer2.key_id());
        assert_eq!(signer1.key_id().len(), 32);
    }

    #[test]
    fn test_dsse_sign_and_verify_roundtrip() {
        let key_bytes = [0x42u8; 32];
        let signer = EvidenceSigner::from_bytes(&key_bytes);

        let payload_type = "application/vnd.kargus.observation.v1+proto";
        let payload = b"canonical_payload_bytes_for_testing";

        let mut pae = Vec::new();
        PaeEncoder::encode(payload_type, payload, &mut pae);
        let sig = signer.sign_pae(&pae);

        assert_eq!(sig.len(), 64);

        let res =
            EvidenceVerifier::verify_dsse(signer.verifying_key(), payload_type, payload, &sig);
        assert!(res.is_ok());
    }

    #[test]
    fn test_dsse_rejects_corrupted_signature() {
        let key_bytes = [0x42u8; 32];
        let signer = EvidenceSigner::from_bytes(&key_bytes);

        let payload_type = "application/vnd.kargus.observation.v1+proto";
        let payload = b"canonical_payload_bytes_for_testing";

        let mut pae = Vec::new();
        PaeEncoder::encode(payload_type, payload, &mut pae);
        let mut sig = signer.sign_pae(&pae);
        sig[0] ^= 0xFF; // Flip bit

        let res =
            EvidenceVerifier::verify_dsse(signer.verifying_key(), payload_type, payload, &sig);
        assert_eq!(res, Err(DsseError::InvalidSignature));
    }

    #[test]
    fn test_dsse_rejects_mismatched_payload() {
        let key_bytes = [0x42u8; 32];
        let signer = EvidenceSigner::from_bytes(&key_bytes);

        let payload_type = "application/vnd.kargus.observation.v1+proto";
        let payload = b"canonical_payload_bytes_for_testing";

        let mut pae = Vec::new();
        PaeEncoder::encode(payload_type, payload, &mut pae);
        let sig = signer.sign_pae(&pae);

        let tampered_payload = b"tampered_payload_bytes";
        let res = EvidenceVerifier::verify_dsse(
            signer.verifying_key(),
            payload_type,
            tampered_payload,
            &sig,
        );
        assert_eq!(res, Err(DsseError::InvalidSignature));
    }

    #[test]
    fn test_dsse_rejects_malformed_sig_length() {
        let key_bytes = [0x42u8; 32];
        let signer = EvidenceSigner::from_bytes(&key_bytes);

        let payload_type = "application/vnd.kargus.observation.v1+proto";
        let payload = b"canonical_payload_bytes_for_testing";
        let truncated_sig = [0u8; 32]; // 32 bytes instead of 64

        let res = EvidenceVerifier::verify_dsse(
            signer.verifying_key(),
            payload_type,
            payload,
            &truncated_sig,
        );
        assert_eq!(res, Err(DsseError::MalformedSignatureBytes));
    }
}
