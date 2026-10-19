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

    #[error("ERR_DSSE_MALFORMED_PAE: Malformed Pre-Authentication Encoding")]
    MalformedPae,

    #[error("ERR_DSSE_MALFORMED_SIGNATURE_BYTES: Signature length must be exactly 64 bytes")]
    MalformedSignatureBytes,

    #[error("ERR_DSSE_PAYLOAD_TYPE_MISMATCH: Expected payload type '{expected}', got '{actual}'")]
    PayloadTypeMismatch { expected: String, actual: String },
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
