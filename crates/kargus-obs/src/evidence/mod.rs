//! crates/kargus-obs/src/evidence/mod.rs
//! Phase ENG-04: Cryptographic Evidence Pipeline & DSSE Signing Engine.
//! Transforms normalized ObservationEvent (O1) into tamper-evident in-toto DSSE EvidenceObject (O2).
//! Conforms to ADR-0004, ADR-0005, ADR-0016, and INV-E01..INV-E07.

pub mod framing;
pub mod pae;
pub mod replay;
pub mod signer;

pub use framing::{
    verify_socket_peer_uid, DecoderError, FrameDecoder, DEFAULT_MAX_FRAME_SIZE,
    HARD_MAX_FRAME_CEILING,
};
pub use pae::{PaeEncoder, DSSE_PAYLOAD_TYPE_JSON, DSSE_PAYLOAD_TYPE_PROTO};
pub use replay::{PersistentSequenceStore, ShardedReplayCache};
pub use signer::{
    DsseError, EnrolledKey, EnrolledSignerRegistry, EvidenceSigner, EvidenceVerifier, KeyStatus,
};

use prost::Message;
use serde::{Deserialize, Serialize};

/// SignatureEntry conforming to in-toto DSSE specification.
#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignatureEntry {
    #[prost(string, tag = "1")]
    pub key_id: String,

    #[prost(bytes = "vec", tag = "2")]
    #[serde(with = "serde_bytes_base64")]
    pub sig: Vec<u8>,
}

/// In-toto DSSE Evidence Envelope (O2) containing serialized observation bytes.
#[derive(Clone, PartialEq, Message, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceObject {
    #[prost(string, tag = "1")]
    pub payload_type: String,

    #[prost(bytes = "vec", tag = "2")]
    #[serde(with = "serde_bytes_base64")]
    pub payload: Vec<u8>,

    #[prost(message, repeated, tag = "3")]
    pub signatures: Vec<SignatureEntry>,
}

/// Errors that can occur when attempting to admit a signed evidence assertion into authoritative state.
#[derive(Debug, thiserror::Error)]
pub enum AdmitError {
    #[error("Failed to decode observation event payload: {0}")]
    Decode(#[from] prost::DecodeError),
    #[error("Observation failed invariant validation: {0}")]
    Validation(#[from] crate::validator::ValidationError),
}

/// An unadmitted, signed assertion received across a trust boundary (INV-E01, ADR-0020).
///
/// Core Doctrine:
/// Authentication != Trust  &&  Evidence != Authority  &&  Assessment != Execution.
///
/// A cryptographically valid signature over an EvidenceObject proves only that an enrolled
/// sensor produced the claim; it does NOT prove that the claimed state is true or that
/// the event is admitted into Zone 2 authoritative state. The receiving assessor must
/// independently validate observation invariants (e.g. via ObservationValidator / Phi_admit).
#[derive(Debug, Clone, PartialEq)]
pub struct EvidenceAssertion {
    pub envelope: EvidenceObject,
    pub verified_signer_key_id: String,
}

impl EvidenceAssertion {
    /// Validates the assertion against the observation validator, admitting it only
    /// if its internal state obeys all security invariants.
    pub fn admit_observation(
        &self,
        now_ns: u64,
    ) -> Result<crate::normalizer::ObservationEvent, AdmitError> {
        let event = crate::normalizer::ObservationEvent::decode(&self.envelope.payload[..])
            .map_err(AdmitError::Decode)?;
        crate::validator::ObservationValidator::validate(&event, now_ns)
            .map_err(AdmitError::Validation)?;
        Ok(event)
    }
}

impl EvidenceObject {
    /// Wraps payload bytes into a signed in-toto DSSE envelope.
    pub fn create_signed(signer: &EvidenceSigner, payload_type: &str, payload: Vec<u8>) -> Self {
        let mut pae = Vec::new();
        PaeEncoder::encode(payload_type, &payload, &mut pae);
        let sig_bytes = signer.sign_pae(&pae);

        Self {
            payload_type: payload_type.to_string(),
            payload,
            signatures: vec![SignatureEntry {
                key_id: signer.key_id().to_string(),
                sig: sig_bytes,
            }],
        }
    }

    /// Verifies the first signature entry against the provided verifying key.
    pub fn verify_signature(
        &self,
        verifying_key: &ed25519_dalek::VerifyingKey,
    ) -> Result<(), DsseError> {
        if self.signatures.is_empty() {
            return Err(DsseError::InvalidSignature);
        }
        let entry = &self.signatures[0];
        EvidenceVerifier::verify_dsse(verifying_key, &self.payload_type, &self.payload, &entry.sig)
    }

    /// Verifies the signature and asserts that the envelope's payload_type matches the expected schema.
    /// Defends against cross-protocol and cross-type substitution attacks (e.g. invalid_12).
    pub fn verify_signature_with_type(
        &self,
        verifying_key: &ed25519_dalek::VerifyingKey,
        expected_payload_type: &str,
    ) -> Result<(), DsseError> {
        if self.payload_type != expected_payload_type {
            return Err(DsseError::PayloadTypeMismatch {
                expected: expected_payload_type.to_string(),
                actual: self.payload_type.clone(),
            });
        }
        self.verify_signature(verifying_key)
    }

    /// Verifies the envelope against an EnrolledSignerRegistry and converts it into an EvidenceAssertion.
    pub fn verify_against_registry(
        &self,
        registry: &EnrolledSignerRegistry,
        expected_payload_type: &str,
        current_time_ns: u64,
    ) -> Result<EvidenceAssertion, DsseError> {
        let key_entry = registry.verify_evidence(self, expected_payload_type, current_time_ns)?;
        Ok(EvidenceAssertion {
            envelope: self.clone(),
            verified_signer_key_id: key_entry.key_id.clone(),
        })
    }

    /// Serializes the EvidenceObject into 4-byte big-endian length-prefixed bytes for UDS streaming (ADR-0006).
    pub fn serialize_framed(
        &self,
        out: &mut Vec<u8>,
    ) -> Result<(), crate::normalizer::FramingError> {
        let len = self.encoded_len();
        if len > 65536 {
            return Err(crate::normalizer::FramingError::FrameTooLarge(len));
        }
        out.clear();
        out.reserve(len + 4);
        out.extend_from_slice(&(len as u32).to_be_bytes());
        self.encode(out)?;
        Ok(())
    }

    /// Encode into an exclusively borrowed preallocated frame slot. No temporary
    /// materialization, buffer resize or payload allocation (REQ-EVID-003).
    pub fn serialize_framed_into(
        &self,
        out: &mut [u8],
    ) -> Result<usize, crate::normalizer::FramingError> {
        let len = self.encoded_len();
        if len > 65536 || out.len() < len + 4 {
            return Err(crate::normalizer::FramingError::FrameTooLarge(len));
        }
        out[..4].copy_from_slice(&(len as u32).to_be_bytes());
        self.encode(&mut &mut out[4..len + 4])?;
        Ok(len + 4)
    }
}

/// Helper module for base64 serialization of byte fields in serde JSON (in-toto DSSE JSON standard).
/// Pure, zero-dependency implementation avoiding unvetted third-party crates (ADR-0016).
pub mod serde_bytes_base64 {
    use serde::{Deserializer, Serializer};

    const B64_CHARS: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    pub fn encode_b64(input: &[u8]) -> String {
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        let mut i = 0;
        while i < input.len() {
            let b0 = input[i];
            let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
            let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };

            out.push(B64_CHARS[(b0 >> 2) as usize] as char);
            out.push(B64_CHARS[(((b0 & 3) << 4) | (b1 >> 4)) as usize] as char);
            if i + 1 < input.len() {
                out.push(B64_CHARS[(((b1 & 0xf) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if i + 2 < input.len() {
                out.push(B64_CHARS[(b2 & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
            i += 3;
        }
        out
    }

    pub fn decode_b64(input: &str) -> Result<Vec<u8>, String> {
        // DSSE accepts RFC 4648 standard and URL-safe alphabets. Require complete
        // quartets, terminal padding and zero unused bits; no MIME whitespace.
        let bytes = input.as_bytes();
        if !bytes.len().is_multiple_of(4) {
            return Err("invalid base64 length".to_string());
        }
        let padding = if bytes.ends_with(b"==") {
            2
        } else if bytes.ends_with(b"=") {
            1
        } else {
            0
        };
        let data = &bytes[..bytes.len() - padding];
        let value = |b: u8| -> Result<u32, String> {
            match b {
                b'A'..=b'Z' => Ok((b - b'A') as u32),
                b'a'..=b'z' => Ok((b - b'a' + 26) as u32),
                b'0'..=b'9' => Ok((b - b'0' + 52) as u32),
                b'+' | b'-' => Ok(62),
                b'/' | b'_' => Ok(63),
                _ => Err("invalid base64 alphabet or padding".to_string()),
            }
        };
        // Validate the entire string before allocating decoded storage. '=' in
        // data (including middle/extra padding) is rejected by the alphabet check.
        let mut alphabet = 0;
        let mut last = 0;
        for &b in data {
            last = value(b)?;
            alphabet |= match b {
                b'+' | b'/' => 1,
                b'-' | b'_' => 2,
                _ => 0,
            };
        }
        if alphabet == 3 {
            return Err("mixed base64 alphabets".to_string());
        }
        if (padding == 2 && last & 0x0f != 0) || (padding == 1 && last & 0x03 != 0) {
            return Err("nonzero base64 unused bits".to_string());
        }
        // Divide first: even a representable input near usize::MAX cannot
        // overflow this capacity calculation. This is not an ingress size cap.
        let mut out = Vec::with_capacity(bytes.len() / 4 * 3 - padding);
        let mut buf = 0u32;
        let mut bits = 0;
        for &b in data {
            buf = (buf << 6) | value(b)?;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(((buf >> bits) & 0xff) as u8);
            }
        }
        Ok(out)
    }

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&encode_b64(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        use serde::Deserialize;
        let s = String::deserialize(deserializer)?;
        decode_b64(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_and_verify_evidence_object() {
        let signer = EvidenceSigner::from_bytes(&[0x12u8; 32]);
        let payload = b"{\"event\": \"exec_intercepted\"}".to_vec();

        let evidence =
            EvidenceObject::create_signed(&signer, DSSE_PAYLOAD_TYPE_JSON, payload.clone());

        assert_eq!(evidence.payload_type, DSSE_PAYLOAD_TYPE_JSON);
        assert_eq!(evidence.payload, payload);
        assert_eq!(evidence.signatures.len(), 1);
        assert_eq!(evidence.signatures[0].key_id, signer.key_id());

        assert!(evidence.verify_signature(signer.verifying_key()).is_ok());
    }

    #[test]
    fn test_dsse_payload_type_mismatch() {
        let signer = EvidenceSigner::from_bytes(&[0x12u8; 32]);
        let payload = b"{\"event\": \"exec_intercepted\"}".to_vec();
        let evidence = EvidenceObject::create_signed(
            &signer,
            "application/vnd.kargus.capability.v1+json",
            payload,
        );

        let res =
            evidence.verify_signature_with_type(signer.verifying_key(), DSSE_PAYLOAD_TYPE_JSON);
        assert!(matches!(res, Err(DsseError::PayloadTypeMismatch { .. })));
    }

    #[test]
    fn test_dsse_json_serialization_matches_spec() {
        let signer = EvidenceSigner::from_bytes(&[0x33u8; 32]);
        let payload = b"hello world".to_vec();
        let evidence = EvidenceObject::create_signed(&signer, DSSE_PAYLOAD_TYPE_JSON, payload);

        let json_str = serde_json::to_string(&evidence).expect("serialize json");
        assert!(json_str.contains("\"payloadType\":\"application/vnd.kargus.observation.v1+json\""));
        assert!(json_str.contains("\"payload\":\"aGVsbG8gd29ybGQ=\""));
        assert!(json_str.contains("\"keyId\":"));
        assert!(json_str.contains("\"sig\":"));

        let deserialized: EvidenceObject =
            serde_json::from_str(&json_str).expect("deserialize json");
        assert_eq!(deserialized.payload, b"hello world");
        assert!(deserialized
            .verify_signature(signer.verifying_key())
            .is_ok());
    }
}
