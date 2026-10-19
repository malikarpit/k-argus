//! crates/kargus-obs/src/evidence/pae.rs
//! In-toto DSSE Pre-Authentication Encoding (PAE) implementation (ADR-0004, ADR-0005, ENG-04-B02).
//! Eliminates canonicalization ambiguity and prevents cross-type signature confusion attacks.

pub const DSSE_PAYLOAD_TYPE_PROTO: &str = "application/vnd.kargus.observation.v1+proto";
pub const DSSE_PAYLOAD_TYPE_JSON: &str = "application/vnd.kargus.observation.v1+json";

/// Pre-Authentication Encoder conforming to in-toto DSSE specifications.
pub struct PaeEncoder;

impl PaeEncoder {
    /// Constructs the unambiguous Pre-Authentication Encoding (PAE) byte stream.
    /// PAE = "DSSEv1 " || len(type) || " " || type || " " || len(payload) || " " || payload
    pub fn encode(payload_type: &str, payload: &[u8], out: &mut Vec<u8>) {
        out.clear();
        out.reserve(7 + 10 + payload_type.len() + 10 + payload.len() + 4);

        out.extend_from_slice(b"DSSEv1 ");
        out.extend_from_slice(payload_type.len().to_string().as_bytes());
        out.push(b' ');
        out.extend_from_slice(payload_type.as_bytes());
        out.push(b' ');
        out.extend_from_slice(payload.len().to_string().as_bytes());
        out.push(b' ');
        out.extend_from_slice(payload);
    }

    /// Convenience function returning a newly allocated PAE vector.
    pub fn encode_to_vec(payload_type: &str, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        Self::encode(payload_type, payload, &mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pae_encoding_structure() {
        let payload_type = "application/vnd.in-toto+json";
        let payload = b"{\"statement\": \"test\"}";

        let pae = PaeEncoder::encode_to_vec(payload_type, payload);
        let pae_str = std::str::from_utf8(&pae).expect("valid utf8 prefix");

        let expected_prefix = format!(
            "DSSEv1 {} {} {} ",
            payload_type.len(),
            payload_type,
            payload.len()
        );
        assert!(pae_str.starts_with(&expected_prefix));
        assert!(pae.ends_with(payload));
    }

    #[test]
    fn test_pae_unambiguous_separation() {
        let mut pae1 = Vec::new();
        let mut pae2 = Vec::new();

        PaeEncoder::encode("typeA", b"bodyB", &mut pae1);
        PaeEncoder::encode("typeAB", b"odyB", &mut pae2);

        // Even though concatenation of type + body might be similar, PAE lengths prevent collisions
        assert_ne!(pae1, pae2);
    }
}
