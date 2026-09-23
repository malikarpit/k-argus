//! # svid.rs
//! SPIFFE X.509-SVID Workload Identity and Certificate Provenance Skeleton.
//! Conforms to SPIFFE Standard, ADR-0005, ADR-0016, and ENG-12 Roadmap.
//!
//! NOTE: This module defines the target cryptographic provenance structures for
//! SPIFFE/SPIRE-grade X.509 SVID validation. In MVP-0 through MVP-2, bare Ed25519
//! public keys with custom lifecycle management are utilized (see `rotation.rs`).
//! Full X.509 chain evaluation and workload attestor integration are scheduled
//! for ENG-12.

use serde::{Deserialize, Serialize};

/// Cryptographically bound SPIFFE Workload Identifier (RFC 3986 URI format)
/// Example: "spiffe://kargus.mesh.internal/workload/zone3/pep-01"
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SpiffeId {
    pub trust_domain: String,
    pub path: String,
}

impl SpiffeId {
    pub fn new(trust_domain: impl Into<String>, path: impl Into<String>) -> Self {
        let mut path_str = path.into();
        if !path_str.starts_with('/') {
            path_str = format!("/{}", path_str);
        }
        Self {
            trust_domain: trust_domain.into(),
            path: path_str,
        }
    }

    pub fn parse(uri: &str) -> Result<Self, SvidValidationError> {
        let prefix = "spiffe://";
        if !uri.starts_with(prefix) {
            return Err(SvidValidationError::InvalidSpiffeUri(uri.to_string()));
        }
        let remainder = &uri[prefix.len()..];
        let parts: Vec<&str> = remainder.splitn(2, '/').collect();
        if parts.is_empty() || parts[0].is_empty() {
            return Err(SvidValidationError::InvalidSpiffeUri(uri.to_string()));
        }
        let trust_domain = parts[0].to_string();
        let path = if parts.len() > 1 {
            format!("/{}", parts[1])
        } else {
            "/".to_string()
        };
        Ok(Self { trust_domain, path })
    }

    pub fn to_uri(&self) -> String {
        format!("spiffe://{}{}", self.trust_domain, self.path)
    }
}

/// SPIFFE X.509 Workload Identity Document (X509-SVID)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct X509Svid {
    /// Workload Identity encoded in Subject Alternative Name (SAN)
    pub spiffe_id: SpiffeId,
    /// DER-encoded X.509 certificate chain (leaf certificate is first)
    pub raw_der_chain: Vec<Vec<u8>>,
    /// NotBefore timestamp (Unix epoch seconds)
    pub not_before_unix: u64,
    /// NotAfter timestamp (Unix epoch seconds)
    pub not_after_unix: u64,
    /// Certificate serial number bytes
    pub serial_number: Vec<u8>,
    /// Leaf Ed25519 public key bytes (32 bytes)
    pub public_key_bytes: [u8; 32],
}

impl X509Svid {
    /// Validates temporal validity against the supplied clock
    pub fn is_temporally_valid(&self, now_unix: u64) -> bool {
        now_unix >= self.not_before_unix && now_unix <= self.not_after_unix
    }

    /// Verifies that the SVID belongs to the expected trust domain
    pub fn matches_trust_domain(&self, expected_domain: &str) -> bool {
        self.spiffe_id.trust_domain == expected_domain
    }
}

/// Trust Bundle containing root certificates for trusted domains
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustBundle {
    pub trust_domain: String,
    pub root_certificates_der: Vec<Vec<u8>>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SvidValidationError {
    #[error("Invalid SPIFFE URI format: {0}")]
    InvalidSpiffeUri(String),
    #[error("SVID expired or not yet valid (now: {now}, valid: [{not_before}, {not_after}])")]
    ValidityWindowExpired {
        now: u64,
        not_before: u64,
        not_after: u64,
    },
    #[error("Trust domain mismatch: expected {expected}, found {found}")]
    TrustDomainMismatch { expected: String, found: String },
    #[error("Certificate chain verification failed: {0}")]
    ChainVerificationFailed(String),
}

/// SVID verification engine for validating workload identities
pub struct SvidValidator {
    trusted_bundles: Vec<TrustBundle>,
}

impl SvidValidator {
    pub fn new(trusted_bundles: Vec<TrustBundle>) -> Self {
        Self { trusted_bundles }
    }

    /// Primary admission check for an X509-SVID
    pub fn validate_svid(
        &self,
        svid: &X509Svid,
        expected_trust_domain: &str,
        now_unix: u64,
    ) -> Result<(), SvidValidationError> {
        // 1. Validate trust domain matches expected domain
        if !svid.matches_trust_domain(expected_trust_domain) {
            return Err(SvidValidationError::TrustDomainMismatch {
                expected: expected_trust_domain.to_string(),
                found: svid.spiffe_id.trust_domain.clone(),
            });
        }

        // 2. Validate temporal validity window
        if !svid.is_temporally_valid(now_unix) {
            return Err(SvidValidationError::ValidityWindowExpired {
                now: now_unix,
                not_before: svid.not_before_unix,
                not_after: svid.not_after_unix,
            });
        }

        // 3. Verify trust domain has an enrolled root bundle
        let has_bundle = self
            .trusted_bundles
            .iter()
            .any(|b| b.trust_domain == expected_trust_domain);
        if !has_bundle {
            return Err(SvidValidationError::ChainVerificationFailed(format!(
                "No root trust bundle found for domain: {}",
                expected_trust_domain
            )));
        }

        // TODO(ENG-12): Implement cryptographic X.509 certificate path validation
        // (leaf -> intermediate -> root CA) once webpki / rcgen or openssl provider is wired.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_spiffe_id_parsing_and_formatting() {
        let uri = "spiffe://kargus.mesh.internal/workload/pep-01";
        let parsed = SpiffeId::parse(uri).expect("Should parse valid SPIFFE ID");
        assert_eq!(parsed.trust_domain, "kargus.mesh.internal");
        assert_eq!(parsed.path, "/workload/pep-01");
        assert_eq!(parsed.to_uri(), uri);

        let invalid_uri = "https://kargus.mesh.internal/workload/pep-01";
        assert!(SpiffeId::parse(invalid_uri).is_err());
    }

    #[test]
    fn test_svid_validity_window_and_trust_domain() {
        let svid = X509Svid {
            spiffe_id: SpiffeId::new("kargus.mesh.internal", "node/01"),
            raw_der_chain: vec![vec![0x30, 0x82, 0x01]],
            not_before_unix: 1000,
            not_after_unix: 2000,
            serial_number: vec![1, 2, 3, 4],
            public_key_bytes: [0x5au8; 32],
        };

        // Before validity window
        assert!(!svid.is_temporally_valid(999));
        // Inside validity window
        assert!(svid.is_temporally_valid(1000));
        assert!(svid.is_temporally_valid(1500));
        assert!(svid.is_temporally_valid(2000));
        // After validity window
        assert!(!svid.is_temporally_valid(2001));

        // Trust domain checks
        assert!(svid.matches_trust_domain("kargus.mesh.internal"));
        assert!(!svid.matches_trust_domain("other.domain"));
    }

    #[test]
    fn test_svid_validator_admission() {
        let bundle = TrustBundle {
            trust_domain: "kargus.mesh.internal".to_string(),
            root_certificates_der: vec![vec![0x30, 0x82]],
        };
        let validator = SvidValidator::new(vec![bundle]);

        let svid = X509Svid {
            spiffe_id: SpiffeId::new("kargus.mesh.internal", "auth/01"),
            raw_der_chain: vec![vec![0x30, 0x82]],
            not_before_unix: 1000,
            not_after_unix: 2000,
            serial_number: vec![1],
            public_key_bytes: [0x7bu8; 32],
        };

        // Valid case
        assert!(validator.validate_svid(&svid, "kargus.mesh.internal", 1500).is_ok());

        // Domain mismatch
        let err = validator.validate_svid(&svid, "foreign.domain", 1500).unwrap_err();
        assert!(matches!(err, SvidValidationError::TrustDomainMismatch { .. }));

        // Expired case
        let err = validator.validate_svid(&svid, "kargus.mesh.internal", 2500).unwrap_err();
        assert!(matches!(err, SvidValidationError::ValidityWindowExpired { .. }));
    }
}
