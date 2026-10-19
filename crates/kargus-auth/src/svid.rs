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
use x509_parser::prelude::FromDer;

const MAX_SPIFFE_ID_BYTES: usize = 2048;
const MAX_TRUST_DOMAIN_BYTES: usize = 253;
const MAX_SVID_CERT_DER_BYTES: usize = 64 * 1024;
const MAX_TRUST_ROOTS: usize = 32;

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
        if uri.len() > MAX_SPIFFE_ID_BYTES || !uri.starts_with(prefix) {
            return Err(SvidValidationError::InvalidSpiffeUri(uri.to_string()));
        }
        let remainder = &uri[prefix.len()..];
        if remainder
            .chars()
            .any(|character| matches!(character, '?' | '#' | '%'))
        {
            return Err(SvidValidationError::InvalidSpiffeUri(uri.to_string()));
        }
        let parts: Vec<&str> = remainder.splitn(2, '/').collect();
        if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
            return Err(SvidValidationError::InvalidSpiffeUri(uri.to_string()));
        }
        if parts[0].len() > MAX_TRUST_DOMAIN_BYTES
            || parts[0].split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
        {
            return Err(SvidValidationError::InvalidSpiffeUri(uri.to_string()));
        }
        if parts[1].split('/').any(|segment| {
            segment.is_empty()
                || segment == "."
                || segment == ".."
                || !segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&b))
        }) {
            return Err(SvidValidationError::InvalidSpiffeUri(uri.to_string()));
        }
        let trust_domain = parts[0].to_string();
        let path = format!("/{}", parts[1]);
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

fn verify_ca_signature(
    ca_cert: &x509_parser::certificate::X509Certificate,
    child_cert: &x509_parser::certificate::X509Certificate,
    now_unix: u64,
) -> bool {
    let ca_is_signer = ca_cert
        .basic_constraints()
        .map(|constraints| {
            constraints
                .map(|value| value.critical && value.value.ca)
                .unwrap_or(false)
        })
        .unwrap_or(false);
    let ca_can_sign = ca_cert
        .key_usage()
        .map(|usage| {
            usage
                .map(|value| {
                    value.critical && value.value.key_cert_sign() && value.value.flags & !0x60 == 0
                })
                .unwrap_or(false)
        })
        .unwrap_or(false);
    if !ca_is_signer || !ca_can_sign {
        return false;
    }
    let ca_key = ca_cert.public_key();
    if ca_key.algorithm.algorithm.to_string() != "1.3.101.112"
        || ca_key.algorithm.parameters.is_some()
        || ca_key.subject_public_key.data.as_ref().len() != 32
        || child_cert.signature_algorithm.algorithm.to_string() != "1.3.101.112"
        || child_cert.signature_algorithm.parameters.is_some()
        || child_cert.tbs_certificate.signature.algorithm.to_string() != "1.3.101.112"
        || child_cert.tbs_certificate.signature.parameters.is_some()
    {
        return false;
    }
    let ca_not_before = match u64::try_from(ca_cert.validity.not_before.timestamp()) {
        Ok(value) => value,
        Err(_) => return false,
    };
    let ca_not_after = match u64::try_from(ca_cert.validity.not_after.timestamp()) {
        Ok(value) => value,
        Err(_) => return false,
    };
    if now_unix < ca_not_before || now_unix > ca_not_after {
        return false;
    }
    if child_cert.issuer != ca_cert.subject {
        return false;
    }
    let ca_pub_bytes: &[u8] = ca_key.subject_public_key.data.as_ref();
    let Ok(ca_pub_32) = <[u8; 32]>::try_from(ca_pub_bytes) else {
        return false;
    };
    let Ok(ca_vk) = ed25519_dalek::VerifyingKey::from_bytes(&ca_pub_32) else {
        return false;
    };
    let Ok(sig_64) = <[u8; 64]>::try_from(child_cert.signature_value.data.as_ref()) else {
        return false;
    };
    let signature = ed25519_dalek::Signature::from_bytes(&sig_64);
    ed25519_dalek::Verifier::verify(&ca_vk, child_cert.tbs_certificate.as_ref(), &signature).is_ok()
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
        let canonical_id = SpiffeId::parse(&svid.spiffe_id.to_uri())?;
        if canonical_id != svid.spiffe_id {
            return Err(SvidValidationError::InvalidSpiffeUri(
                svid.spiffe_id.to_uri(),
            ));
        }

        // 2. Validate temporal validity window
        if !svid.is_temporally_valid(now_unix) {
            return Err(SvidValidationError::ValidityWindowExpired {
                now: now_unix,
                not_before: svid.not_before_unix,
                not_after: svid.not_after_unix,
            });
        }

        if svid.raw_der_chain.len() != 1
            || svid
                .raw_der_chain
                .iter()
                .any(|c| c.is_empty() || c.len() > MAX_SVID_CERT_DER_BYTES)
        {
            return Err(SvidValidationError::ChainVerificationFailed(
                "only a single bounded leaf certificate directly signed by an enrolled root is supported".into(),
            ));
        }

        // 3. Verify trust domain has an enrolled root bundle
        let mut matching_bundles = self
            .trusted_bundles
            .iter()
            .filter(|b| b.trust_domain == expected_trust_domain);
        let bundle = matching_bundles.next().ok_or_else(|| {
            SvidValidationError::ChainVerificationFailed(format!(
                "No root trust bundle found for domain: {}",
                expected_trust_domain
            ))
        })?;
        if matching_bundles.next().is_some()
            || bundle.root_certificates_der.is_empty()
            || bundle.root_certificates_der.len() > MAX_TRUST_ROOTS
            || bundle
                .root_certificates_der
                .iter()
                .any(|root| root.is_empty() || root.len() > MAX_SVID_CERT_DER_BYTES)
        {
            return Err(SvidValidationError::ChainVerificationFailed(
                "Trust bundle is ambiguous, empty, or exceeds certificate limits".into(),
            ));
        }

        // 4. Parse all certificates in chain with x509-parser
        let mut parsed_chain = Vec::with_capacity(svid.raw_der_chain.len());
        for (idx, cert_der) in svid.raw_der_chain.iter().enumerate() {
            let (remainder, cert) = x509_parser::parse_x509_certificate(cert_der).map_err(|e| {
                SvidValidationError::ChainVerificationFailed(format!(
                    "Invalid certificate DER at index {idx}: {e}"
                ))
            })?;
            if !remainder.is_empty() {
                return Err(SvidValidationError::ChainVerificationFailed(format!(
                    "Certificate at index {idx} contains trailing bytes after DER encoding"
                )));
            }
            parsed_chain.push(cert);
        }
        let leaf_cert = &parsed_chain[0];

        // Public metadata must not become a second, unauthenticated source of
        // certificate identity or key material. Bind each exposed field back
        // to the parsed DER certificate before returning success.
        let cert_not_before =
            u64::try_from(leaf_cert.validity.not_before.timestamp()).map_err(|_| {
                SvidValidationError::ChainVerificationFailed(
                    "Leaf validity predates Unix epoch".into(),
                )
            })?;
        let cert_not_after =
            u64::try_from(leaf_cert.validity.not_after.timestamp()).map_err(|_| {
                SvidValidationError::ChainVerificationFailed(
                    "Leaf validity predates Unix epoch".into(),
                )
            })?;
        let leaf_public_key = leaf_cert.public_key();
        let public_key_bytes: &[u8] = leaf_public_key.subject_public_key.data.as_ref();
        if svid.not_before_unix != cert_not_before
            || svid.not_after_unix != cert_not_after
            || svid.serial_number.as_slice() != leaf_cert.raw_serial()
            || leaf_public_key.algorithm.algorithm.to_string() != "1.3.101.112"
            || leaf_public_key.algorithm.parameters.is_some()
            || public_key_bytes != svid.public_key_bytes
        {
            return Err(SvidValidationError::ChainVerificationFailed(
                "SVID metadata does not match its leaf certificate DER".into(),
            ));
        }

        // 5. Verify leaf certificate SAN matches SPIFFE ID (RFC 5280 §4.2.1.6 & SPIFFE Invariant)
        let san_extensions: Vec<_> = leaf_cert
            .iter_extensions()
            .filter(|ext| ext.oid == x509_parser::oid_registry::OID_X509_EXT_SUBJECT_ALT_NAME)
            .collect();
        if san_extensions.len() != 1 {
            return Err(SvidValidationError::ChainVerificationFailed(
                "Leaf certificate must contain exactly one SAN extension".into(),
            ));
        }
        let san_extension = san_extensions[0];
        if leaf_cert.subject.iter_attributes().next().is_none() && !san_extension.critical {
            return Err(SvidValidationError::ChainVerificationFailed(
                "SAN must be critical when the X.509 subject is empty".into(),
            ));
        }

        if leaf_cert.iter_extensions().any(|ext| {
            ext.critical
                && !matches!(
                    ext.oid.to_string().as_str(),
                    "2.5.29.15" | "2.5.29.17" | "2.5.29.19" | "2.5.29.37"
                )
        }) {
            return Err(SvidValidationError::ChainVerificationFailed(
                "Leaf certificate contains an unsupported critical extension".into(),
            ));
        }

        let (_, san) =
            x509_parser::extensions::SubjectAlternativeName::from_der(san_extension.value)
                .map_err(|e| {
                    SvidValidationError::ChainVerificationFailed(format!(
                        "Invalid SAN extension: {e}"
                    ))
                })?;

        let mut uris = Vec::new();
        for gn in &san.general_names {
            match gn {
                x509_parser::extensions::GeneralName::URI(uri) => uris.push(uri.to_string()),
                x509_parser::extensions::GeneralName::DNSName(_) => {
                    return Err(SvidValidationError::ChainVerificationFailed(
                        "DNS SAN is strictly forbidden in RFC 5280 SPIFFE X.509-SVID".into(),
                    ));
                }
                x509_parser::extensions::GeneralName::IPAddress(_) => {
                    return Err(SvidValidationError::ChainVerificationFailed(
                        "IP SAN is strictly forbidden in RFC 5280 SPIFFE X.509-SVID".into(),
                    ));
                }
                _ => {
                    return Err(SvidValidationError::ChainVerificationFailed(
                        "Non-URI SAN form is strictly forbidden in RFC 5280 SPIFFE X.509-SVID"
                            .into(),
                    ));
                }
            }
        }

        if uris.len() != 1 {
            return Err(SvidValidationError::ChainVerificationFailed(
                "Leaf certificate must have exactly one URI SAN".into(),
            ));
        }

        if uris[0] != svid.spiffe_id.to_uri() {
            return Err(SvidValidationError::ChainVerificationFailed(format!(
                "Leaf certificate SAN URI '{}' does not match declared SPIFFE ID '{}'",
                uris[0],
                svid.spiffe_id.to_uri()
            )));
        }

        let leaf_constraints = leaf_cert
            .basic_constraints()
            .map_err(|e| {
                SvidValidationError::ChainVerificationFailed(format!(
                    "Invalid leaf basic constraints: {e}"
                ))
            })?
            .ok_or_else(|| {
                SvidValidationError::ChainVerificationFailed(
                    "Leaf certificate is missing basic constraints".into(),
                )
            })?;
        if leaf_constraints.value.ca {
            return Err(SvidValidationError::ChainVerificationFailed(
                "A signing CA certificate cannot authenticate as a leaf SVID".into(),
            ));
        }
        let leaf_key_usage = leaf_cert
            .key_usage()
            .map_err(|e| {
                SvidValidationError::ChainVerificationFailed(format!("Invalid leaf key usage: {e}"))
            })?
            .ok_or_else(|| {
                SvidValidationError::ChainVerificationFailed(
                    "Leaf certificate is missing key usage".into(),
                )
            })?;
        if !leaf_key_usage.critical || leaf_key_usage.value.flags != 1 {
            return Err(SvidValidationError::ChainVerificationFailed(
                "Leaf key usage must be critical digitalSignature and must not grant CA signing"
                    .into(),
            ));
        }
        let leaf_eku = leaf_cert
            .extended_key_usage()
            .map_err(|e| {
                SvidValidationError::ChainVerificationFailed(format!(
                    "Invalid leaf extended key usage: {e}"
                ))
            })?
            .ok_or_else(|| {
                SvidValidationError::ChainVerificationFailed(
                    "Leaf certificate is missing extended key usage".into(),
                )
            })?;
        if !leaf_eku.value.client_auth
            || !leaf_eku.value.server_auth
            || leaf_eku.value.any
            || !leaf_eku.value.other.is_empty()
            || leaf_eku.value.code_signing
            || leaf_eku.value.email_protection
            || leaf_eku.value.time_stamping
            || leaf_eku.value.ocsp_signing
        {
            return Err(SvidValidationError::ChainVerificationFailed(
                "mTLS SVID must be authorized for both clientAuth and serverAuth".into(),
            ));
        }

        // 6. Verify leaf certificate temporal validity from cert body
        if now_unix < cert_not_before || now_unix > cert_not_after {
            return Err(SvidValidationError::ValidityWindowExpired {
                now: now_unix,
                not_before: cert_not_before,
                not_after: cert_not_after,
            });
        }

        // 7. Verify the leaf directly against an enrolled trust anchor. Do not
        // hand-roll partial RFC 5280 path building: intermediate constraints,
        // name constraints, policy processing, and revocation need a standard
        // path-validation backend before multi-tier chains can be admitted.
        let top_cert = leaf_cert;
        let mut chain_verified = false;
        for root_der in &bundle.root_certificates_der {
            if let Ok((root_remainder, ca_cert)) = x509_parser::parse_x509_certificate(root_der) {
                if !root_remainder.is_empty()
                    || ca_cert.iter_extensions().any(|ext| {
                        ext.critical
                            && !matches!(ext.oid.to_string().as_str(), "2.5.29.15" | "2.5.29.19")
                    })
                {
                    continue;
                }
                if verify_ca_signature(&ca_cert, top_cert, now_unix) {
                    chain_verified = true;
                    break;
                }
            }
        }

        if !chain_verified {
            return Err(SvidValidationError::ChainVerificationFailed(
                "Certificate signature path verification failed against trust bundle".into(),
            ));
        }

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

        // Until RFC 5280 path validation is wired, metadata-only SVIDs are
        // deliberately rejected rather than authenticated.
        let err = validator
            .validate_svid(&svid, "kargus.mesh.internal", 1500)
            .unwrap_err();
        assert!(matches!(
            err,
            SvidValidationError::ChainVerificationFailed(_)
        ));

        // Domain mismatch
        let err = validator
            .validate_svid(&svid, "foreign.domain", 1500)
            .unwrap_err();
        assert!(matches!(
            err,
            SvidValidationError::TrustDomainMismatch { .. }
        ));

        // Expired case
        let err = validator
            .validate_svid(&svid, "kargus.mesh.internal", 2500)
            .unwrap_err();
        assert!(matches!(
            err,
            SvidValidationError::ValidityWindowExpired { .. }
        ));
    }
}
