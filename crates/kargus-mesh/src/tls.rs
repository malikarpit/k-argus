use ed25519_dalek::Verifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{ClientConfig, ServerConfig};
use std::sync::Arc;
use x509_parser::prelude::*;

const MAX_CERTIFICATE_INPUT_BYTES: usize = 64 * 1024;
const MAX_PRIVATE_KEY_INPUT_BYTES: usize = 16 * 1024;
const MAX_ALLOWED_SPIFFE_IDS: usize = 4096;

#[derive(Debug, Clone)]
pub struct SpiffeVerifier {
    pub expected_trust_domain: String,
    pub allowed_spiffe_ids: Vec<String>,
    pub ca_cert_der: Vec<u8>,
}

impl SpiffeVerifier {
    pub fn new(trust_domain: &str, allowed_ids: Vec<String>, ca_cert_der: Vec<u8>) -> Self {
        Self {
            expected_trust_domain: trust_domain.to_string(),
            allowed_spiffe_ids: allowed_ids,
            ca_cert_der,
        }
    }

    /// Extract exactly ONE SPIFFE URI SAN from certificate. Other SAN name types
    /// are permitted by the X.509-SVID specification; multiple URI identities are not.
    pub fn extract_single_san_uri(cert_der: &[u8]) -> Result<String, rustls::Error> {
        if cert_der.is_empty() || cert_der.len() > MAX_CERTIFICATE_INPUT_BYTES {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        let (remaining, cert) = parse_x509_certificate(cert_der).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        if !remaining.is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }

        let san_count = cert
            .iter_extensions()
            .filter(|ext| ext.oid == x509_parser::oid_registry::OID_X509_EXT_SUBJECT_ALT_NAME)
            .count();

        // RFC 5280 §4.2.1.6 & SPIFFE Invariant: Exactly ONE SAN extension permitted
        if san_count != 1 {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        if cert.subject.iter_attributes().next().is_none()
            && !cert.iter_extensions().any(|ext| {
                ext.oid == x509_parser::oid_registry::OID_X509_EXT_SUBJECT_ALT_NAME && ext.critical
            })
        {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }

        let mut uris = Vec::new();
        for ext in cert.iter_extensions() {
            if ext.oid == x509_parser::oid_registry::OID_X509_EXT_SUBJECT_ALT_NAME {
                let (_, san) = x509_parser::extensions::SubjectAlternativeName::from_der(ext.value)
                    .map_err(|_| {
                        rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
                    })?;
                for gn in &san.general_names {
                    match gn {
                        GeneralName::URI(uri) => uris.push(uri.to_string()),
                        _ => {}
                    }
                }
            }
        }

        // Strict SPIFFE Requirement: exactly one URI SAN identifies the workload.
        if uris.len() != 1 {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }

        Ok(uris.remove(0))
    }

    /// Core cryptographic validation: verifies Root CA signature, temporal validity, and SPIFFE identity.
    pub fn verify_spiffe_certificate(
        &self,
        end_entity: &CertificateDer<'_>,
        now: UnixTime,
    ) -> Result<String, rustls::Error> {
        if self.allowed_spiffe_ids.len() > MAX_ALLOWED_SPIFFE_IDS {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        let (remaining, cert) = parse_x509_certificate(end_entity.as_ref()).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        if !remaining.is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }

        // 1. Check Temporal Validity (INV-E03)
        let now_secs = i64::try_from(now.as_secs()).map_err(|_| {
            rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            )
        })?;
        let not_before = cert.validity.not_before.timestamp();
        let not_after = cert.validity.not_after.timestamp();
        if now_secs < not_before {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidYet,
            ));
        }
        if now_secs > not_after {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Expired,
            ));
        }

        // 2. Cryptographic CA Signature Verification against Root CA
        if self.ca_cert_der.is_empty() || self.ca_cert_der.len() > MAX_CERTIFICATE_INPUT_BYTES {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        let (ca_remaining, ca_cert) = parse_x509_certificate(&self.ca_cert_der).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        if !ca_remaining.is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }

        // The configured trust anchor must itself be a signing CA. Otherwise a
        // malformed leaf or signing certificate in the trust bundle could be
        // mistaken for a valid authority.
        let ca_constraints = ca_cert
            .basic_constraints()
            .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?
            .ok_or(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))?;
        let ca_key_usage = ca_cert
            .key_usage()
            .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?
            .ok_or(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))?;
        if !ca_constraints.critical
            || !ca_constraints.value.ca
            || !ca_key_usage.critical
            || !ca_key_usage.value.key_cert_sign()
            || ca_key_usage.value.flags & !0x60 != 0
        {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ));
        }
        let ca_public_key = ca_cert.public_key();
        if ca_public_key.algorithm.algorithm.to_string() != "1.3.101.112"
            || ca_public_key.algorithm.parameters.is_some()
            || ca_public_key.subject_public_key.data.as_ref().len() != 32
        {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ));
        }

        // SPIFFE leaf profile: a signing certificate cannot authenticate as a
        // workload. Key usage is critical and restricted to leaf signing; EKU
        // explicitly authorizes both directions of this mTLS transport.
        let leaf_constraints = cert
            .basic_constraints()
            .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?
            .ok_or(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))?;
        let leaf_key_usage = cert
            .key_usage()
            .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?
            .ok_or(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))?;
        let leaf_eku = cert
            .extended_key_usage()
            .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?
            .ok_or(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))?;
        if leaf_constraints.value.ca
            || !leaf_key_usage.critical
            || leaf_key_usage.value.flags != 1
            || !leaf_eku.value.client_auth
            || !leaf_eku.value.server_auth
            || leaf_eku.value.any
            || leaf_eku.value.other.len() != 0
            || leaf_eku.value.code_signing
            || leaf_eku.value.email_protection
            || leaf_eku.value.time_stamping
            || leaf_eku.value.ocsp_signing
        {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }

        let ca_not_before = ca_cert.validity.not_before.timestamp();
        let ca_not_after = ca_cert.validity.not_after.timestamp();
        if now_secs < ca_not_before {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidYet,
            ));
        }
        if now_secs > ca_not_after {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Expired,
            ));
        }

        if cert.issuer != ca_cert.subject {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ));
        }

        // A direct-root Ed25519 profile is the only chain shape implemented
        // here. Reject unsupported algorithms and unknown critical extensions
        // instead of treating this custom check as general RFC 5280 validation.
        let ed25519_oid = "1.3.101.112";
        if cert.signature_algorithm.algorithm.to_string() != ed25519_oid
            || cert.signature_algorithm.parameters.is_some()
            || cert.tbs_certificate.signature.algorithm.to_string() != ed25519_oid
            || cert.tbs_certificate.signature.parameters.is_some()
            || cert.public_key().algorithm.algorithm.to_string() != ed25519_oid
            || cert.public_key().algorithm.parameters.is_some()
            || cert.public_key().subject_public_key.data.as_ref().len() != 32
            || cert.iter_extensions().any(|ext| {
                ext.critical
                    && !matches!(
                        ext.oid.to_string().as_str(),
                        "2.5.29.15" | "2.5.29.17" | "2.5.29.19" | "2.5.29.37"
                    )
            })
            || ca_cert.iter_extensions().any(|ext| {
                ext.critical && !matches!(ext.oid.to_string().as_str(), "2.5.29.15" | "2.5.29.19")
            })
        {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }

        let san_ext = cert
            .iter_extensions()
            .find(|ext| ext.oid == x509_parser::oid_registry::OID_X509_EXT_SUBJECT_ALT_NAME)
            .ok_or(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))?;
        if cert.subject.iter_attributes().next().is_none() && !san_ext.critical {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }

        // Explicit Ed25519 signature check via ed25519_dalek (OID 1.3.101.112)
        let ca_pub_bytes: [u8; 32] = ca_public_key
            .subject_public_key
            .data
            .as_ref()
            .try_into()
            .map_err(|_| {
                rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
            })?;
        let ca_vk = ed25519_dalek::VerifyingKey::from_bytes(&ca_pub_bytes).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;

        let sig_bytes: [u8; 64] = cert.signature_value.data.as_ref().try_into().map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature)
        })?;
        let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);

        ca_vk
            .verify(cert.tbs_certificate.as_ref(), &sig)
            .map_err(|_| {
                rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature)
            })?;

        // 3. Strict Single-SAN URI Extraction & Whitelist Gate
        let san_uri = Self::extract_single_san_uri(end_entity.as_ref())?;

        let expected_prefix = format!("spiffe://{}/", self.expected_trust_domain);
        let parsed_id = kargus_auth::SpiffeId::parse(&san_uri).map_err(|_| {
            rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            )
        })?;
        if parsed_id.trust_domain != self.expected_trust_domain
            || parsed_id.to_uri() != san_uri
            || !san_uri.starts_with(&expected_prefix)
        {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }

        if !self.allowed_spiffe_ids.contains(&san_uri) {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }

        Ok(san_uri)
    }
}

impl ServerCertVerifier for SpiffeVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if !intermediates.is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ));
        }
        self.verify_spiffe_certificate(end_entity, now)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General(
            "TLS 1.2 rejected: K-ARGUS mandates TLS 1.3".into(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![rustls::SignatureScheme::ED25519]
    }
}

impl ClientCertVerifier for SpiffeVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if !intermediates.is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ));
        }
        self.verify_spiffe_certificate(end_entity, now)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General(
            "TLS 1.2 rejected: K-ARGUS mandates TLS 1.3".into(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![rustls::SignatureScheme::ED25519]
    }
}

/// PeerSession: Type-safe session binding preventing SVID forging across connection streams
pub struct PeerSession<T> {
    pub authenticated_spiffe_id: String,
    pub peer_addr: std::net::SocketAddr,
    pub stream: tokio_rustls::server::TlsStream<T>,
}

/// Helper to parse PKCS#8 Ed25519 private key from PEM or DER
pub fn parse_private_key(key_bytes: &[u8]) -> Result<PrivateKeyDer<'static>, rustls::Error> {
    if key_bytes.is_empty() || key_bytes.len() > MAX_PRIVATE_KEY_INPUT_BYTES {
        return Err(rustls::Error::General(
            "private key input exceeds the configured size limit".into(),
        ));
    }
    if key_bytes.starts_with(b"-----BEGIN") {
        let p = ::pem::parse(key_bytes).map_err(|e| {
            rustls::Error::General(format!("PEM decode error in private key: {}", e))
        })?;
        if p.tag() != "PRIVATE KEY" {
            return Err(rustls::Error::General(
                "only PKCS#8 PRIVATE KEY PEM is supported".into(),
            ));
        }
        Ok(PrivateKeyDer::Pkcs8(p.contents().to_vec().into()))
    } else {
        Ok(PrivateKeyDer::Pkcs8(key_bytes.to_vec().into()))
    }
}

/// Helper to parse X.509 certificate from PEM or DER
pub fn parse_certificate(cert_bytes: &[u8]) -> Result<CertificateDer<'static>, rustls::Error> {
    if cert_bytes.is_empty() || cert_bytes.len() > MAX_CERTIFICATE_INPUT_BYTES {
        return Err(rustls::Error::General(
            "certificate input exceeds the configured size limit".into(),
        ));
    }
    if cert_bytes.starts_with(b"-----BEGIN") {
        let p = ::pem::parse(cert_bytes)
            .map_err(|e| rustls::Error::General(format!("PEM decode error in cert: {}", e)))?;
        if p.tag() != "CERTIFICATE" {
            return Err(rustls::Error::General(
                "only one CERTIFICATE PEM block is supported".into(),
            ));
        }
        Ok(CertificateDer::from(p.contents().to_vec()))
    } else {
        Ok(CertificateDer::from(cert_bytes.to_vec()))
    }
}

/// Builds hardened TLS 1.3 ServerConfig with client authentication
pub fn create_server_config(
    cert_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
    verifier: Arc<SpiffeVerifier>,
) -> Result<ServerConfig, rustls::Error> {
    let mut config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![cert_der], key_der)?;

    // Disable TLS session resumption to enforce strict certificate re-evaluation per connection
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(config)
}

/// Builds hardened TLS 1.3 ClientConfig with mutual certificate presentation
pub fn create_client_config(
    cert_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
    verifier: Arc<SpiffeVerifier>,
) -> Result<ClientConfig, rustls::Error> {
    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(vec![cert_der], key_der)?;

    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}
