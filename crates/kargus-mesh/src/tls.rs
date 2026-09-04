use std::sync::Arc;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, ServerConfig};
use x509_parser::prelude::*;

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

    /// Extract strictly ONE SPIFFE URI SAN from certificate.
    /// Rejects certificates with 0 or >1 URIs to prevent multi-SAN injection attacks.
    pub fn extract_single_san_uri(cert_der: &[u8]) -> Result<String, rustls::Error> {
        let (_, cert) = parse_x509_certificate(cert_der)
            .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;

        let opt_san = cert
            .subject_alternative_name()
            .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;

        let Some(san_ext) = opt_san else {
            return Err(rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure));
        };

        let mut uris = Vec::new();
        for gn in &san_ext.value.general_names {
            if let GeneralName::URI(uri) = gn {
                uris.push(uri.to_string());
            }
        }

        // Strict SPIFFE Requirement: Exactly ONE URI SAN permitted
        if uris.len() != 1 {
            return Err(rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure));
        }

        Ok(uris.remove(0))
    }

    /// Core cryptographic validation: verifies Root CA signature, temporal validity, and SPIFFE identity.
    pub fn verify_spiffe_certificate(
        &self,
        end_entity: &CertificateDer<'_>,
        now: UnixTime,
    ) -> Result<String, rustls::Error> {
        let (_, cert) = parse_x509_certificate(end_entity.as_ref())
            .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;

        // 1. Check Temporal Validity (INV-E03)
        let now_secs = now.as_secs();
        let not_before = cert.validity.not_before.timestamp();
        let not_after = cert.validity.not_after.timestamp();
        if (now_secs as i64) < not_before || (now_secs as i64) > not_after {
            return Err(rustls::Error::InvalidCertificate(rustls::CertificateError::Expired));
        }

        // 2. Cryptographic CA Signature Verification against Root CA
        let (_, ca_cert) = parse_x509_certificate(&self.ca_cert_der)
            .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;

        cert.verify_signature(Some(ca_cert.public_key()))
            .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature))?;

        // 3. Strict Single-SAN URI Extraction & Whitelist Gate
        let san_uri = Self::extract_single_san_uri(end_entity.as_ref())?;

        let expected_prefix = format!("spiffe://{}/", self.expected_trust_domain);
        if !san_uri.starts_with(&expected_prefix) {
            return Err(rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure));
        }

        if !self.allowed_spiffe_ids.contains(&san_uri) {
            return Err(rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure));
        }

        Ok(san_uri)
    }
}

impl ServerCertVerifier for SpiffeVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.verify_spiffe_certificate(end_entity, now)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 rejected: K-ARGUS mandates TLS 1.3".into()))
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
        _intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.verify_spiffe_certificate(end_entity, now)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 rejected: K-ARGUS mandates TLS 1.3".into()))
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
    if key_bytes.starts_with(b"-----BEGIN") {
        let p = ::pem::parse(key_bytes)
            .map_err(|e| rustls::Error::General(format!("PEM decode error in private key: {}", e)))?;
        Ok(PrivateKeyDer::Pkcs8(p.contents().to_vec().into()))
    } else {
        Ok(PrivateKeyDer::Pkcs8(key_bytes.to_vec().into()))
    }
}

/// Helper to parse X.509 certificate from PEM or DER
pub fn parse_certificate(cert_bytes: &[u8]) -> Result<CertificateDer<'static>, rustls::Error> {
    if cert_bytes.starts_with(b"-----BEGIN") {
        let p = ::pem::parse(cert_bytes)
            .map_err(|e| rustls::Error::General(format!("PEM decode error in cert: {}", e)))?;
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
    let mut config = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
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
    let mut config = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![cert_der], key_der)?;

    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}
