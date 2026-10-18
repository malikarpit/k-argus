use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use kargus_mesh::tls::SpiffeVerifier;
use kargus_mesh::types::proto::{EvidenceObject, MeshEvidenceMessage, MeshHeader, SignatureEntry};
use kargus_mesh::types::TrustStatus;
use kargus_mesh::validator::{compute_dsse_pae, ReceiverValidator, ValidationError};
use prost::Message;
use rustls::pki_types::{CertificateDer, UnixTime};
use std::collections::HashMap;

fn generate_test_keys() -> (SigningKey, VerifyingKey) {
    let key_bytes = [42u8; 32];
    let signing_key = SigningKey::from_bytes(&key_bytes);
    let verifying_key = signing_key.verifying_key();
    (signing_key, verifying_key)
}

fn build_signed_mesh_frame(
    sender_id: &str,
    recipient_id: &str,
    dot: u64,
    signing_key: &SigningKey,
    payload: &[u8],
    send_time_ns: u64,
) -> Vec<u8> {
    let payload_type = "application/vnd.kargus.observation.v1+json";
    let formatted_payload = if payload.starts_with(b"{") {
        payload.to_vec()
    } else {
        let to = send_time_ns.saturating_sub(10_000);
        let te = to.saturating_sub(10_000);
        let tv = send_time_ns + 10_000_000_000;
        let s = String::from_utf8_lossy(payload);
        serde_json::json!({
            "event_id": s,
            "event_time_ns": te,
            "observe_time_ns": to,
            "validity_time_ns": tv,
            "data": s,
        })
        .to_string()
        .into_bytes()
    };
    let pae = compute_dsse_pae(payload_type, &formatted_payload);
    let sig = signing_key.sign(&pae);

    let evidence = EvidenceObject {
        payload_type: payload_type.to_string(),
        payload: formatted_payload.clone(),
        signatures: vec![SignatureEntry {
            key_id: sender_id.to_string(),
            sig: sig.to_vec(),
        }],
    };

    let payload_digest = blake3::hash(&formatted_payload).as_bytes().to_vec();

    let msg = MeshEvidenceMessage {
        header: Some(MeshHeader {
            message_id: "550e8400-e29b-41d4-a716-446655440000".to_string(),
            sender_spiffe_id: sender_id.to_string(),
            recipient_spiffe_id: recipient_id.to_string(),
            sequence_dot: dot,
            sender_incarnation: 1,
            send_timestamp_ns: send_time_ns,
        }),
        evidence: Some(evidence),
        payload_digest,
        trace_id: "trace-test-01".to_string(),
    };

    let mut buf = Vec::new();
    msg.encode(&mut buf).unwrap();
    buf
}

#[test]
fn test_req_id_001_authenticated_peer_signed_lie_has_zero_action_authority() {
    let peer_b_id = "spiffe://kargus.mesh/node/node-b";
    let node_a_id = "spiffe://kargus.mesh/node/node-a";
    let (signing_key, verifying_key) = generate_test_keys();

    let mut enrolled_keys = HashMap::new();
    enrolled_keys.insert(peer_b_id.to_string(), verifying_key);

    let validator = ReceiverValidator::new(node_a_id.to_string(), enrolled_keys, 5_000_000_000);

    // Node B signs a false claim asserting that Node A's core systemd daemon was hijacked
    let current_time_ns = 1_700_000_000_000_000_000;
    let false_claim_payload = format!(
        r#"{{"action":"compromise","target":"systemd","evil_score":1.0,"event_time_ns":{},"observe_time_ns":{},"validity_time_ns":{}}}"#,
        current_time_ns - 2_000_000,
        current_time_ns - 1_000_000,
        current_time_ns + 10_000_000_000
    );
    let raw_frame = build_signed_mesh_frame(
        peer_b_id,
        node_a_id,
        1,
        &signing_key,
        false_claim_payload.as_bytes(),
        current_time_ns - 1_000_000,
    );

    // Admit through 8-stage pipeline
    let result = validator.validate_frame(&raw_frame, peer_b_id, current_time_ns);
    assert!(
        result.is_ok(),
        "Valid signature and structure must be admitted as observation"
    );

    let admitted = result.unwrap();
    // REQ-ID-001 Invariant: Admitted evidence is tagged as RemoteObservationOnly and grants ZERO action authority
    assert_eq!(admitted.trust_status, TrustStatus::RemoteObservationOnly);
    assert!(
        !admitted.grants_local_action_authority,
        "Remote evidence must NEVER grant actuation authority!"
    );
}

#[test]
fn test_sender_svid_mismatch_rejected() {
    let peer_b_id = "spiffe://kargus.mesh/node/node-b";
    let node_a_id = "spiffe://kargus.mesh/node/node-a";
    let (signing_key, verifying_key) = generate_test_keys();

    let mut enrolled_keys = HashMap::new();
    enrolled_keys.insert(peer_b_id.to_string(), verifying_key);

    let validator = ReceiverValidator::new(node_a_id.to_string(), enrolled_keys, 5_000_000_000);

    let payload = b"legitimate_event";
    let current_time_ns = 1_700_000_000_000_000_000;
    // Header claims to be from node-b, but TLS session was established with attacker
    let raw_frame = build_signed_mesh_frame(
        peer_b_id,
        node_a_id,
        1,
        &signing_key,
        payload,
        current_time_ns - 1_000_000,
    );

    let session_svid = "spiffe://kargus.mesh/node/rogue-node";
    let result = validator
        .validate_frame(&raw_frame, session_svid, current_time_ns)
        .into_result();
    assert!(matches!(
        result,
        Err(ValidationError::UnauthenticatedPeer(_))
    ));
}

fn ensure_test_certs() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let cert_dir = "/tmp/kargus-certs";
        let manifest_dir = env!("CARGO_MANIFEST_DIR");
        let script_path =
            std::path::Path::new(manifest_dir).join("../../tools/gen_test_spiffe_certs.py");
        let path = std::env::var("PATH").unwrap_or_default();
        let status = std::process::Command::new("python3")
            .env("PATH", format!("/opt/homebrew/bin:{}", path))
            .args([script_path.to_str().unwrap(), "--output-dir", cert_dir])
            .status()
            .expect("Failed to run cert generator");
        assert!(status.success(), "Certificate generator script failed");
    });
}

#[test]
fn test_valid_node_a_svid_signature_and_identity_accepted() {
    ensure_test_certs();
    let cert_dir = "/tmp/kargus-certs";

    let ca_der = std::fs::read(format!("{}/mesh-ca.der", cert_dir)).expect("Read CA DER");
    let node_a_der = std::fs::read(format!("{}/node-a.der", cert_dir)).expect("Read node-a DER");

    let verifier = SpiffeVerifier::new(
        "kargus.mesh",
        vec!["spiffe://kargus.mesh/node/node-a".to_string()],
        ca_der,
    );

    let cert = CertificateDer::from(node_a_der);
    let now = UnixTime::now();

    let res = verifier.verify_spiffe_certificate(&cert, now);
    assert!(
        res.is_ok(),
        "Legitimate node-a certificate signed by Root CA must be accepted: {:?}",
        res.as_ref().err()
    );
    assert_eq!(res.unwrap(), "spiffe://kargus.mesh/node/node-a");
}

#[test]
fn test_rogue_self_signed_certificate_rejected_vulnerability_1() {
    ensure_test_certs();
    let cert_dir = "/tmp/kargus-certs";

    let ca_der = std::fs::read(format!("{}/mesh-ca.der", cert_dir)).expect("Read CA DER");
    let rogue_der =
        std::fs::read(format!("{}/rogue-attacker.der", cert_dir)).expect("Read rogue DER");

    let verifier = SpiffeVerifier::new(
        "kargus.mesh",
        vec!["spiffe://kargus.mesh/node/node-a".to_string()],
        ca_der,
    );

    let cert = CertificateDer::from(rogue_der);
    let now = UnixTime::now();

    let res = verifier.verify_spiffe_certificate(&cert, now);
    assert!(
        res.is_err(),
        "Self-signed rogue cert must fail CA signature verification"
    );
}

#[test]
fn test_multi_san_injection_rejected_vulnerability_2() {
    ensure_test_certs();
    let cert_dir = "/tmp/kargus-certs";

    let ca_der = std::fs::read(format!("{}/mesh-ca.der", cert_dir)).expect("Read CA DER");
    let multi_san_der =
        std::fs::read(format!("{}/multi-san.der", cert_dir)).expect("Read multi-san DER");

    let verifier = SpiffeVerifier::new(
        "kargus.mesh",
        vec![
            "spiffe://kargus.mesh/node/node-a".to_string(),
            "spiffe://kargus.mesh/node/node-b".to_string(),
        ],
        ca_der,
    );

    let cert = CertificateDer::from(multi_san_der);
    let now = UnixTime::now();

    let res = verifier.verify_spiffe_certificate(&cert, now);
    assert!(
        res.is_err(),
        "Certificate with multiple URI SANs must be rejected to prevent injection"
    );
}
