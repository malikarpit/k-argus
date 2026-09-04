use std::collections::HashMap;
use bytes::{BufMut, BytesMut};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use prost::Message;
use tokio_util::codec::Decoder;
use kargus_mesh::codec::{CodecError, MeshLengthPrefixedCodec, MAX_FRAME_SIZE};
use kargus_mesh::types::proto::{EvidenceObject, MeshEvidenceMessage, MeshHeader, SignatureEntry};
use kargus_mesh::validator::{compute_dsse_pae, ReceiverValidator, ValidationError};

fn test_keys() -> (SigningKey, VerifyingKey) {
    let key_bytes = [77u8; 32];
    let signing_key = SigningKey::from_bytes(&key_bytes);
    let verifying_key = signing_key.verifying_key();
    (signing_key, verifying_key)
}

fn make_valid_frame(
    sender_id: &str,
    recipient_id: &str,
    msg_id: &str,
    dot: u64,
    signing_key: &SigningKey,
    payload: &[u8],
    send_time_ns: u64,
) -> Vec<u8> {
    let payload_type = "application/vnd.kargus.observation.v1+json";
    let pae = compute_dsse_pae(payload_type, payload);
    let sig = signing_key.sign(&pae);

    let evidence = EvidenceObject {
        payload_type: payload_type.to_string(),
        payload: payload.to_vec(),
        signatures: vec![SignatureEntry {
            key_id: "test-key-01".to_string(),
            sig: sig.to_vec(),
        }],
    };

    let payload_digest = blake3::hash(payload).as_bytes().to_vec();

    let msg = MeshEvidenceMessage {
        header: Some(MeshHeader {
            message_id: msg_id.to_string(),
            sender_spiffe_id: sender_id.to_string(),
            recipient_spiffe_id: recipient_id.to_string(),
            sequence_dot: dot,
            sender_incarnation: 1,
            send_timestamp_ns: send_time_ns,
        }),
        evidence: Some(evidence),
        payload_digest,
        trace_id: "trace-failure-matrix".to_string(),
    };

    let mut buf = Vec::new();
    msg.encode(&mut buf).unwrap();
    buf
}

fn setup_validator(node_id: &str, peer_id: &str, peer_vk: VerifyingKey) -> ReceiverValidator {
    let mut map = HashMap::new();
    map.insert(peer_id.to_string(), peer_vk);
    ReceiverValidator::new(node_id.to_string(), map, 5_000_000_000)
}

// ====================================================================
// CAT-02: Malformed Wire Tests
// ====================================================================

#[test]
fn test_cat02_frame_ceiling_rejection_inv_e07() {
    let mut codec = MeshLengthPrefixedCodec;
    let mut buf = BytesMut::new();
    buf.put_u32((MAX_FRAME_SIZE + 1) as u32);
    buf.put_bytes(0xaa, 100);

    let res = codec.decode(&mut buf);
    assert_eq!(res, Err(CodecError::FrameExceedsCeiling(MAX_FRAME_SIZE + 1)));
}

#[test]
fn test_cat02_malformed_protobuf_bytes_rejected() {
    let (_, vk) = test_keys();
    let validator = setup_validator("spiffe://kargus.mesh/node/node-a", "spiffe://kargus.mesh/node/node-b", vk);

    let garbage = vec![0xff, 0xff, 0x00, 0x12, 0x34];
    let res = validator.validate_frame(&garbage, "spiffe://kargus.mesh/node/node-b", 1_000_000_000);
    assert!(matches!(res, Err(ValidationError::MalformedProtobuf(_))));
}

#[test]
fn test_cat02_non_uuidv4_message_id_rejected() {
    let (sk, vk) = test_keys();
    let validator = setup_validator("spiffe://kargus.mesh/node/node-a", "spiffe://kargus.mesh/node/node-b", vk);

    let now_ns = 1_000_000_000;
    // Malformed UUID (not 36 chars, missing hyphens)
    let frame = make_valid_frame(
        "spiffe://kargus.mesh/node/node-b",
        "spiffe://kargus.mesh/node/node-a",
        "not-a-valid-uuid",
        1,
        &sk,
        b"payload",
        now_ns - 100_000,
    );

    let res = validator.validate_frame(&frame, "spiffe://kargus.mesh/node/node-b", now_ns);
    assert!(matches!(res, Err(ValidationError::SchemaViolation(_))));
}

#[test]
fn test_cat02_recipient_mismatch_rejected() {
    let (sk, vk) = test_keys();
    let validator = setup_validator("spiffe://kargus.mesh/node/node-a", "spiffe://kargus.mesh/node/node-b", vk);

    let now_ns = 1_000_000_000;
    // Message addressed to node-c instead of node-a
    let frame = make_valid_frame(
        "spiffe://kargus.mesh/node/node-b",
        "spiffe://kargus.mesh/node/node-c",
        "550e8400-e29b-41d4-a716-446655440001",
        1,
        &sk,
        b"payload",
        now_ns - 100_000,
    );

    let res = validator.validate_frame(&frame, "spiffe://kargus.mesh/node/node-b", now_ns);
    assert!(matches!(res, Err(ValidationError::SchemaViolation(_))));
}

// ====================================================================
// CAT-03: Temporal Inversion & Drift Tests
// ====================================================================

#[test]
fn test_cat03_future_clock_skew_exceeded_rejected() {
    let (sk, vk) = test_keys();
    let validator = setup_validator("spiffe://kargus.mesh/node/node-a", "spiffe://kargus.mesh/node/node-b", vk);

    let now_ns = 1_000_000_000;
    // Frame claims to be sent 600ms in the future (>500ms skew tolerance)
    let frame = make_valid_frame(
        "spiffe://kargus.mesh/node/node-b",
        "spiffe://kargus.mesh/node/node-a",
        "550e8400-e29b-41d4-a716-446655440002",
        1,
        &sk,
        b"payload",
        now_ns + 600_000_000,
    );

    let res = validator.validate_frame(&frame, "spiffe://kargus.mesh/node/node-b", now_ns);
    assert!(matches!(res, Err(ValidationError::TemporalDriftExceeded { .. })));
}

#[test]
fn test_cat03_stale_telemetry_exceeding_max_drift_rejected() {
    let (sk, vk) = test_keys();
    let validator = setup_validator("spiffe://kargus.mesh/node/node-a", "spiffe://kargus.mesh/node/node-b", vk);

    let now_ns = 10_000_000_000;
    // Frame timestamp is 6 seconds old (>5.0s max drift)
    let frame = make_valid_frame(
        "spiffe://kargus.mesh/node/node-b",
        "spiffe://kargus.mesh/node/node-a",
        "550e8400-e29b-41d4-a716-446655440003",
        1,
        &sk,
        b"payload",
        now_ns - 6_000_000_000,
    );

    let res = validator.validate_frame(&frame, "spiffe://kargus.mesh/node/node-b", now_ns);
    assert!(matches!(res, Err(ValidationError::TemporalDriftExceeded { .. })));
}

// ====================================================================
// CAT-04: Replay & Nonce Tests
// ====================================================================

#[test]
fn test_cat04_replayed_frame_rejected_inv_e05() {
    let (sk, vk) = test_keys();
    let validator = setup_validator("spiffe://kargus.mesh/node/node-a", "spiffe://kargus.mesh/node/node-b", vk);

    let now_ns = 1_000_000_000;
    let frame = make_valid_frame(
        "spiffe://kargus.mesh/node/node-b",
        "spiffe://kargus.mesh/node/node-a",
        "550e8400-e29b-41d4-a716-446655440004",
        1,
        &sk,
        b"valid_payload_once",
        now_ns - 100_000,
    );

    // First submission: accepted
    let res1 = validator.validate_frame(&frame, "spiffe://kargus.mesh/node/node-b", now_ns);
    assert!(res1.is_ok());

    // Duplicate submission: REJECTED by anti-replay ring cache
    let res2 = validator.validate_frame(&frame, "spiffe://kargus.mesh/node/node-b", now_ns + 10_000);
    assert!(matches!(res2, Err(ValidationError::ReplayDetected { .. })));
}

// ====================================================================
// CAT-05: Byzantine Signed Lies & Equivocation Tests
// ====================================================================

#[test]
fn test_cat05_corrupt_signature_rejected() {
    let (sk, vk) = test_keys();
    let validator = setup_validator("spiffe://kargus.mesh/node/node-a", "spiffe://kargus.mesh/node/node-b", vk);

    let now_ns = 1_000_000_000;
    let mut frame = make_valid_frame(
        "spiffe://kargus.mesh/node/node-b",
        "spiffe://kargus.mesh/node/node-a",
        "550e8400-e29b-41d4-a716-446655440005",
        1,
        &sk,
        b"payload_bytes",
        now_ns - 100_000,
    );

    // Flip bytes in the encoded payload to invalidate signature
    let last = frame.len() - 1;
    frame[last] ^= 0xff;

    let res = validator.validate_frame(&frame, "spiffe://kargus.mesh/node/node-b", now_ns);
    assert!(res.is_err(), "Corrupted signature or framing must be rejected");
}

#[test]
fn test_cat05_payload_digest_mismatch_rejected() {
    let (sk, vk) = test_keys();
    let validator = setup_validator("spiffe://kargus.mesh/node/node-a", "spiffe://kargus.mesh/node/node-b", vk);

    let payload_type = "application/vnd.kargus.observation.v1+json";
    let payload = b"actual_content";
    let pae = compute_dsse_pae(payload_type, payload);
    let sig = sk.sign(&pae);

    // Build message where payload_digest claims to be something else
    let forged_digest = vec![0x11; 32];
    let msg = MeshEvidenceMessage {
        header: Some(MeshHeader {
            message_id: "550e8400-e29b-41d4-a716-446655440006".to_string(),
            sender_spiffe_id: "spiffe://kargus.mesh/node/node-b".to_string(),
            recipient_spiffe_id: "spiffe://kargus.mesh/node/node-a".to_string(),
            sequence_dot: 1,
            sender_incarnation: 1,
            send_timestamp_ns: 1_000_000_000 - 100_000,
        }),
        evidence: Some(EvidenceObject {
            payload_type: payload_type.to_string(),
            payload: payload.to_vec(),
            signatures: vec![SignatureEntry {
                key_id: "key-01".to_string(),
                sig: sig.to_vec(),
            }],
        }),
        payload_digest: forged_digest,
        trace_id: "trace".to_string(),
    };

    let mut buf = Vec::new();
    msg.encode(&mut buf).unwrap();

    let res = validator.validate_frame(&buf, "spiffe://kargus.mesh/node/node-b", 1_000_000_000);
    assert!(matches!(res, Err(ValidationError::SchemaViolation(_))));
}

#[test]
fn test_cat05_byzantine_equivocation_detection_and_proof() {
    let (sk, vk) = test_keys();
    let validator = setup_validator("spiffe://kargus.mesh/node/node-a", "spiffe://kargus.mesh/node/node-b", vk);

    let now_ns = 1_000_000_000;
    let slot = 42;

    // Node B emits observation Alpha for slot 42
    let frame_alpha = make_valid_frame(
        "spiffe://kargus.mesh/node/node-b",
        "spiffe://kargus.mesh/node/node-a",
        "550e8400-e29b-41d4-a716-446655440007",
        slot,
        &sk,
        b"payload_version_alpha",
        now_ns - 200_000,
    );
    let res_a = validator.validate_frame(&frame_alpha, "spiffe://kargus.mesh/node/node-b", now_ns);
    assert!(res_a.is_ok(), "First claim Alpha for slot 42 must be accepted");

    // Node B emits conflicting observation Beta for the same slot 42
    let frame_beta = make_valid_frame(
        "spiffe://kargus.mesh/node/node-b",
        "spiffe://kargus.mesh/node/node-a",
        "550e8400-e29b-41d4-a716-446655440008",
        slot,
        &sk,
        b"payload_version_beta",
        now_ns - 100_000,
    );
    let res_b = validator.validate_frame(&frame_beta, "spiffe://kargus.mesh/node/node-b", now_ns);

    // Must be rejected with EquivocationDetected
    assert!(matches!(
        res_b,
        Err(ValidationError::EquivocationDetected { sequence_dot: 42, .. })
    ));
}
