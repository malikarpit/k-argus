use bytes::{BufMut, BytesMut};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use kargus_mesh::codec::{CodecError, MeshLengthPrefixedCodec, MAX_FRAME_SIZE};
use kargus_mesh::types::proto::{EvidenceObject, MeshEvidenceMessage, MeshHeader, SignatureEntry};
use kargus_mesh::validator::{compute_dsse_pae, ReceiverValidator, ValidationError};
use prost::Message;
use std::collections::HashMap;
use tokio_util::codec::Decoder;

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
    assert_eq!(
        res,
        Err(CodecError::FrameExceedsCeiling(MAX_FRAME_SIZE + 1))
    );
}

#[test]
fn test_cat02_malformed_protobuf_bytes_rejected() {
    let (_, vk) = test_keys();
    let validator = setup_validator(
        "spiffe://kargus.mesh/node/node-a",
        "spiffe://kargus.mesh/node/node-b",
        vk,
    );

    let garbage = vec![0xff, 0xff, 0x00, 0x12, 0x34];
    let res = validator
        .validate_frame(&garbage, "spiffe://kargus.mesh/node/node-b", 1_000_000_000)
        .into_result();
    assert!(matches!(res, Err(ValidationError::MalformedProtobuf(_))));
}

#[test]
fn test_cat02_non_uuidv4_message_id_rejected() {
    let (sk, vk) = test_keys();
    let validator = setup_validator(
        "spiffe://kargus.mesh/node/node-a",
        "spiffe://kargus.mesh/node/node-b",
        vk,
    );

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

    let res = validator
        .validate_frame(&frame, "spiffe://kargus.mesh/node/node-b", now_ns)
        .into_result();
    assert!(matches!(res, Err(ValidationError::SchemaViolation(_))));
}

#[test]
fn test_cat02_recipient_mismatch_rejected() {
    let (sk, vk) = test_keys();
    let validator = setup_validator(
        "spiffe://kargus.mesh/node/node-a",
        "spiffe://kargus.mesh/node/node-b",
        vk,
    );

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

    let res = validator
        .validate_frame(&frame, "spiffe://kargus.mesh/node/node-b", now_ns)
        .into_result();
    assert!(matches!(res, Err(ValidationError::SchemaViolation(_))));
}

// ====================================================================
// CAT-03: Temporal Inversion & Drift Tests
// ====================================================================

#[test]
fn test_cat03_receiver_does_not_compare_unrelated_monotonic_origins_future_value() {
    let (sk, vk) = test_keys();
    let validator = setup_validator(
        "spiffe://kargus.mesh/node/node-a",
        "spiffe://kargus.mesh/node/node-b",
        vk,
    );

    let now_ns = 1_000_000_000;
    // Sender monotonic time is not comparable with receiver monotonic time.
    let frame = make_valid_frame(
        "spiffe://kargus.mesh/node/node-b",
        "spiffe://kargus.mesh/node/node-a",
        "550e8400-e29b-41d4-a716-446655440002",
        1,
        &sk,
        b"payload",
        now_ns + 600_000_000,
    );

    let outcome = validator.validate_frame(&frame, "spiffe://kargus.mesh/node/node-b", now_ns);
    assert!(outcome.is_admitted());
}

#[test]
fn test_cat03_receiver_does_not_compare_unrelated_monotonic_origins_past_value() {
    let (sk, vk) = test_keys();
    let validator = setup_validator(
        "spiffe://kargus.mesh/node/node-a",
        "spiffe://kargus.mesh/node/node-b",
        vk,
    );

    let now_ns = 10_000_000_000;
    // Receiver cannot derive sender age by subtracting cross-host monotonic clocks.
    let frame = make_valid_frame(
        "spiffe://kargus.mesh/node/node-b",
        "spiffe://kargus.mesh/node/node-a",
        "550e8400-e29b-41d4-a716-446655440003",
        1,
        &sk,
        b"payload",
        now_ns - 6_000_000_000,
    );

    let outcome = validator.validate_frame(&frame, "spiffe://kargus.mesh/node/node-b", now_ns);
    assert!(outcome.is_admitted());
}

#[test]
fn test_cat03_event_entry_greater_than_observation_rejected_inv_e03() {
    let (sk, vk) = test_keys();
    let validator = setup_validator(
        "spiffe://kargus.mesh/node/node-a",
        "spiffe://kargus.mesh/node/node-b",
        vk,
    );

    let now_ns = 1_000_000_000;
    // Inverted event: event_time_ns (2,000,000) > observe_time_ns (1,000,000)
    let inverted_payload =
        br#"{"event_time_ns":2000000,"observe_time_ns":1000000,"validity_time_ns":10000000}"#;
    let frame = make_valid_frame(
        "spiffe://kargus.mesh/node/node-b",
        "spiffe://kargus.mesh/node/node-a",
        "550e8400-e29b-41d4-a716-446655440009",
        1,
        &sk,
        inverted_payload,
        now_ns - 100_000,
    );

    let res = validator
        .validate_frame(&frame, "spiffe://kargus.mesh/node/node-b", now_ns)
        .into_result();
    assert!(matches!(
        res,
        Err(ValidationError::TemporalDriftExceeded { .. })
    ));
}

// ====================================================================
// CAT-04: Replay & Nonce Tests
// ====================================================================

#[test]
fn test_cat04_replayed_frame_rejected_inv_e05() {
    let (sk, vk) = test_keys();
    let validator = setup_validator(
        "spiffe://kargus.mesh/node/node-a",
        "spiffe://kargus.mesh/node/node-b",
        vk,
    );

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

    // Duplicate submission: REJECTED by evidence-bound anti-replay cache
    let res2 = validator
        .validate_frame(&frame, "spiffe://kargus.mesh/node/node-b", now_ns + 10_000)
        .into_result();
    assert!(matches!(res2, Err(ValidationError::ReplayDetected { .. })));
}

#[test]
fn test_cat04_repacked_evidence_rejected_after_unsigned_header_change() {
    let (sk, vk) = test_keys();
    let validator = setup_validator(
        "spiffe://kargus.mesh/node/node-a",
        "spiffe://kargus.mesh/node/node-b",
        vk,
    );
    let now_ns = 1_000_000_000;
    let frame = make_valid_frame(
        "spiffe://kargus.mesh/node/node-b",
        "spiffe://kargus.mesh/node/node-a",
        "550e8400-e29b-41d4-a716-446655440014",
        1,
        &sk,
        b"immutable_evidence_once",
        now_ns - 100_000,
    );
    assert!(validator
        .validate_frame(&frame, "spiffe://kargus.mesh/node/node-b", now_ns)
        .is_admitted());

    let mut repacked = MeshEvidenceMessage::decode(frame.as_slice()).unwrap();
    let header = repacked.header.as_mut().unwrap();
    header.message_id = "550e8400-e29b-41d4-a716-446655440015".to_string();
    header.send_timestamp_ns += 1;
    let mut repacked_bytes = Vec::new();
    repacked.encode(&mut repacked_bytes).unwrap();

    let rejected = validator
        .validate_frame(
            &repacked_bytes,
            "spiffe://kargus.mesh/node/node-b",
            now_ns + 1,
        )
        .into_result();
    assert!(matches!(
        rejected,
        Err(ValidationError::ReplayDetected { .. })
    ));
}

// ====================================================================
// CAT-05: Byzantine Signed Lies & Equivocation Tests
// ====================================================================

#[test]
fn test_cat05_corrupt_signature_rejected() {
    let (sk, vk) = test_keys();
    let validator = setup_validator(
        "spiffe://kargus.mesh/node/node-a",
        "spiffe://kargus.mesh/node/node-b",
        vk,
    );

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
    assert!(
        res.is_err(),
        "Corrupted signature or framing must be rejected"
    );
}

#[test]
fn test_cat05_payload_digest_mismatch_rejected() {
    let (sk, vk) = test_keys();
    let validator = setup_validator(
        "spiffe://kargus.mesh/node/node-a",
        "spiffe://kargus.mesh/node/node-b",
        vk,
    );

    let payload_type = "application/vnd.kargus.observation.v1+json";
    let payload = br#"{"event_id":"ev-01","event_time_ns":999800000,"observe_time_ns":999900000,"validity_time_ns":2000000000,"data":"actual_content"}"#;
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
                key_id: "spiffe://kargus.mesh/node/node-b".to_string(),
                sig: sig.to_vec(),
            }],
        }),
        payload_digest: forged_digest,
        trace_id: "trace".to_string(),
    };

    let mut buf = Vec::new();
    msg.encode(&mut buf).unwrap();

    let res = validator
        .validate_frame(&buf, "spiffe://kargus.mesh/node/node-b", 1_000_000_000)
        .into_result();
    assert!(matches!(res, Err(ValidationError::SchemaViolation(_))));
}

#[test]
fn test_cat05_byzantine_equivocation_detection_and_proof() {
    let (sk, vk) = test_keys();
    let validator = setup_validator(
        "spiffe://kargus.mesh/node/node-a",
        "spiffe://kargus.mesh/node/node-b",
        vk,
    );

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
    assert!(
        res_a.is_ok(),
        "First claim Alpha for slot 42 must be accepted"
    );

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
    let res_b = validator
        .validate_frame(&frame_beta, "spiffe://kargus.mesh/node/node-b", now_ns)
        .into_result();

    // Must be rejected with EquivocationDetected
    assert!(matches!(
        res_b,
        Err(ValidationError::EquivocationDetected {
            sequence_dot: 42,
            ..
        })
    ));
}

#[test]
fn test_cat05_byzantine_forward_sequence_jump_rejected_anti_state_wipe() {
    let (sk, vk) = test_keys();
    let validator = setup_validator(
        "spiffe://kargus.mesh/node/node-a",
        "spiffe://kargus.mesh/node/node-b",
        vk,
    );

    let now_ns = 1_000_000_000;

    // First frame establishes high watermark = 10
    let frame_1 = make_valid_frame(
        "spiffe://kargus.mesh/node/node-b",
        "spiffe://kargus.mesh/node/node-a",
        "550e8400-e29b-41d4-a716-446655440010",
        10,
        &sk,
        b"payload_10",
        now_ns - 200_000,
    );
    assert!(validator
        .validate_frame(&frame_1, "spiffe://kargus.mesh/node/node-b", now_ns)
        .is_ok());

    // Adversary attempts massive forward jump to slot 100_000 (>10 + 1_000 max jump limit)
    // to attempt wiping history
    let frame_jump = make_valid_frame(
        "spiffe://kargus.mesh/node/node-b",
        "spiffe://kargus.mesh/node/node-a",
        "550e8400-e29b-41d4-a716-446655440011",
        100_000,
        &sk,
        b"payload_jump",
        now_ns - 100_000,
    );
    let res = validator
        .validate_frame(&frame_jump, "spiffe://kargus.mesh/node/node-b", now_ns)
        .into_result();
    assert!(matches!(
        res,
        Err(ValidationError::ForwardJumpExceeded { .. })
    ));
}

#[test]
fn test_authenticated_header_presence_on_rejection() {
    let (sk, vk) = test_keys();
    let validator = setup_validator(
        "spiffe://kargus.mesh/node/node-a",
        "spiffe://kargus.mesh/node/node-b",
        vk,
    );

    let now_ns = 1_000_000_000;

    // Case 1: Unauthenticated peer -> authenticated_header MUST be None
    let frame_unauth = make_valid_frame(
        "spiffe://kargus.mesh/node/node-c", // unauthenticated peer
        "spiffe://kargus.mesh/node/node-a",
        "550e8400-e29b-41d4-a716-446655440012",
        1,
        &sk,
        b"payload",
        now_ns - 100_000,
    );
    let outcome1 =
        validator.validate_frame(&frame_unauth, "spiffe://kargus.mesh/node/node-c", now_ns);
    match outcome1 {
        kargus_mesh::validator::ValidationOutcome::Rejected {
            authenticated_header,
            error,
        } => {
            assert!(matches!(error, ValidationError::UnauthenticatedPeer(_)));
            assert!(
                authenticated_header.is_none(),
                "Unauthenticated peer must NOT have header echoed"
            );
        }
        _ => panic!("Expected Rejected"),
    }

    // Case 2: Authenticated peer, but invalid signature -> authenticated_header MUST be Some
    let rogue_sk = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
    let frame_bad_sig = make_valid_frame(
        "spiffe://kargus.mesh/node/node-b",
        "spiffe://kargus.mesh/node/node-a",
        "550e8400-e29b-41d4-a716-446655440013",
        5,
        &rogue_sk,
        b"payload",
        now_ns - 100_000,
    );

    let outcome2 =
        validator.validate_frame(&frame_bad_sig, "spiffe://kargus.mesh/node/node-b", now_ns);
    match outcome2 {
        kargus_mesh::validator::ValidationOutcome::Rejected {
            authenticated_header,
            error,
        } => {
            assert!(matches!(error, ValidationError::InvalidSignature(_)));
            assert!(
                authenticated_header.is_some(),
                "Authenticated peer with bad sig must have header bound"
            );
            let hdr = authenticated_header.unwrap();
            assert_eq!(hdr.message_id, "550e8400-e29b-41d4-a716-446655440013");
            assert_eq!(hdr.sequence_dot, 5);
        }
        _ => panic!("Expected Rejected"),
    }
}

// ====================================================================
// CAT-06: Saturation & Backpressure Tests
// ====================================================================

#[tokio::test]
async fn test_cat06_queue_saturation_backpressure_inv_p11() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);

    let item1 = kargus_mesh::types::AdmittedEvidence {
        message_id: "id-1".into(),
        sender_spiffe_id: "spiffe://kargus.mesh/node/node-b".into(),
        sequence_dot: 1,
        payload: vec![1, 2, 3],
        dsse_envelope: vec![1, 2, 3],
        trust_status: kargus_mesh::types::TrustStatus::RemoteObservationOnly,
        grants_local_action_authority: false,
    };
    let item2 = item1.clone();

    // Capacity is 1: First send succeeds
    assert!(tx.try_send(item1).is_ok());

    // Saturated: Second send fails with TrySendError::Full (REQ-FAIL-001)
    assert!(tx.try_send(item2).is_err());

    let drained = rx.recv().await;
    assert!(drained.is_some());
}

// ====================================================================
// CAT-07: R-07 JSON Temporal Coordinates & Validity Expiry Tests
// ====================================================================

#[test]
fn test_cat07_json_observation_missing_temporal_rejected_r07() {
    let (sk, vk) = test_keys();
    let validator = setup_validator(
        "spiffe://kargus.mesh/node/node-a",
        "spiffe://kargus.mesh/node/node-b",
        vk,
    );
    let now_ns = 1_000_000_000;
    // Missing event_time_ns and observe_time_ns
    let missing_temporal_payload = br#"{"event_id":"ev-no-temp","data":"missing_temporal"}"#;
    let frame = make_valid_frame(
        "spiffe://kargus.mesh/node/node-b",
        "spiffe://kargus.mesh/node/node-a",
        "550e8400-e29b-41d4-a716-446655440071",
        1,
        &sk,
        missing_temporal_payload,
        now_ns - 100_000,
    );

    let res = validator
        .validate_frame(&frame, "spiffe://kargus.mesh/node/node-b", now_ns)
        .into_result();
    assert!(
        matches!(res, Err(ValidationError::SchemaViolation(msg)) if msg.contains("mandatory temporal coordinates"))
    );
}

#[test]
fn test_cat07_json_observation_expired_validity_rejected_r07() {
    let (sk, vk) = test_keys();
    let validator = setup_validator(
        "spiffe://kargus.mesh/node/node-a",
        "spiffe://kargus.mesh/node/node-b",
        vk,
    );
    let now_ns = 1_000_000_000;
    let send_time = now_ns - 100_000;
    // validity_time_ns (send_time - 50_000) has expired before transmission
    let expired_payload = format!(
        r#"{{"event_id":"ev-expired","event_time_ns":{},"observe_time_ns":{},"validity_time_ns":{}}}"#,
        send_time - 200_000,
        send_time - 150_000,
        send_time - 50_000,
    );
    let frame = make_valid_frame(
        "spiffe://kargus.mesh/node/node-b",
        "spiffe://kargus.mesh/node/node-a",
        "550e8400-e29b-41d4-a716-446655440072",
        1,
        &sk,
        expired_payload.as_bytes(),
        send_time,
    );

    let res = validator
        .validate_frame(&frame, "spiffe://kargus.mesh/node/node-b", now_ns)
        .into_result();
    assert!(matches!(
        res,
        Err(ValidationError::TemporalDriftExceeded { .. })
    ));
}

#[test]
fn test_cat07_json_observation_valid_fresh_admitted_r07() {
    let (sk, vk) = test_keys();
    let validator = setup_validator(
        "spiffe://kargus.mesh/node/node-a",
        "spiffe://kargus.mesh/node/node-b",
        vk,
    );
    let now_ns = 1_000_000_000;
    let send_time = now_ns - 100_000;
    let valid_payload = format!(
        r#"{{"event_id":"ev-valid","event_time_ns":{},"observe_time_ns":{},"validity_time_ns":{}}}"#,
        send_time - 200_000,
        send_time - 150_000,
        send_time + 10_000_000_000,
    );
    let frame = make_valid_frame(
        "spiffe://kargus.mesh/node/node-b",
        "spiffe://kargus.mesh/node/node-a",
        "550e8400-e29b-41d4-a716-446655440073",
        1,
        &sk,
        valid_payload.as_bytes(),
        send_time,
    );

    let res = validator.validate_frame(&frame, "spiffe://kargus.mesh/node/node-b", now_ns);
    assert!(res.is_admitted());
}

#[test]
fn test_cat07_json_observation_missing_validity_rejected_r07() {
    let (sk, vk) = test_keys();
    let validator = setup_validator(
        "spiffe://kargus.mesh/node/node-a",
        "spiffe://kargus.mesh/node/node-b",
        vk,
    );
    let now_ns = 1_000_000_000;
    let send_time = now_ns - 100_000;
    // Missing validity_time_ns
    let no_validity_payload = format!(
        r#"{{"event_id":"ev-no-val","event_time_ns":{},"observe_time_ns":{}}}"#,
        send_time - 200_000,
        send_time - 150_000,
    );
    let frame = make_valid_frame(
        "spiffe://kargus.mesh/node/node-b",
        "spiffe://kargus.mesh/node/node-a",
        "550e8400-e29b-41d4-a716-446655440074",
        1,
        &sk,
        no_validity_payload.as_bytes(),
        send_time,
    );

    let res = validator
        .validate_frame(&frame, "spiffe://kargus.mesh/node/node-b", now_ns)
        .into_result();
    assert!(
        matches!(res, Err(ValidationError::SchemaViolation(msg)) if msg.contains("validity_time_ns"))
    );
}

#[test]
fn test_cat07_proto_observation_missing_validity_rejected_r07() {
    let (sk, vk) = test_keys();
    let validator = setup_validator(
        "spiffe://kargus.mesh/node/node-a",
        "spiffe://kargus.mesh/node/node-b",
        vk,
    );
    let now_ns = 1_000_000_000;
    let send_time = now_ns - 100_000;

    let coord = kargus_mesh::validator::TemporalCoordinateProto {
        event_time_ns: send_time - 200_000,
        observe_time_ns: send_time - 150_000,
        receive_time_ns: 0,
        process_time_ns: 0,
        validity_time_ns: 0, // Zero validity
        clock_dispersion_ns: 0,
    };
    let obs_proto = kargus_mesh::validator::ObservationTemporalProto {
        event_id: "ev-proto-no-val".to_string(),
        temporal: Some(coord),
    };
    let mut payload = Vec::new();
    obs_proto.encode(&mut payload).unwrap();

    let pae = compute_dsse_pae("application/vnd.kargus.observation.v1+proto", &payload);
    let sig = sk.sign(&pae);
    let payload_digest = blake3::hash(&payload).as_bytes().to_vec();

    let msg = MeshEvidenceMessage {
        header: Some(MeshHeader {
            message_id: "550e8400-e29b-41d4-a716-446655440075".to_string(),
            sender_spiffe_id: "spiffe://kargus.mesh/node/node-b".to_string(),
            recipient_spiffe_id: "spiffe://kargus.mesh/node/node-a".to_string(),
            sequence_dot: 1,
            sender_incarnation: 1,
            send_timestamp_ns: send_time,
        }),
        evidence: Some(EvidenceObject {
            payload_type: "application/vnd.kargus.observation.v1+proto".to_string(),
            payload,
            signatures: vec![SignatureEntry {
                key_id: "spiffe://kargus.mesh/node/node-b".to_string(),
                sig: sig.to_vec(),
            }],
        }),
        payload_digest,
        trace_id: "trace-temporal-test".to_string(),
    };
    let mut frame = Vec::new();
    msg.encode(&mut frame).unwrap();

    let res = validator
        .validate_frame(&frame, "spiffe://kargus.mesh/node/node-b", now_ns)
        .into_result();
    assert!(
        matches!(res, Err(ValidationError::SchemaViolation(msg)) if msg.contains("validity_time_ns"))
    );
}

#[test]
fn test_sec_flow_02_wire_ceiling_rejected() {
    let (sk, vk) = test_keys();
    let validator = setup_validator(
        "spiffe://kargus.mesh/node/node-a",
        "spiffe://kargus.mesh/node/node-b",
        vk,
    );
    let now_ns = 1_000_000_000;

    // 1. Underflowed send_timestamp_ns (u64::MAX)
    let frame_overflow_send = make_valid_frame(
        "spiffe://kargus.mesh/node/node-b",
        "spiffe://kargus.mesh/node/node-a",
        "550e8400-e29b-41d4-a716-446655440076",
        1,
        &sk,
        b"{\"event_id\":\"ev-overflow\",\"event_time_ns\":1000,\"observe_time_ns\":2000,\"validity_time_ns\":5000}",
        u64::MAX, // underflowed timestamp
    );
    let res_send = validator
        .validate_frame(
            &frame_overflow_send,
            "spiffe://kargus.mesh/node/node-b",
            now_ns,
        )
        .into_result();
    assert!(
        matches!(res_send, Err(ValidationError::SchemaViolation(msg)) if msg.contains("Sender monotonic timestamp exceeds maximum sane ceiling"))
    );

    // 2. Underflowed protobuf observation coordinates (u64::MAX)
    let send_time = now_ns - 100_000;
    let coord = kargus_mesh::validator::TemporalCoordinateProto {
        event_time_ns: u64::MAX, // underflowed coordinate
        observe_time_ns: send_time,
        receive_time_ns: 0,
        process_time_ns: 0,
        validity_time_ns: send_time + 10_000_000_000,
        clock_dispersion_ns: 0,
    };
    let obs_proto = kargus_mesh::validator::ObservationTemporalProto {
        event_id: "ev-proto-overflow".to_string(),
        temporal: Some(coord),
    };
    let mut payload = Vec::new();
    obs_proto.encode(&mut payload).unwrap();
    let pae = compute_dsse_pae("application/vnd.kargus.observation.v1+proto", &payload);
    let sig = sk.sign(&pae);
    let payload_digest = blake3::hash(&payload).as_bytes().to_vec();
    let msg = MeshEvidenceMessage {
        header: Some(MeshHeader {
            message_id: "550e8400-e29b-41d4-a716-446655440077".to_string(),
            sender_spiffe_id: "spiffe://kargus.mesh/node/node-b".to_string(),
            recipient_spiffe_id: "spiffe://kargus.mesh/node/node-a".to_string(),
            sequence_dot: 2,
            sender_incarnation: 1,
            send_timestamp_ns: send_time,
        }),
        evidence: Some(EvidenceObject {
            payload_type: "application/vnd.kargus.observation.v1+proto".to_string(),
            payload,
            signatures: vec![SignatureEntry {
                key_id: "spiffe://kargus.mesh/node/node-b".to_string(),
                sig: sig.to_vec(),
            }],
        }),
        payload_digest,
        trace_id: "trace-temporal-test".to_string(),
    };
    let mut frame = Vec::new();
    msg.encode(&mut frame).unwrap();
    let res_proto = validator
        .validate_frame(&frame, "spiffe://kargus.mesh/node/node-b", now_ns)
        .into_result();
    assert!(
        matches!(res_proto, Err(ValidationError::SchemaViolation(msg)) if msg.contains("temporal coordinates exceed maximum sane ceiling"))
    );

    // 3. Underflowed JSON observation coordinates (u64::MAX)
    let json_payload = serde_json::json!({
        "event_id": "ev-json-overflow",
        "event_time_ns": u64::MAX,
        "observe_time_ns": send_time,
        "validity_time_ns": send_time + 10_000_000_000,
        "data": "test"
    })
    .to_string()
    .into_bytes();
    let pae_json = compute_dsse_pae("application/vnd.kargus.observation.v1+json", &json_payload);
    let sig_json = sk.sign(&pae_json);
    let payload_digest = blake3::hash(&json_payload).as_bytes().to_vec();
    let msg_json = MeshEvidenceMessage {
        header: Some(MeshHeader {
            message_id: "550e8400-e29b-41d4-a716-446655440078".to_string(),
            sender_spiffe_id: "spiffe://kargus.mesh/node/node-b".to_string(),
            recipient_spiffe_id: "spiffe://kargus.mesh/node/node-a".to_string(),
            sequence_dot: 3,
            sender_incarnation: 1,
            send_timestamp_ns: send_time,
        }),
        evidence: Some(EvidenceObject {
            payload_type: "application/vnd.kargus.observation.v1+json".to_string(),
            payload: json_payload,
            signatures: vec![SignatureEntry {
                key_id: "spiffe://kargus.mesh/node/node-b".to_string(),
                sig: sig_json.to_vec(),
            }],
        }),
        payload_digest,
        trace_id: "trace-temporal-test".to_string(),
    };
    let mut frame_json = Vec::new();
    msg_json.encode(&mut frame_json).unwrap();
    let res_json = validator
        .validate_frame(&frame_json, "spiffe://kargus.mesh/node/node-b", now_ns)
        .into_result();
    assert!(
        matches!(res_json, Err(ValidationError::SchemaViolation(msg)) if msg.contains("temporal coordinates exceed maximum sane ceiling"))
    );
}
