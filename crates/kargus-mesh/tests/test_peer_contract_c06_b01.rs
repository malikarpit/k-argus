// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # test_peer_contract_c06_b01.rs
//! Canonical integration test suite for Phase C06 Batch C06-B01:
//! "Freeze peer identity and delivery contract".
//!
//! Enforces:
//! - Strict peer enrollment, trust bundle & evidence-key mapping (REQ-ID-001)
//! - Original observer versus transport sender provenance preservation (P6.7 Byzantine provenance)
//! - Re-signed forwarded tampering rejection and wire integrity (ADR-0004, ADR-0005)
//! - Sender boot/epoch/dot tracking with anti-forward-jump protection (P6.7-05)
//! - Sender-local monotonic clock domain isolation (never compared to receiver boottime) (INV-E03)
//! - Receiver-local arrival time (t_r) binding in admitted evidence and ACK (INV-E01, INV-E07)
//! - Explicit wire frame ceilings (64 KiB) and typed rejection status codes (REQ-FAIL-001)

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use kargus_mesh::codec::MAX_FRAME_SIZE;
use kargus_mesh::types::proto::{
    EvidenceObject, MeshAckMessage, MeshEvidenceMessage, MeshHeader, MeshStatus, SignatureEntry,
};
use kargus_mesh::types::TrustStatus;
use kargus_mesh::validator::{compute_dsse_pae, ReceiverValidator, ValidationError};
use prost::Message;
use std::collections::HashMap;

fn create_deterministic_key(seed: u8) -> (SigningKey, VerifyingKey) {
    let mut key_bytes = [0u8; 32];
    key_bytes[0] = seed;
    key_bytes[31] = seed;
    let signing_key = SigningKey::from_bytes(&key_bytes);
    let verifying_key = signing_key.verifying_key();
    (signing_key, verifying_key)
}

fn build_direct_peer_frame(
    sender_id: &str,
    recipient_id: &str,
    dot: u64,
    incarnation: u64,
    signing_key: &SigningKey,
    payload_content: &str,
    send_time_ns: u64,
) -> Vec<u8> {
    let payload_type = "application/vnd.kargus.observation.v1+json";
    let to = send_time_ns.saturating_sub(10_000);
    let te = to.saturating_sub(10_000);
    let tv = send_time_ns + 10_000_000_000;

    let formatted_payload = serde_json::json!({
        "event_id": "evt-peer-001",
        "host_boot_uuid": "boot-node-sender-01",
        "event_time_ns": te,
        "observe_time_ns": to,
        "validity_time_ns": tv,
        "content": payload_content,
    })
    .to_string()
    .into_bytes();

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
            message_id: "550e8400-e29b-41d4-a716-446655440001".to_string(),
            sender_spiffe_id: sender_id.to_string(),
            recipient_spiffe_id: recipient_id.to_string(),
            sequence_dot: dot,
            sender_incarnation: incarnation,
            send_timestamp_ns: send_time_ns,
        }),
        evidence: Some(evidence),
        payload_digest,
        trace_id: "trace-c06-b01-direct".to_string(),
    };

    let mut buf = Vec::new();
    msg.encode(&mut buf).unwrap();
    buf
}

fn build_forwarded_peer_frame(
    transport_sender_id: &str,
    original_observer_id: &str,
    recipient_id: &str,
    causal_position: (u64, u64),
    observer_signing_key: &SigningKey,
    payload_content: &str,
    send_time_ns: u64,
) -> Vec<u8> {
    let (dot, incarnation) = causal_position;
    let payload_type = "application/vnd.kargus.observation.v1+json";
    let to = send_time_ns.saturating_sub(20_000);
    let te = to.saturating_sub(10_000);
    let tv = send_time_ns + 10_000_000_000;

    let formatted_payload = serde_json::json!({
        "event_id": "evt-peer-orig-002",
        "host_boot_uuid": "boot-node-observer-orig",
        "event_time_ns": te,
        "observe_time_ns": to,
        "validity_time_ns": tv,
        "content": payload_content,
    })
    .to_string()
    .into_bytes();

    let pae = compute_dsse_pae(payload_type, &formatted_payload);
    let sig = observer_signing_key.sign(&pae);

    let evidence = EvidenceObject {
        payload_type: payload_type.to_string(),
        payload: formatted_payload.clone(),
        signatures: vec![SignatureEntry {
            key_id: original_observer_id.to_string(),
            sig: sig.to_vec(),
        }],
    };

    let payload_digest = blake3::hash(&formatted_payload).as_bytes().to_vec();

    let msg = MeshEvidenceMessage {
        header: Some(MeshHeader {
            message_id: "550e8400-e29b-41d4-a716-446655440002".to_string(),
            sender_spiffe_id: transport_sender_id.to_string(),
            recipient_spiffe_id: recipient_id.to_string(),
            sequence_dot: dot,
            sender_incarnation: incarnation,
            send_timestamp_ns: send_time_ns,
        }),
        evidence: Some(evidence),
        payload_digest,
        trace_id: "trace-c06-b01-forwarded".to_string(),
    };

    let mut buf = Vec::new();
    msg.encode(&mut buf).unwrap();
    buf
}

#[test]
fn test_c06_b01_direct_peer_admitted_with_full_provenance() {
    let peer_b_id = "spiffe://kargus.mesh/node/node-b";
    let node_a_id = "spiffe://kargus.mesh/node/node-a";
    let (signing_b, verifying_b) = create_deterministic_key(11);

    let mut enrolled_keys = HashMap::new();
    enrolled_keys.insert(peer_b_id.to_string(), verifying_b);

    let validator = ReceiverValidator::new(node_a_id.to_string(), enrolled_keys, 5_000_000_000);

    let sender_boottime_ns = 50_000_000_000; // Sender is at boottime 50s
    let receiver_arrival_ns = 999_000_000_000; // Receiver has completely different monotonic origin (999s)

    let raw_frame = build_direct_peer_frame(
        peer_b_id,
        node_a_id,
        1,
        1,
        &signing_b,
        "direct_observed_process_exec",
        sender_boottime_ns,
    );

    let outcome = validator.validate_frame(&raw_frame, peer_b_id, receiver_arrival_ns);
    assert!(outcome.is_ok(), "Direct peer frame must be admitted");

    let admitted = outcome.unwrap();
    // 1. Identity & Provenance
    assert_eq!(admitted.transport_sender_spiffe_id, peer_b_id);
    assert_eq!(admitted.original_observer_id, peer_b_id);
    assert_eq!(admitted.sender_spiffe_id, peer_b_id);
    assert_eq!(admitted.sequence_dot, 1);
    assert_eq!(admitted.sender_incarnation, 1);

    // 2. Local Arrival Time Binding
    assert_eq!(admitted.receiver_arrival_timestamp_ns, receiver_arrival_ns);

    // 3. Epistemic Distrust Gate (Authentication != Trust, Evidence != Authority)
    assert_eq!(admitted.trust_status, TrustStatus::RemoteObservationOnly);
    assert!(
        !admitted.grants_local_action_authority,
        "Remote peer observation must NEVER grant local action authority"
    );

    // 4. Payload Digest Integrity
    assert_eq!(
        admitted.payload_digest,
        *blake3::hash(&admitted.payload).as_bytes()
    );
}

#[test]
fn test_c06_b01_forwarded_peer_admitted_preserving_original_provenance() {
    let node_c_local_id = "spiffe://kargus.mesh/node/node-c";
    let forwarder_b_id = "spiffe://kargus.mesh/node/node-b";
    let original_observer_a_id = "spiffe://kargus.mesh/node/node-a";

    let (signing_a, verifying_a) = create_deterministic_key(10);
    let (_signing_b, verifying_b) = create_deterministic_key(11);

    // Trust bundle enrolls BOTH Node A (original observer) and Node B (transport forwarder)
    let mut enrolled_keys = HashMap::new();
    enrolled_keys.insert(original_observer_a_id.to_string(), verifying_a);
    enrolled_keys.insert(forwarder_b_id.to_string(), verifying_b);

    let validator =
        ReceiverValidator::new(node_c_local_id.to_string(), enrolled_keys, 5_000_000_000);

    let sender_time_ns = 60_000_000_000;
    let receiver_arrival_ns = 1_234_567_890;

    let raw_frame = build_forwarded_peer_frame(
        forwarder_b_id,
        original_observer_a_id,
        node_c_local_id,
        (1, 2),
        &signing_a,
        "relayed_socket_connect_evidence",
        sender_time_ns,
    );

    // TLS session SVID is Node B (the forwarder)
    let outcome = validator.validate_frame(&raw_frame, forwarder_b_id, receiver_arrival_ns);
    assert!(
        outcome.is_ok(),
        "Forwarded evidence with enrolled observer key must be admitted"
    );

    let admitted = outcome.unwrap();
    // Provenance must explicitly preserve BOTH roles:
    assert_eq!(
        admitted.transport_sender_spiffe_id, forwarder_b_id,
        "Transport sender is Node B"
    );
    assert_eq!(
        admitted.original_observer_id, original_observer_a_id,
        "Original observer is Node A"
    );
    assert_eq!(admitted.sender_incarnation, 2);
    assert_eq!(admitted.receiver_arrival_timestamp_ns, receiver_arrival_ns);
    assert_eq!(admitted.trust_status, TrustStatus::RemoteObservationOnly);
    assert!(!admitted.grants_local_action_authority);
}

#[test]
fn test_c06_b01_wrong_identity_and_sender_svid_mismatch() {
    let peer_b_id = "spiffe://kargus.mesh/node/node-b";
    let node_a_id = "spiffe://kargus.mesh/node/node-a";
    let (signing_b, verifying_b) = create_deterministic_key(11);

    let mut enrolled_keys = HashMap::new();
    enrolled_keys.insert(peer_b_id.to_string(), verifying_b);

    let validator = ReceiverValidator::new(node_a_id.to_string(), enrolled_keys, 5_000_000_000);

    let raw_frame = build_direct_peer_frame(
        peer_b_id,
        node_a_id,
        1,
        1,
        &signing_b,
        "spoofed_identity",
        1_000_000_000,
    );

    // Attacker establishes TLS session as node-attacker, but header claims node-b
    let attacker_session_svid = "spiffe://kargus.mesh/node/node-attacker";
    let outcome = validator
        .validate_frame(&raw_frame, attacker_session_svid, 1_000_000_000)
        .into_result();

    assert!(
        matches!(outcome, Err(ValidationError::UnauthenticatedPeer(_))),
        "Sender header SVID mismatching TLS session SVID must be rejected immediately"
    );
}

#[test]
fn test_c06_b01_unenrolled_peer_rejected() {
    let unenrolled_peer_id = "spiffe://kargus.mesh/node/node-unenrolled";
    let node_a_id = "spiffe://kargus.mesh/node/node-a";
    let (signing_x, _verifying_x) = create_deterministic_key(99);

    // Trust bundle only has node-b, not unenrolled peer
    let (_, verifying_b) = create_deterministic_key(11);
    let mut enrolled_keys = HashMap::new();
    enrolled_keys.insert("spiffe://kargus.mesh/node/node-b".to_string(), verifying_b);

    let validator = ReceiverValidator::new(node_a_id.to_string(), enrolled_keys, 5_000_000_000);

    let raw_frame = build_direct_peer_frame(
        unenrolled_peer_id,
        node_a_id,
        1,
        1,
        &signing_x,
        "unenrolled_content",
        1_000_000_000,
    );

    let outcome = validator
        .validate_frame(&raw_frame, unenrolled_peer_id, 1_000_000_000)
        .into_result();

    assert!(
        matches!(outcome, Err(ValidationError::UnauthenticatedPeer(_))),
        "Peer not present in enrolled key directory must be rejected"
    );
}

#[test]
fn test_c06_b01_re_signed_forwarded_tampering_rejected() {
    let node_c_id = "spiffe://kargus.mesh/node/node-c";
    let forwarder_b_id = "spiffe://kargus.mesh/node/node-b";
    let observer_a_id = "spiffe://kargus.mesh/node/node-a";

    let (_signing_a, verifying_a) = create_deterministic_key(10);
    let (signing_b, verifying_b) = create_deterministic_key(11);

    let mut enrolled_keys = HashMap::new();
    enrolled_keys.insert(observer_a_id.to_string(), verifying_a);
    enrolled_keys.insert(forwarder_b_id.to_string(), verifying_b);

    let validator = ReceiverValidator::new(node_c_id.to_string(), enrolled_keys, 5_000_000_000);

    // Tampering 1: Forwarder claims observer is Node A in key_id, but signature was actually produced by Node B!
    let raw_tampered = build_forwarded_peer_frame(
        forwarder_b_id,
        observer_a_id,
        node_c_id,
        (1, 1),
        &signing_b, // SIGNED BY B INSTEAD OF A!
        "tampered_signature",
        50_000_000_000,
    );

    let outcome = validator
        .validate_frame(&raw_tampered, forwarder_b_id, 50_000_000_000)
        .into_result();

    assert!(
        matches!(outcome, Err(ValidationError::InvalidSignature(_))),
        "Re-signed envelope where key_id claims Node A but signature is by Node B must fail verification"
    );
}

#[test]
fn test_c06_b01_cross_host_clock_isolation() {
    let peer_b_id = "spiffe://kargus.mesh/node/node-b";
    let node_a_id = "spiffe://kargus.mesh/node/node-a";
    let (signing_b, verifying_b) = create_deterministic_key(11);

    let mut enrolled_keys = HashMap::new();
    enrolled_keys.insert(peer_b_id.to_string(), verifying_b);

    let validator = ReceiverValidator::new(node_a_id.to_string(), enrolled_keys, 5_000_000_000);

    // Scenario A: Sender monotonic clock is completely unrelated to receiver monotonic clock
    // (e.g. sender booted 10 seconds ago, receiver booted 1,000,000 seconds ago)
    let sender_boottime = 10_000_000_000;
    let receiver_arrival_time = 1_000_000_000_000_000;

    let valid_frame = build_direct_peer_frame(
        peer_b_id,
        node_a_id,
        1,
        1,
        &signing_b,
        "valid_sender_domain",
        sender_boottime,
    );

    let res = validator.validate_frame(&valid_frame, peer_b_id, receiver_arrival_time);
    assert!(
        res.is_ok(),
        "Receiver must NOT compare sender boottime to receiver boottime across hosts"
    );

    // Scenario B: Internal sender domain violation (t_e > t_o) must be rejected
    let payload_type = "application/vnd.kargus.observation.v1+json";
    let inverted_payload = serde_json::json!({
        "event_id": "evt-inversion",
        "event_time_ns": 20_000_000_000u64, // t_e > t_o (inversion!)
        "observe_time_ns": 10_000_000_000u64,
        "validity_time_ns": 30_000_000_000u64,
    })
    .to_string()
    .into_bytes();

    let pae = compute_dsse_pae(payload_type, &inverted_payload);
    let sig = signing_b.sign(&pae);
    let evidence = EvidenceObject {
        payload_type: payload_type.to_string(),
        payload: inverted_payload.clone(),
        signatures: vec![SignatureEntry {
            key_id: peer_b_id.to_string(),
            sig: sig.to_vec(),
        }],
    };
    let payload_digest = blake3::hash(&inverted_payload).as_bytes().to_vec();
    let msg = MeshEvidenceMessage {
        header: Some(MeshHeader {
            message_id: "550e8400-e29b-41d4-a716-446655440003".to_string(),
            sender_spiffe_id: peer_b_id.to_string(),
            recipient_spiffe_id: node_a_id.to_string(),
            sequence_dot: 2,
            sender_incarnation: 1,
            send_timestamp_ns: 25_000_000_000,
        }),
        evidence: Some(evidence),
        payload_digest,
        trace_id: "trace-temporal-inv".to_string(),
    };
    let mut buf = Vec::new();
    msg.encode(&mut buf).unwrap();

    let res_inv = validator
        .validate_frame(&buf, peer_b_id, receiver_arrival_time)
        .into_result();
    assert!(
        matches!(res_inv, Err(ValidationError::TemporalDriftExceeded { .. })),
        "Internal temporal inversion in sender domain must be rejected"
    );
}

#[test]
fn test_c06_b01_wire_ceiling_rejected() {
    let peer_b_id = "spiffe://kargus.mesh/node/node-b";
    let node_a_id = "spiffe://kargus.mesh/node/node-a";
    let (_, verifying_b) = create_deterministic_key(11);

    let mut enrolled_keys = HashMap::new();
    enrolled_keys.insert(peer_b_id.to_string(), verifying_b);

    let validator = ReceiverValidator::new(node_a_id.to_string(), enrolled_keys, 5_000_000_000);

    // Frame of size MAX_FRAME_SIZE + 1
    let oversized = vec![0x42u8; MAX_FRAME_SIZE + 1];
    let res = validator
        .validate_frame(&oversized, peer_b_id, 1_000_000_000)
        .into_result();

    assert!(
        matches!(res, Err(ValidationError::FrameExceedsCeiling { .. })),
        "Wire frame exceeding 64 KiB ceiling must be rejected before parsing"
    );
}

#[test]
fn test_c06_b01_ack_message_contract() {
    let ack = MeshAckMessage {
        ack_message_id: "550e8400-e29b-41d4-a716-446655440001".to_string(),
        sequence_dot: 42,
        status: MeshStatus::Accepted as i32,
        error_detail: String::new(),
        receive_timestamp_ns: 1_234_567_890,
    };

    let mut buf = Vec::new();
    ack.encode(&mut buf).unwrap();

    let decoded = MeshAckMessage::decode(&buf[..]).unwrap();
    assert_eq!(
        decoded.ack_message_id,
        "550e8400-e29b-41d4-a716-446655440001"
    );
    assert_eq!(decoded.sequence_dot, 42);
    assert_eq!(decoded.status, MeshStatus::Accepted as i32);
    assert_eq!(decoded.receive_timestamp_ns, 1_234_567_890);
    assert!(decoded.error_detail.is_empty());
}
