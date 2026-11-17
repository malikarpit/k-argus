// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # test_durable_delivery_c06_b03.rs
//! Canonical integration test suite for Phase C06 Batch C06-B03:
//! "Complete durable peer delivery and replay history".
//!
//! Enforces:
//! - Separation of outbound-to-peers outbox state from inbound-to-assessor retry state
//! - Persist-before-ACK: synchronous flush and fsync (`sync_data`) before delivery ACK
//! - Crash-safe recovery: automatic truncation of torn writes / partial appends on restart
//! - Queue expiry while queued: expired authority dropped without delivery to assessor or peers
//! - Crash/restart history checker: bounded at-least-once delivery with idempotent receiver admission
//!   and zero forged fresh dots or resurrected authority

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use kargus_mesh::equivocation::AntiEquivocationTracker;
use kargus_mesh::outbox::{
    DurableSpool, InboundAssessorOutbox, OutboundPeerOutbox, HEADER_LEN as SPOOL_HEADER_LEN,
};
use kargus_mesh::types::proto::{EvidenceObject, MeshEvidenceMessage, MeshHeader, SignatureEntry};
use kargus_mesh::validator::{compute_dsse_pae, ReceiverValidator, ValidationError};
use prost::Message;
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::Ordering;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn create_test_key(seed: u8) -> (SigningKey, VerifyingKey) {
    let mut key_bytes = [0u8; 32];
    key_bytes[0] = seed;
    key_bytes[31] = seed;
    let signing_key = SigningKey::from_bytes(&key_bytes);
    let verifying_key = signing_key.verifying_key();
    (signing_key, verifying_key)
}

fn build_test_mesh_frame(
    sender_id: &str,
    recipient_id: &str,
    dot: u64,
    incarnation: u64,
    signing_key: &SigningKey,
    event_id: &str,
    send_time_ns: u64,
) -> Vec<u8> {
    let to = send_time_ns.saturating_sub(20_000);
    let te = to.saturating_sub(10_000);
    let tv = send_time_ns + 10_000_000_000;

    let payload = serde_json::json!({
        "event_id": event_id,
        "host_boot_uuid": "boot-node-sender-01",
        "event_time_ns": te,
        "observe_time_ns": to,
        "validity_time_ns": tv,
        "content": "exec-evidence-payload"
    })
    .to_string()
    .into_bytes();

    let pae = compute_dsse_pae("application/vnd.kargus.observation.v1+json", &payload);
    let sig = signing_key.sign(&pae);

    let evidence = EvidenceObject {
        payload_type: "application/vnd.kargus.observation.v1+json".to_string(),
        payload: payload.clone(),
        signatures: vec![SignatureEntry {
            key_id: sender_id.to_string(),
            sig: sig.to_vec(),
        }],
    };

    let payload_digest = blake3::hash(&payload).as_bytes().to_vec();

    let header = MeshHeader {
        message_id: "550e8400-e29b-41d4-a716-446655440001".to_string(),
        sender_spiffe_id: sender_id.to_string(),
        recipient_spiffe_id: recipient_id.to_string(),
        sequence_dot: dot,
        sender_incarnation: incarnation,
        send_timestamp_ns: send_time_ns,
    };

    let msg = MeshEvidenceMessage {
        header: Some(header),
        evidence: Some(evidence),
        payload_digest,
        trace_id: "trace-c06-b03".to_string(),
    };

    msg.encode_to_vec()
}

#[tokio::test]
async fn test_c06_b03_separate_outbox_vs_retry_spool_isolation() {
    let temp_dir =
        std::path::PathBuf::from("/tmp").join(format!("kargus_c06_b03_sep_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let _ = std::fs::create_dir_all(&temp_dir);

    let inbound_path = temp_dir.join("inbound_assessor.spool");
    let outbound_path = temp_dir.join("outbound_peer.spool");

    let mut inbound_spool = InboundAssessorOutbox::open(&inbound_path, 4096).unwrap();
    let mut outbound_spool = OutboundPeerOutbox::open(&outbound_path, 4096).unwrap();

    // Enqueue to inbound spool
    inbound_spool
        .enqueue(b"inbound-evidence-to-assessor")
        .unwrap();
    assert_eq!(
        inbound_spool.pending_bytes().unwrap(),
        (SPOOL_HEADER_LEN + b"inbound-evidence-to-assessor".len()) as u64
    );
    assert_eq!(outbound_spool.pending_bytes().unwrap(), 0);

    // Enqueue to outbound spool
    outbound_spool
        .enqueue(b"outbound-evidence-to-peer-node")
        .unwrap();
    assert_eq!(
        outbound_spool.pending_bytes().unwrap(),
        (SPOOL_HEADER_LEN + b"outbound-evidence-to-peer-node".len()) as u64
    );

    // Spools are physically isolated
    assert_ne!(inbound_spool.spool_path(), outbound_spool.spool_path());

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn test_c06_b03_persist_before_ack_and_crash_safety() {
    let temp_dir = std::path::PathBuf::from("/tmp")
        .join(format!("kargus_c06_b03_crash_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let _ = std::fs::create_dir_all(&temp_dir);
    let spool_path = temp_dir.join("persist_ack.spool");

    let intact_payload = b"authenticated-evidence-fsynced-record";
    let expected_len = (SPOOL_HEADER_LEN + intact_payload.len()) as u64;

    // 1. Enqueue and verify persist-before-ACK (data must be physically on disk)
    {
        let mut spool = DurableSpool::open(&spool_path, 8192).unwrap();
        spool.enqueue(intact_payload).unwrap();
        // Spool fsyncs before returning Ok(())
        let on_disk_len = std::fs::metadata(&spool_path).unwrap().len();
        assert_eq!(on_disk_len, expected_len);
    }

    // 2. Simulate torn write / process kill mid-append: append corrupted trailing bytes of an in-progress append
    {
        let mut file = OpenOptions::new().append(true).open(&spool_path).unwrap();
        let mut torn_bytes = Vec::with_capacity(31);
        torn_bytes.extend_from_slice(b"KGSP");
        torn_bytes.extend_from_slice(&1u16.to_be_bytes());
        torn_bytes.extend_from_slice(b"ORN_WRITE_CORRUPTION_DATA");
        file.write_all(&torn_bytes).unwrap();
        file.sync_data().unwrap();
    }

    let corrupted_size = std::fs::metadata(&spool_path).unwrap().len();
    assert_eq!(corrupted_size, expected_len + 31);

    // 3. Crash recovery on restart: re-opening the spool must detect the torn write,
    // truncate to the last valid fsynced record boundary, and increment corrupted_truncated counter
    {
        let spool = DurableSpool::open(&spool_path, 8192).unwrap();
        assert_eq!(spool.pending_bytes().unwrap(), expected_len);
        assert_eq!(
            spool
                .metrics()
                .records_corrupted_truncated
                .load(Ordering::Relaxed),
            1
        );
    }

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn test_c06_b03_queue_expiry_dropped_while_queued() {
    let temp_dir =
        std::path::PathBuf::from("/tmp").join(format!("kargus_c06_b03_exp_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let _ = std::fs::create_dir_all(&temp_dir);
    let spool_path = temp_dir.join("expiry.spool");
    let sock_path = temp_dir.join("assessor_mock.sock");

    let mut spool = DurableSpool::open(&spool_path, 8192).unwrap();

    // Record 1: expired authority (expires at t = 100_000 ns)
    spool
        .enqueue_with_expiry(b"stale-expired-authority", 100_000)
        .unwrap();
    // Record 2: valid fresh authority (expires at t = 500_000 ns)
    spool
        .enqueue_with_expiry(b"valid-fresh-authority", 500_000)
        .unwrap();

    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
    let sock_path_str = sock_path.to_str().unwrap().to_string();

    let receiver_task = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut len_buf = [0u8; 4];
        conn.read_exact(&mut len_buf).await.unwrap();
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut buf = vec![0u8; len];
        conn.read_exact(&mut buf).await.unwrap();
        // Send ACK_OK
        conn.write_all(&[0u8; 4]).await.unwrap();
        buf
    });

    // Drain at current time t = 200_000 ns (Record 1 is expired; Record 2 is valid)
    let delivered = spool
        .drain_to_socket_with_time(&sock_path_str, 200_000)
        .await
        .unwrap();

    assert_eq!(delivered, 1, "Only fresh valid record should be delivered");
    let metrics = spool.metrics();
    assert_eq!(metrics.records_expired_dropped.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.records_delivered.load(Ordering::Relaxed), 1);

    let delivered_data = receiver_task.await.unwrap();
    assert_eq!(delivered_data, b"valid-fresh-authority");

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn test_c06_b03_crash_restart_idempotent_admission_history() {
    let temp_dir = std::path::PathBuf::from("/tmp")
        .join(format!("kargus_c06_b03_hist_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let _ = std::fs::create_dir_all(&temp_dir);

    let sender_id = "spiffe://kargus.mesh/node/node-sender";
    let recipient_id = "spiffe://kargus.mesh/node/node-receiver";
    let (signing_key, verifying_key) = create_test_key(42);

    let mut peer_pubkeys = HashMap::new();
    peer_pubkeys.insert(sender_id.to_string(), verifying_key);

    let tracker_dir = temp_dir.join("replay_tracker");
    std::fs::create_dir_all(&tracker_dir).unwrap();
    std::fs::set_permissions(&tracker_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let tracker = AntiEquivocationTracker::open_persistent(&tracker_dir).unwrap();

    let validator = ReceiverValidator::new_with_tracker(
        recipient_id.to_string(),
        peer_pubkeys.clone(),
        10_000_000_000,
        tracker,
    );

    let frame_dot1 = build_test_mesh_frame(
        sender_id,
        recipient_id,
        1,
        1,
        &signing_key,
        "evt-dot-001",
        50_000_000_000,
    );

    // 1. Initial Admission: dot 1 admitted successfully
    let outcome1 = validator.validate_frame(&frame_dot1, sender_id, 100_000_000_000);
    assert!(
        outcome1.is_ok(),
        "Dot 1 must be admitted on first presentation: {:?}",
        outcome1
    );
    let admitted1 = outcome1.unwrap();
    assert_eq!(admitted1.sequence_dot, 1);
    assert!(!admitted1.grants_local_action_authority);

    // 2. Immediate Replay Rejection (in-memory)
    let replay_outcome = validator.validate_frame(&frame_dot1, sender_id, 100_005_000_000);
    assert!(
        matches!(
            replay_outcome.into_result(),
            Err(ValidationError::ReplayDetected { .. })
        ),
        "Replayed frame must be rejected"
    );

    // 3. Simulate Node Crash and Restart:
    // Drop validator and tracker, then re-open from the persistent WAL/snapshot directory
    drop(validator);

    let recovered_tracker = AntiEquivocationTracker::open_persistent(&tracker_dir).unwrap();
    let recovered_validator = ReceiverValidator::new_with_tracker(
        recipient_id.to_string(),
        peer_pubkeys,
        10_000_000_000,
        recovered_tracker,
    );

    // 4. Post-Crash Replay Rejection:
    // Replaying dot 1 after crash MUST still be rejected by recovered persistent state!
    let post_crash_replay =
        recovered_validator.validate_frame(&frame_dot1, sender_id, 100_010_000_000);
    assert!(
        matches!(post_crash_replay.into_result(), Err(ValidationError::ReplayDetected { .. })),
        "Persistent history must survive restart and reject replayed dot 1 without forging fresh authority"
    );

    // 5. Subsequent Fresh Dot 2 Admission:
    let frame_dot2 = build_test_mesh_frame(
        sender_id,
        recipient_id,
        2,
        1,
        &signing_key,
        "evt-dot-002",
        50_001_000_000,
    );
    let outcome2 = recovered_validator.validate_frame(&frame_dot2, sender_id, 100_015_000_000);
    assert!(
        outcome2.is_ok(),
        "Dot 2 must be admitted cleanly after crash recovery: {:?}",
        outcome2
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}
