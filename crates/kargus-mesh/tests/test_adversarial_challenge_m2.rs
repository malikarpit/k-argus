// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # test_adversarial_challenge_m2.rs
//! Adversarial challenge test suite for Milestone 2 (Phase 2 Complete Reservation & Mesh Durability):
//! - MESH-01 Challenge: Spool append disk I/O errors, typed storage failure, clean retry without replay corruption.
//! - MESH-02 Challenge: Outbound transport disconnects during drain, reconnect, queue drain without event duplication.
//! - MESH-03 Challenge: Injection of expired signed DSSE envelopes (t_v < now), drop before serialization and on peer reconnect as Disposition::Expired.

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use kargus_mesh::admission_work::{AdmissionJournal, Disposition, WorkState};
use kargus_mesh::equivocation::{
    mesh_content_digest, mesh_replay_digest, AntiEquivocationTracker, AuthenticatedAdmission,
    EquivocationError,
};
use kargus_mesh::outbound_work::{LocalObserverIdentity, OutboundPeer, OutboundWorkOwner};
use kargus_mesh::outbox::{DurableSpool, HEADER_LEN as SPOOL_HEADER_LEN};
use kargus_mesh::types::proto::{EvidenceObject, MeshEvidenceMessage, MeshHeader, SignatureEntry};
use kargus_mesh::validator::{compute_dsse_pae, extract_payload_validity_ns};
use prost::Message;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::Ordering;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;

fn create_test_keys(seed: u8) -> (SigningKey, VerifyingKey) {
    let mut key_bytes = [0u8; 32];
    key_bytes[0] = seed;
    key_bytes[31] = seed;
    let signing_key = SigningKey::from_bytes(&key_bytes);
    let verifying_key = signing_key.verifying_key();
    (signing_key, verifying_key)
}

fn build_signed_dsse_envelope(
    sender_id: &str,
    signing_key: &SigningKey,
    event_id: &str,
    validity_time_ns: u64,
) -> (Vec<u8>, Vec<u8>) {
    let payload = serde_json::json!({
        "event_id": event_id,
        "event_time_ns": 10_000_000u64,
        "observe_time_ns": 20_000_000u64,
        "validity_time_ns": validity_time_ns,
        "content": "adversarial-mesh-challenge"
    })
    .to_string()
    .into_bytes();

    let mime = "application/vnd.kargus.observation.v1+json";
    let pae = compute_dsse_pae(mime, &payload);
    let sig = signing_key.sign(&pae).to_bytes().to_vec();

    let evidence = EvidenceObject {
        payload_type: mime.to_string(),
        payload: payload.clone(),
        signatures: vec![SignatureEntry {
            key_id: sender_id.to_string(),
            sig,
        }],
    };

    let mut envelope_bytes = Vec::new();
    evidence.encode(&mut envelope_bytes).unwrap();
    (payload, envelope_bytes)
}

fn build_mesh_message(
    sender_id: &str,
    recipient_id: &str,
    dot: u64,
    signing_key: &SigningKey,
    event_id: &str,
    validity_time_ns: u64,
) -> MeshEvidenceMessage {
    let (payload, _) =
        build_signed_dsse_envelope(sender_id, signing_key, event_id, validity_time_ns);
    let mime = "application/vnd.kargus.observation.v1+json";
    let pae = compute_dsse_pae(mime, &payload);
    let sig = signing_key.sign(&pae).to_bytes().to_vec();

    let evidence = EvidenceObject {
        payload_type: mime.to_string(),
        payload: payload.clone(),
        signatures: vec![SignatureEntry {
            key_id: sender_id.to_string(),
            sig,
        }],
    };

    let payload_digest = blake3::hash(&payload).as_bytes().to_vec();

    MeshEvidenceMessage {
        header: Some(MeshHeader {
            message_id: format!("msg-adv-{dot}"),
            sender_spiffe_id: sender_id.to_string(),
            recipient_spiffe_id: recipient_id.to_string(),
            sequence_dot: dot,
            sender_incarnation: 1,
            send_timestamp_ns: 25_000_000,
        }),
        evidence: Some(evidence),
        payload_digest,
        trace_id: format!("trace-adv-{dot}"),
    }
}

// =========================================================================
// MESH-01 Challenges: Spool append I/O failures, typed errors, retryability
// =========================================================================

#[test]
fn challenge_m01_spool_append_disk_io_error_typed_and_retry() {
    let temp_dir = tempfile::tempdir().unwrap();
    let spool_path = temp_dir.path().join("io_fail.spool");

    let mut spool = DurableSpool::open(&spool_path, 8192).expect("open spool");
    spool
        .enqueue(b"first-valid-record")
        .expect("first append ok");

    let first_len = spool.pending_bytes().unwrap();
    assert_eq!(
        first_len,
        (SPOOL_HEADER_LEN + b"first-valid-record".len()) as u64
    );

    // Simulate disk I/O error by marking the spool file read-only (0o400)
    fs::set_permissions(&spool_path, fs::Permissions::from_mode(0o400)).unwrap();

    // Attempt append under read-only permissions: must return typed PermissionDenied error
    let err = spool.enqueue(b"second-refused-record").unwrap_err();
    assert_eq!(
        err.kind(),
        ErrorKind::PermissionDenied,
        "Expected typed PermissionDenied on write to read-only spool, got {:?}",
        err.kind()
    );

    // Verify spool on disk was not corrupted or modified
    fs::set_permissions(&spool_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        spool.pending_bytes().unwrap(),
        first_len,
        "Spool length must remain unchanged after failed append"
    );

    // Retry append after storage permissions restored: must succeed cleanly
    spool
        .enqueue(b"second-refused-record")
        .expect("retry append must succeed");
    let second_len = spool.pending_bytes().unwrap();
    assert_eq!(
        second_len,
        first_len + (SPOOL_HEADER_LEN + b"second-refused-record".len()) as u64
    );

    // Reopen spool and ensure both records exist intact
    drop(spool);
    let reopened = DurableSpool::open(&spool_path, 8192).expect("reopen spool");
    assert_eq!(reopened.pending_bytes().unwrap(), second_len);
}

#[test]
fn challenge_m01_admission_journal_storage_refusal_leaves_sequence_dot_retryable() {
    let temp_dir = tempfile::tempdir().unwrap();
    let replay_dir = temp_dir.path().join("replay");
    let work_dir = temp_dir.path().join("work");
    fs::create_dir_all(&replay_dir).unwrap();
    fs::create_dir_all(&work_dir).unwrap();
    fs::set_permissions(&replay_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&work_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let tracker = AntiEquivocationTracker::open_persistent(&replay_dir).unwrap();
    let mut journal = AdmissionJournal::open(&work_dir, [7; 32], 8192).unwrap();

    let peer = "spiffe://kargus.mesh/node/adversarial-sender";
    let (key, _) = create_test_keys(1);
    let msg = build_mesh_message(
        peer,
        "spiffe://kargus.mesh/node/local",
        1,
        &key,
        "event-01",
        100_000_000,
    );
    let ev = msg.evidence.as_ref().unwrap();
    let content = mesh_content_digest(&ev.payload_type, &ev.payload);

    let admission = || AuthenticatedAdmission {
        peer_id: peer,
        slot: 1,
        content_digest: content,
        replay_digest: mesh_replay_digest(&content),
        message: &msg,
        detected_timestamp_ns: 25_000_000,
    };

    let replay_wal = replay_dir.join("mesh-replay.wal");
    let before_replay = fs::read(&replay_wal).unwrap();

    // 1. Induce disk storage refusal on admission journal WAL
    let journal_wal = work_dir.join("admission-work.wal");
    fs::set_permissions(&journal_wal, fs::Permissions::from_mode(0o400)).unwrap();

    let outcome = tracker.observe_authenticated_with_commit(admission(), || {
        journal
            .append(content, b"context-data", &msg.encode_to_vec())
            .map(|_| ())
    });

    // Must return typed PersistenceUnavailable error
    assert!(
        matches!(outcome, Err(EquivocationError::PersistenceUnavailable)),
        "Must return typed PersistenceUnavailable on disk append refusal, got {:?}",
        outcome
    );

    // Verify replay WAL was NOT committed/corrupted
    assert_eq!(
        fs::read(&replay_wal).unwrap(),
        before_replay,
        "Replay state must NOT be committed when storage refusal occurs"
    );

    // 2. Restore permissions and reopen journal (recovering from poisoned state)
    drop(journal);
    fs::set_permissions(&journal_wal, fs::Permissions::from_mode(0o600)).unwrap();
    let mut journal = AdmissionJournal::open(&work_dir, [7; 32], 8192).unwrap();

    // 3. Sender retries EXACT SAME sequence dot and message: MUST SUCCEED
    let retry_outcome = tracker.observe_authenticated_with_commit(admission(), || {
        journal
            .append(content, b"context-data", &msg.encode_to_vec())
            .map(|_| ())
    });
    assert!(
        retry_outcome.is_ok(),
        "Sender retry must succeed cleanly after storage failure restored: {:?}",
        retry_outcome
    );

    let after_replay = fs::read(&replay_wal).unwrap();
    assert!(
        after_replay.len() > before_replay.len(),
        "Replay WAL must now reflect committed dot"
    );

    // 4. Duplicate attempt of the same dot: MUST be rejected as replay
    let dup_called = std::cell::Cell::new(false);
    let dup_outcome = tracker.observe_authenticated_with_commit(admission(), || {
        dup_called.set(true);
        Ok(())
    });
    assert!(
        matches!(dup_outcome, Err(EquivocationError::ReplayDetected(_))),
        "Duplicate sequence dot must be rejected as ReplayDetected, got {:?}",
        dup_outcome
    );
    assert!(
        !dup_called.get(),
        "Duplicate retry must never invoke commit callback"
    );

    // 5. Conflicting attempt with SAME dot but DIFFERENT payload: MUST be rejected as equivocation
    let msg_conflict = build_mesh_message(
        peer,
        "spiffe://kargus.mesh/node/local",
        1,
        &key,
        "event-CONFLICT",
        100_000_000,
    );
    let ev_conflict = msg_conflict.evidence.as_ref().unwrap();
    let content_conflict = mesh_content_digest(&ev_conflict.payload_type, &ev_conflict.payload);
    let conflict_admission = AuthenticatedAdmission {
        peer_id: peer,
        slot: 1,
        content_digest: content_conflict,
        replay_digest: mesh_replay_digest(&content_conflict),
        message: &msg_conflict,
        detected_timestamp_ns: 25_000_000,
    };
    let conflict_outcome = tracker.observe_authenticated_with_commit(conflict_admission, || Ok(()));
    assert!(
        matches!(conflict_outcome, Err(EquivocationError::EquivocationDetected { .. })),
        "Conflicting payload on committed sequence dot must be rejected as EquivocationDetected, got {:?}",
        conflict_outcome
    );
}

// =========================================================================
// MESH-02 Challenges: Transport drop, reconnection, and drain deduplication
// =========================================================================

#[tokio::test]
async fn challenge_m02_outbound_transport_drop_reconnect_drain_no_duplication() {
    let temp_dir = tempfile::tempdir().unwrap();
    let spool_path = temp_dir.path().join("drain_reconnect.spool");
    let sock_path = temp_dir.path().join("peer_consumer.sock");

    let mut spool = DurableSpool::open(&spool_path, 8192).expect("open spool");

    let rec1 = b"event-record-alpha-001";
    let rec2 = b"event-record-beta-002";
    let rec3 = b"event-record-gamma-003";

    spool.enqueue_with_expiry(rec1, 10_000_000_000).unwrap();
    spool.enqueue_with_expiry(rec2, 10_000_000_000).unwrap();
    spool.enqueue_with_expiry(rec3, 10_000_000_000).unwrap();

    let initial_pending = spool.pending_bytes().unwrap();
    assert!(initial_pending > 0);

    let sock_str = sock_path.to_str().unwrap().to_string();

    // --- Phase 1: Transport drop after delivering exactly Record 1 ---
    let listener_1 = UnixListener::bind(&sock_path).unwrap();
    let session_1_task = tokio::spawn(async move {
        let (mut conn, _) = listener_1.accept().await.unwrap();
        // Read Record 1 length prefix
        let mut len_buf = [0u8; 4];
        conn.read_exact(&mut len_buf).await.unwrap();
        let len1 = u32::from_be_bytes(len_buf) as usize;
        let mut data1 = vec![0u8; len1];
        conn.read_exact(&mut data1).await.unwrap();
        // Send ACK for Record 1
        conn.write_all(&[0u8; 4]).await.unwrap();

        // ABRUPT TRANSPORT DROP: Close the connection before reading/acking Record 2
        drop(conn);
        data1
    });

    let delivered_1 = spool
        .drain_to_socket_with_time(&sock_str, 100_000)
        .await
        .unwrap();
    assert_eq!(
        delivered_1, 1,
        "Phase 1 must deliver exactly 1 record before connection drop"
    );

    let rec1_received = session_1_task.await.unwrap();
    assert_eq!(
        &rec1_received, rec1,
        "Received record 1 must match exact payload"
    );

    // Verify spool retained only remaining un-ACKed records (Record 2 and Record 3)
    let remaining_pending = spool.pending_bytes().unwrap();
    let expected_remaining = (SPOOL_HEADER_LEN + rec2.len() + SPOOL_HEADER_LEN + rec3.len()) as u64;
    assert_eq!(
        remaining_pending, expected_remaining,
        "Spool must retain exactly records 2 and 3"
    );

    // Clean up socket for reconnect
    let _ = fs::remove_file(&sock_path);

    // --- Phase 2: Peer Reconnection & Queue Drain ---
    let listener_2 = UnixListener::bind(&sock_path).unwrap();
    let session_2_task = tokio::spawn(async move {
        let (mut conn, _) = listener_2.accept().await.unwrap();
        let mut received = Vec::new();

        for _ in 0..2 {
            let mut len_buf = [0u8; 4];
            if conn.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut data = vec![0u8; len];
            conn.read_exact(&mut data).await.unwrap();
            conn.write_all(&[0u8; 4]).await.unwrap();
            received.push(data);
        }
        received
    });

    let delivered_2 = spool
        .drain_to_socket_with_time(&sock_str, 100_000)
        .await
        .unwrap();
    assert_eq!(
        delivered_2, 2,
        "Phase 2 must deliver remaining 2 records upon reconnection"
    );

    let rec2_3_received = session_2_task.await.unwrap();
    assert_eq!(rec2_3_received.len(), 2);
    assert_eq!(
        &rec2_3_received[0], rec2,
        "Record 2 received on reconnect without duplication"
    );
    assert_eq!(
        &rec2_3_received[1], rec3,
        "Record 3 received on reconnect without duplication"
    );

    // Spool must now be completely drained
    assert_eq!(
        spool.pending_bytes().unwrap(),
        0,
        "Spool must be empty after full drain"
    );
    assert_eq!(spool.metrics().records_delivered.load(Ordering::Relaxed), 3);
}

// =========================================================================
// MESH-03 Challenges: Expired DSSE envelopes dropped as Disposition::Expired
// =========================================================================

#[test]
fn challenge_m03_envelope_expiry_extraction_oracle() {
    let (key, _) = create_test_keys(9);

    // 1. Inner payload with validity_time_ns = 50_000
    let (payload_bytes, envelope_bytes) =
        build_signed_dsse_envelope("spiffe://kargus.mesh/node/node-a", &key, "ev-01", 50_000);

    let extracted_from_payload = extract_payload_validity_ns(&payload_bytes);
    assert_eq!(
        extracted_from_payload, 50_000,
        "extract_payload_validity_ns must correctly extract t_v from inner JSON payload"
    );

    // 2. What happens if extract_payload_validity_ns is called directly on serialized EvidenceObject?
    let extracted_from_envelope = extract_payload_validity_ns(&envelope_bytes);
    eprintln!(
        "[ORACLE] extract_payload_validity_ns(&envelope_bytes) = {}",
        extracted_from_envelope
    );
    // Empirical observation: envelope_bytes is a protobuf EvidenceObject.
    // Calling extract_payload_validity_ns(&envelope_bytes) directly without extracting payload yields 0!
    assert_eq!(
        extracted_from_envelope, 0,
        "Confirmed gap: extract_payload_validity_ns does not parse EvidenceObject outer protobuf, returning 0"
    );
}

#[tokio::test]
async fn challenge_m03_spool_enqueue_signed_dsse_envelope_gap() {
    let temp_dir = tempfile::tempdir().unwrap();
    let spool_path = temp_dir.path().join("gap.spool");
    let sock_path = temp_dir.path().join("gap_consumer.sock");

    let mut spool = DurableSpool::open(&spool_path, 8192).expect("open spool");
    let (key, _) = create_test_keys(4);

    // Build an expired signed DSSE envelope (t_v = 50_000 ns)
    let (_, env_expired_bytes) =
        build_signed_dsse_envelope("spiffe://kargus.mesh/node/node-a", &key, "gap-01", 50_000);

    // Worker's implementation: calling spool.enqueue(envelope_bytes)
    // Worker claimed this extracts t_v from the signed envelope:
    spool.enqueue(&env_expired_bytes).unwrap();

    let listener = UnixListener::bind(&sock_path).unwrap();
    let sock_str = sock_path.to_str().unwrap().to_string();

    let consumer_task = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut len_buf = [0u8; 4];
        conn.read_exact(&mut len_buf).await.unwrap();
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut buf = vec![0u8; len];
        conn.read_exact(&mut buf).await.unwrap();
        conn.write_all(&[0u8; 4]).await.unwrap();
        buf
    });

    // Drain at current time t = 100_000 ns (expired if t_v was bound!)
    let delivered = spool
        .drain_to_socket_with_time(&sock_str, 100_000)
        .await
        .unwrap();

    // EMPIRICAL CHALLENGE FINDING:
    // Because extract_payload_validity_ns only parses raw payload, passing envelope_bytes
    // results in expiry_ns = 0 in the spool header, so the expired envelope is DELIVERED instead of DROPPED!
    assert_eq!(
        delivered, 1,
        "Empirical finding: spool.enqueue(&envelope_bytes) failed to drop expired envelope because expiry was 0"
    );
    let metrics = spool.metrics();
    assert_eq!(
        metrics.records_expired_dropped.load(Ordering::Relaxed),
        0,
        "Metric records_expired_dropped remained 0 because t_v was not extracted from outer EvidenceObject"
    );
    let delivered_data = consumer_task.await.unwrap();
    assert_eq!(delivered_data, env_expired_bytes);
}

#[tokio::test]
async fn challenge_m03_spool_outbox_expired_dsse_envelope_drop_on_drain() {
    let temp_dir = tempfile::tempdir().unwrap();
    let spool_path = temp_dir.path().join("expiry_drain.spool");
    let sock_path = temp_dir.path().join("assessor_expiry.sock");

    let mut spool = DurableSpool::open(&spool_path, 8192).expect("open spool");

    let (key, _) = create_test_keys(3);

    // Envelope 1: EXPIRED (validity t_v = 50_000 ns, test drain time = 100_000 ns)
    let (_, env_expired) =
        build_signed_dsse_envelope("spiffe://kargus.mesh/node/node-a", &key, "exp-01", 50_000);
    // Envelope 2: FRESH/VALID (validity t_v = 500_000 ns, test drain time = 100_000 ns)
    let (_, env_fresh) = build_signed_dsse_envelope(
        "spiffe://kargus.mesh/node/node-a",
        &key,
        "fresh-02",
        500_000,
    );
    // Envelope 3: INDEFINITE (validity t_v = 0)
    let (_, env_indefinite) =
        build_signed_dsse_envelope("spiffe://kargus.mesh/node/node-a", &key, "indef-03", 0);

    // Enqueue with explicit t_v derived from DSSE envelope payload
    spool.enqueue_with_expiry(&env_expired, 50_000).unwrap();
    spool.enqueue_with_expiry(&env_fresh, 500_000).unwrap();
    spool.enqueue_with_expiry(&env_indefinite, 0).unwrap();

    let initial_pending = spool.pending_bytes().unwrap();
    assert!(initial_pending > 0);

    let listener = UnixListener::bind(&sock_path).unwrap();
    let sock_str = sock_path.to_str().unwrap().to_string();

    let consumer_task = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut delivered = Vec::new();
        loop {
            let mut len_buf = [0u8; 4];
            if conn.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut buf = vec![0u8; len];
            conn.read_exact(&mut buf).await.unwrap();
            conn.write_all(&[0u8; 4]).await.unwrap();
            delivered.push(buf);
        }
        delivered
    });

    // Drain at current time t = 100_000 ns:
    // - Envelope 1 (t_v = 50_000) is EXPIRED: MUST BE DROPPED
    // - Envelope 2 (t_v = 500_000) is ACTIVE: MUST BE DELIVERED
    // - Envelope 3 (t_v = 0) is INDEFINITE: MUST BE DELIVERED
    let delivered_count = spool
        .drain_to_socket_with_time(&sock_str, 100_000)
        .await
        .unwrap();
    assert_eq!(
        delivered_count, 2,
        "Must deliver exactly 2 valid envelopes (expired envelope dropped)"
    );

    let metrics = spool.metrics();
    assert_eq!(
        metrics.records_expired_dropped.load(Ordering::Relaxed),
        1,
        "records_expired_dropped metric must increment by 1"
    );
    assert_eq!(
        metrics.records_delivered.load(Ordering::Relaxed),
        2,
        "records_delivered metric must increment by 2"
    );

    let delivered_data = consumer_task.await.unwrap();
    assert_eq!(delivered_data.len(), 2);
    assert_eq!(
        delivered_data[0], env_fresh,
        "Envelope 2 delivered without corruption"
    );
    assert_eq!(
        delivered_data[1], env_indefinite,
        "Envelope 3 delivered without corruption"
    );

    // Spool on disk must have discarded the expired envelope and truncated the delivered ones
    assert_eq!(
        spool.pending_bytes().unwrap(),
        0,
        "Spool must be empty after drain"
    );
}

#[test]
fn challenge_m03_outbound_work_owner_expired_attempt_disposition() {
    let temp_dir = tempfile::tempdir().unwrap();
    let work_path = temp_dir.path().join("outbound_work");
    fs::create_dir_all(&work_path).unwrap();
    fs::set_permissions(&work_path, fs::Permissions::from_mode(0o700)).unwrap();

    let node_sender = "spiffe://kargus.mesh/node/sender-node";
    let node_peer = "spiffe://kargus.mesh/node/peer-node";
    let (key, pubkey) = create_test_keys(7);
    let (_, peer_pubkey) = create_test_keys(8);

    let (_payload, dsse_env) =
        build_signed_dsse_envelope(node_sender, &key, "expired-event", 50_000);

    let uid = unsafe { libc::geteuid() };
    let owner = OutboundWorkOwner::open_for_delivery(
        &work_path,
        node_sender,
        LocalObserverIdentity {
            identity: node_sender.to_string(),
            uid,
            public_key: pubkey,
        },
        vec![OutboundPeer {
            identity: node_peer.to_string(),
            address: "127.0.0.1:9090".parse().unwrap(),
            public_key: peer_pubkey,
        }],
        [1; 16],
        1024 * 1024,
    )
    .expect("open outbound owner");

    // Admit new work into outbound owner
    let admitted = owner.admit(uid, &dsse_env, 200).unwrap();
    assert_eq!(admitted.state, WorkState::Pending);
    assert_eq!(owner.pending_count().unwrap(), 1); // 1 pending parent work item

    let attempt = owner
        .next_pending_attempt_for_peer(node_peer)
        .unwrap()
        .expect("must have pending attempt");
    assert_eq!(attempt.recipient_identity, node_peer);

    // Retiring attempt with record_attempt_expired (MESH-03)
    let outcome = owner
        .record_attempt_expired(
            &attempt.recipient_identity,
            &attempt.message_id,
            attempt.sequence_dot,
        )
        .unwrap();
    assert_eq!(outcome, kargus_mesh::outbound_attempt::AckOutcome::Recorded);

    // After expiration retirement:
    // 1. Pending count drops to 0 (parent and attempt both retired)
    assert_eq!(
        owner.pending_count().unwrap(),
        0,
        "All work must be retired after attempt expiry"
    );

    // 2. next_pending_attempt_for_peer returns None (never delivered live)
    assert!(
        owner
            .next_pending_attempt_for_peer(node_peer)
            .unwrap()
            .is_none(),
        "Expired attempt must not be returned for delivery"
    );

    // 3. Re-admitting the same work reports already_owned with Disposition::Expired
    let readmit = owner.admit(uid, &dsse_env, 200).unwrap();
    assert!(readmit.already_owned);
    assert_eq!(
        readmit.state,
        WorkState::Terminal(Disposition::Expired),
        "Terminal state must be recorded as Disposition::Expired"
    );

    // 4. Crash-safety / Restart recovery: Reopening owner preserves terminal state
    drop(owner);
    let recovered_owner = OutboundWorkOwner::open_for_delivery(
        &work_path,
        node_sender,
        LocalObserverIdentity {
            identity: node_sender.to_string(),
            uid,
            public_key: pubkey,
        },
        vec![OutboundPeer {
            identity: node_peer.to_string(),
            address: "127.0.0.1:9090".parse().unwrap(),
            public_key: peer_pubkey,
        }],
        [1; 16],
        1024 * 1024,
    )
    .expect("reopen outbound owner");

    assert_eq!(recovered_owner.pending_count().unwrap(), 0);
    assert!(recovered_owner
        .next_pending_attempt_for_peer(node_peer)
        .unwrap()
        .is_none());
    let readmit_recovered = recovered_owner.admit(uid, &dsse_env, 200).unwrap();
    assert_eq!(
        readmit_recovered.state,
        WorkState::Terminal(Disposition::Expired)
    );
}
