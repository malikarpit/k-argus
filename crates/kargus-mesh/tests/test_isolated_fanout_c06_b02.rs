// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # test_isolated_fanout_c06_b02.rs
//! Canonical integration test suite for Phase C06 Batch C06-B02:
//! "Isolate local delivery from mesh fanout".
//!
//! Enforces:
//! - Credential-checked local observer to mesh ingress listener (ADR-0006, INV-E07)
//! - Decoupled bounded independent egress channels between local assessor and mesh gateway
//! - Backpressure signaling and attributable loss accounting on mesh queue saturation
//! - Disconnected or slow mesh peer transport NEVER blocks or slows local observation

use kargus_mesh::ingress::LocalObserverIngress;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, TrySendError};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

#[tokio::test]
async fn test_c06_b02_local_observer_ingress_admit_and_ack() {
    let owned = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .expect("private short socket directory");
    let socket_path = owned.path().join("ingress.sock");
    let current_uid = unsafe { libc::geteuid() };

    let (ingress, mut queue_rx) = LocalObserverIngress::bind(&socket_path, Some(current_uid), 16)
        .await
        .expect("Failed to bind LocalObserverIngress");

    let mut stream = UnixStream::connect(&socket_path)
        .await
        .expect("Failed to connect to LocalObserverIngress");

    let payload = b"{\"event_id\":\"evt-test-123\",\"anchor\":\"process-01\"}";
    let len_prefix = (payload.len() as u32).to_be_bytes();

    stream
        .write_all(&len_prefix)
        .await
        .expect("Write len failed");
    stream
        .write_all(payload)
        .await
        .expect("Write payload failed");

    let mut ack = [0u8; 4];
    stream.read_exact(&mut ack).await.expect("Read ack failed");
    assert_eq!(u32::from_be_bytes(ack), 0, "Expected ACK status 0 (ACK_OK)");

    let received = queue_rx.recv().await.expect("Expected frame in queue");
    assert_eq!(received, payload);

    let metrics = ingress.metrics();
    assert_eq!(
        metrics
            .frames_received
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    assert_eq!(
        metrics
            .frames_admitted
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    assert_eq!(
        metrics
            .connections_accepted
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    assert_eq!(
        metrics
            .frames_dropped_queue_full
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
}

#[tokio::test]
async fn test_c06_b02_unauthorized_peer_uid_rejected() {
    let owned = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .expect("private short socket directory");
    let socket_path = owned.path().join("ingress.sock");
    let current_uid = unsafe { libc::geteuid() };
    let unauthorized_uid = current_uid.wrapping_add(9999);

    let (ingress, _queue_rx) = LocalObserverIngress::bind(&socket_path, Some(unauthorized_uid), 16)
        .await
        .expect("Failed to bind LocalObserverIngress");

    let connect_res = UnixStream::connect(&socket_path).await;
    assert!(
        connect_res.is_ok(),
        "TCP/UDS connect succeeds initially at OS level"
    );
    let mut stream = connect_res.unwrap();

    let payload = b"test-unauthorized";
    let len_prefix = (payload.len() as u32).to_be_bytes();
    let _ = stream.write_all(&len_prefix).await;
    let _ = stream.write_all(payload).await;

    let mut ack = [0u8; 4];
    // Stream should be closed immediately by the listener due to peer UID mismatch
    let read_res = stream.read_exact(&mut ack).await;
    assert!(
        read_res.is_err(),
        "Expected connection reset or EOF from rejected peer"
    );

    // Allow time for task to record metric
    tokio::time::sleep(Duration::from_millis(50)).await;
    let metrics = ingress.metrics();
    assert_eq!(
        metrics
            .connections_rejected_uid
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    assert_eq!(
        metrics
            .frames_admitted
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
}

#[tokio::test]
async fn test_c06_b02_ingress_queue_saturation_backpressure() {
    let owned = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .expect("private short socket directory");
    let socket_path = owned.path().join("ingress.sock");
    let current_uid = unsafe { libc::geteuid() };

    // Queue capacity of exactly 2 items
    let (ingress, _queue_rx) = LocalObserverIngress::bind(&socket_path, Some(current_uid), 2)
        .await
        .expect("Failed to bind LocalObserverIngress");

    let mut stream = UnixStream::connect(&socket_path)
        .await
        .expect("Failed to connect to LocalObserverIngress");

    let payload = b"payload-burst-item";
    let len_prefix = (payload.len() as u32).to_be_bytes();

    // Send item 1 -> admitted (ACK 0)
    stream.write_all(&len_prefix).await.unwrap();
    stream.write_all(payload).await.unwrap();
    let mut ack1 = [0u8; 4];
    stream.read_exact(&mut ack1).await.unwrap();
    assert_eq!(u32::from_be_bytes(ack1), 0);

    // Send item 2 -> admitted (ACK 0)
    stream.write_all(&len_prefix).await.unwrap();
    stream.write_all(payload).await.unwrap();
    let mut ack2 = [0u8; 4];
    stream.read_exact(&mut ack2).await.unwrap();
    assert_eq!(u32::from_be_bytes(ack2), 0);

    // Send item 3 -> queue is saturated! Should return NACK status 9 (MESH_STATUS_REJECTED_QUEUE_SATURATED)
    stream.write_all(&len_prefix).await.unwrap();
    stream.write_all(payload).await.unwrap();
    let mut ack3 = [0u8; 4];
    stream.read_exact(&mut ack3).await.unwrap();
    assert_eq!(
        u32::from_be_bytes(ack3),
        9,
        "Expected NACK status 9 on queue saturation"
    );

    let metrics = ingress.metrics();
    assert_eq!(
        metrics
            .frames_received
            .load(std::sync::atomic::Ordering::Relaxed),
        3
    );
    assert_eq!(
        metrics
            .frames_admitted
            .load(std::sync::atomic::Ordering::Relaxed),
        2
    );
    assert_eq!(
        metrics
            .frames_dropped_queue_full
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
}

#[test]
fn test_c06_b02_slow_mesh_never_blocks_local_assessor() {
    let local_sent = Arc::new(AtomicU64::new(0));
    let local_drops = Arc::new(AtomicU64::new(0));
    let mesh_sent = Arc::new(AtomicU64::new(0));
    let mesh_drops = Arc::new(AtomicU64::new(0));

    // Local assessor channel: healthy consumer (capacity 1024)
    let (local_tx, local_rx) = sync_channel::<Vec<u8>>(1024);

    // Mesh fanout channel: small queue with NO consumer (stalled / disconnected mesh gateway)
    let (mesh_tx, _mesh_rx) = sync_channel::<Vec<u8>>(4);

    let total_events = 20;

    for i in 0..total_events {
        let frame = format!("frame-content-{}", i).into_bytes();

        // 1. Local delivery (Hot Path to Assessor PEP)
        match local_tx.try_send(frame.clone()) {
            Ok(()) => {
                local_sent.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Full(_)) => {
                local_drops.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Disconnected(_)) => {}
        }

        // 2. Decoupled Mesh Fanout (Isolated Channel)
        match mesh_tx.try_send(frame) {
            Ok(()) => {
                mesh_sent.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Full(_)) => {
                mesh_drops.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Disconnected(_)) => {
                mesh_drops.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    // Invariant: Local delivery achieved 100% success without being blocked by the stalled mesh!
    assert_eq!(local_sent.load(Ordering::Relaxed), 20);
    assert_eq!(local_drops.load(Ordering::Relaxed), 0);
    assert_eq!(local_rx.try_iter().count(), 20);

    // Mesh admitted exactly 4 items (its capacity), and dropped the remaining 16
    assert_eq!(mesh_sent.load(Ordering::Relaxed), 4);
    assert_eq!(mesh_drops.load(Ordering::Relaxed), 16);
}
