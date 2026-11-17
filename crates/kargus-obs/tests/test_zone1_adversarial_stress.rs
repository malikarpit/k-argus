// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! Adversarial stress test suite for Zone 1 (`kargus-obs`):
//! Vector 1: Peer-Zero wire framing (<5 bytes rejection in FrameBuilder, egress, and FrameDecoder)
//! Vector 2: Kernel ring buffer drop accounting (sequence jumps, delta accumulation, underflow prevention)
//! Vector 3: HashStore container isolation across concurrent threads and fallback prevention
//! Vector 4: Inode cache device keying (same inode across multiple dev IDs)
//! Vector 5: Timestamp sanity upper bounds (>= 10^19 ns rejection across all temporal points and anchor)

use std::io::Cursor;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use kargus_common::{CanonicalProcessAnchor, KargusEventRecord};
use kargus_obs::backpressure::{KernelDropCursor, LossAccountingLedger};
use kargus_obs::egress::{
    send_legacy, send_local_v2_batch, DrainDeadline, LegacyDelivery, V2Delivery,
    LOCAL_V2_BATCH_SIZE,
};
use kargus_obs::evidence::framing::{DecoderError, FrameDecoder};
use kargus_obs::frame_pool::FramePool;
use kargus_obs::local_v2::Binding;
use kargus_obs::normalizer::{
    HashStore, ObservationEvent, ObservationPayload, ProcessAnchor, ProcessExecutionEvent,
    ReusableNormalizer, TemporalCoordinate,
};
use kargus_obs::validator::{ObservationValidator, ValidationError};

// ============================================================================
// Vector 1: Peer-Zero Wire Framing (<5 bytes rejection)
// ============================================================================

#[test]
fn test_adversarial_peer_zero_framing_rejection() {
    let deadline = DrainDeadline::new();
    let dummy_path = Path::new("/nonexistent/adversarial_uds.sock");
    let mut stream = None;

    // 1. send_legacy must reject all frames with length 0, 1, 2, 3, 4 bytes as Abandoned
    for len in 0..=4 {
        let frame_bytes = vec![0xAAu8; len];
        let outcome = send_legacy(&mut stream, dummy_path, 0, &frame_bytes, &deadline);
        assert_eq!(
            outcome,
            LegacyDelivery::Abandoned,
            "send_legacy failed to reject {}-byte frame as Abandoned",
            len
        );
    }

    // Explicitly test 4-byte frame with length prefix = 0: [0, 0, 0, 0]
    let zero_prefix_frame = [0u8, 0u8, 0u8, 0u8];
    assert_eq!(
        send_legacy(&mut stream, dummy_path, 0, &zero_prefix_frame, &deadline),
        LegacyDelivery::Abandoned,
        "send_legacy permitted 4-byte frame with length prefix = 0"
    );

    // 2. send_local_v2_batch must mark all frames < 5 bytes as Abandoned
    let binding = Binding {
        epoch: 1,
        sequence: 1,
        signer: [0u8; 32],
        payload: [0u8; 32],
    };
    let now = Instant::now();

    let f0: &[u8] = &[];
    let f1: &[u8] = &[0x01];
    let f2: &[u8] = &[0x00, 0x01];
    let f3: &[u8] = &[0x00, 0x00, 0x01];
    let f4_zero_len: &[u8] = &[0x00, 0x00, 0x00, 0x00];
    let f4_nonzero_len: &[u8] = &[0x00, 0x00, 0x00, 0x05]; // claims 5 bytes payload, but total is 4 bytes

    let frames = [
        (f0, binding, now),
        (f1, binding, now),
        (f2, binding, now),
        (f3, binding, now),
        (f4_zero_len, binding, now),
        (f4_nonzero_len, binding, now),
    ];

    let mut outcomes = [V2Delivery::Unknown; LOCAL_V2_BATCH_SIZE];
    let mut stream_v2 = None;
    let mut negotiated = false;

    let processed = send_local_v2_batch(
        &mut stream_v2,
        &mut negotiated,
        dummy_path,
        0,
        &frames,
        &mut outcomes,
        &deadline,
    );

    assert_eq!(processed, frames.len());
    for (i, outcome) in outcomes[..frames.len()].iter().enumerate() {
        assert_eq!(
            *outcome,
            V2Delivery::Abandoned,
            "send_local_v2_batch failed to mark frame {} as Abandoned",
            i
        );
    }

    // 3. FrameBuilder::freeze boundary enforcement
    let pool = FramePool::new(1);
    for len in 0..=4 {
        let builder = pool.try_acquire().expect("pool slot acquire");
        assert!(
            builder.freeze(len).is_err(),
            "FrameBuilder::freeze permitted invalid length {}",
            len
        );
    }

    // Valid length 5 must succeed
    let mut valid_builder = pool.try_acquire().expect("pool slot acquire");
    valid_builder.storage()[..5].copy_from_slice(b"HELLO");
    assert!(
        valid_builder.freeze(5).is_ok(),
        "FrameBuilder::freeze rejected valid length 5"
    );

    // 4. FrameDecoder: length prefix 0 must return DecoderError::EmptyFrame
    let decoder = FrameDecoder::default();
    let zero_len_stream = [0u8, 0u8, 0u8, 0u8];
    let mut cursor = Cursor::new(&zero_len_stream);
    match decoder.read_frame(&mut cursor) {
        Err(DecoderError::EmptyFrame) => {}
        other => panic!("Expected EmptyFrame error, got: {:?}", other),
    }

    // FrameDecoder: incomplete prefix (< 4 bytes) must return UnexpectedEof
    let incomplete_stream = [0u8, 1u8];
    let mut cursor_incomplete = Cursor::new(&incomplete_stream);
    assert!(matches!(
        decoder.read_frame(&mut cursor_incomplete),
        Err(DecoderError::Io(_))
    ));
}

// ============================================================================
// Vector 2: Kernel Ring Buffer Drop Accounting (Sequence Jumps & Deltas)
// ============================================================================

#[test]
fn test_adversarial_drop_counter_sequence_jumps_and_underflow() {
    let ledger = Arc::new(LossAccountingLedger::new());
    let normalizer = ReusableNormalizer::new().with_loss_ledger(Arc::clone(&ledger));
    let mut drop_cursor = KernelDropCursor::new(0);
    // Event snapshots are diagnostic. The corresponding full-width aggregate
    // samples below own these loss deltas and retain the original count oracles.

    let mut record = KargusEventRecord {
        timestamp_ns: 1_000_000,
        anchor: CanonicalProcessAnchor {
            pidfd_birth_nsec: 500_000,
            host_pid: 1234,
            mnt_ns_id: 4026531841,
            ..Default::default()
        },
        dropped_counter: 0,
        ..Default::default()
    };

    // Event 1: dropped_counter = 0 (baseline)
    let _ = normalizer.normalize(&record, 1_500_000).unwrap();
    assert_eq!(ledger.kernel_drops.load(Ordering::Relaxed), 0);
    assert!(!normalizer.has_drop_state());

    // Event 2: sequence jump: 0 -> 5 (delta = 5)
    record.timestamp_ns = 2_000_000;
    record.dropped_counter = 5;
    let _ = normalizer.normalize(&record, 2_500_000).unwrap();
    assert_eq!(ledger.kernel_drops.load(Ordering::Relaxed), 0);
    assert_eq!(drop_cursor.record_sample(5, &ledger).unwrap(), 5);
    assert_eq!(ledger.kernel_drops.load(Ordering::Relaxed), 5);
    assert!(normalizer.has_drop_state());

    // Event 3: sequence jump: 5 -> 100 (delta = 95)
    record.timestamp_ns = 3_000_000;
    record.dropped_counter = 100;
    let _ = normalizer.normalize(&record, 3_500_000).unwrap();
    assert_eq!(ledger.kernel_drops.load(Ordering::Relaxed), 5);
    assert_eq!(drop_cursor.record_sample(100, &ledger).unwrap(), 100);
    assert_eq!(ledger.kernel_drops.load(Ordering::Relaxed), 100);

    // Event 4: sequence jump: 100 -> 1000 (delta = 900)
    record.timestamp_ns = 4_000_000;
    record.dropped_counter = 1000;
    let _ = normalizer.normalize(&record, 4_500_000).unwrap();
    assert_eq!(ledger.kernel_drops.load(Ordering::Relaxed), 100);
    assert_eq!(drop_cursor.record_sample(1000, &ledger).unwrap(), 1000);
    assert_eq!(ledger.kernel_drops.load(Ordering::Relaxed), 1000);

    // Event 5: Duplicate drop counter: 1000 -> 1000 (delta = 0)
    record.timestamp_ns = 5_000_000;
    record.dropped_counter = 1000;
    let _ = normalizer.normalize(&record, 5_500_000).unwrap();
    assert_eq!(drop_cursor.record_sample(1000, &ledger).unwrap(), 1000);
    assert_eq!(
        ledger.kernel_drops.load(Ordering::Relaxed),
        1000,
        "Duplicate drop counter modified total drops"
    );

    // Event 6: Out-of-order drop counter / reset: 1000 -> 500
    // Must NOT underflow to u64::MAX or cause arithmetic overflow panic!
    record.timestamp_ns = 6_000_000;
    record.dropped_counter = 500;
    let _ = normalizer.normalize(&record, 6_500_000).unwrap();
    assert!(drop_cursor.record_sample(500, &ledger).is_err());
    assert_eq!(
        ledger.kernel_drops.load(Ordering::Relaxed),
        1000,
        "Lower dropped_counter caused underflow or invalid decrement"
    );

    // Event 7: Massive jump: 500 (prev was 1000) -> 50,000 (delta = 49,000 from prev 1000)
    record.timestamp_ns = 7_000_000;
    record.dropped_counter = 50_000;
    let _ = normalizer.normalize(&record, 7_500_000).unwrap();
    assert_eq!(ledger.kernel_drops.load(Ordering::Relaxed), 1000);
    assert_eq!(drop_cursor.record_sample(50_000, &ledger).unwrap(), 50_000);
    assert_eq!(
        ledger.kernel_drops.load(Ordering::Relaxed),
        50_000,
        "Large sequence jump miscalculated total drops"
    );

    // Clear drop state and verify
    normalizer.clear_drop_state();
    assert!(!normalizer.has_drop_state());
}

// ============================================================================
// Vector 3: HashStore Container Isolation & Fallback Prevention
// ============================================================================

#[test]
fn test_adversarial_hash_store_container_isolation_and_concurrency() {
    let store = Arc::new(HashStore::new());

    // 1. Fallback Prevention:
    // Host has a binary `/usr/bin/host_only` with host hash.
    let host_hash = vec![0xEEu8; 32];
    store.insert("/usr/bin/host_only", host_hash.clone());

    // Container A (mnt_ns = 4026532001) queries `/usr/bin/host_only` without having inserted it.
    // It MUST return None, and NEVER fall back to host hash!
    assert_eq!(
        store.get_scoped(4026532001, "/usr/bin/host_only"),
        None,
        "Container lookup erroneously fell back to host cache entry!"
    );

    // Container B (mnt_ns = 4026532002) inserts its own `/usr/bin/python`
    let container_b_hash = vec![0xB1u8; 32];
    store.insert_scoped(4026532002, "/usr/bin/python", container_b_hash.clone());

    // Container A queries `/usr/bin/python` -> MUST return None
    assert_eq!(
        store.get_scoped(4026532001, "/usr/bin/python"),
        None,
        "Container A saw Container B's binary hash!"
    );

    // Host queries `/usr/bin/python` -> MUST return None
    assert_eq!(
        store.get("/usr/bin/python"),
        None,
        "Host saw Container B's binary hash!"
    );
    assert_eq!(
        store.get_scoped(0, "/usr/bin/python"),
        None,
        "Host scoped lookup saw Container B's binary hash!"
    );

    // 2. High-concurrency multi-threaded stress test:
    // 16 concurrent threads querying and inserting into different namespaces
    let num_threads = 16;
    let iterations_per_thread = 500;
    let mut handles = Vec::with_capacity(num_threads);

    for thread_idx in 0..num_threads {
        let store_clone = Arc::clone(&store);
        let handle = thread::spawn(move || {
            let mnt_ns_id = if thread_idx == 0 {
                0 // host thread
            } else {
                4026532000 + (thread_idx as u64)
            };

            let expected_hash = vec![(thread_idx as u8) + 1; 32];
            let path = "/shared/bin/executable";

            for _ in 0..iterations_per_thread {
                store_clone.insert_scoped(mnt_ns_id, path, expected_hash.clone());
                let fetched = store_clone.get_scoped(mnt_ns_id, path);
                assert_eq!(
                    fetched,
                    Some(expected_hash.clone()),
                    "Thread {} in mnt_ns {} fetched corrupted or cross-contaminated hash: {:?}",
                    thread_idx,
                    mnt_ns_id,
                    fetched
                );
            }
        });
        handles.push(handle);
    }

    for handle in handles {
        handle
            .join()
            .expect("Worker thread panicked under concurrency stress");
    }

    // Verify all namespaces still maintain their independent digests
    for thread_idx in 0..num_threads {
        let mnt_ns_id = if thread_idx == 0 {
            0
        } else {
            4026532000 + (thread_idx as u64)
        };
        let expected_hash = vec![(thread_idx as u8) + 1; 32];
        assert_eq!(
            store.get_scoped(mnt_ns_id, "/shared/bin/executable"),
            Some(expected_hash),
            "Final integrity check failed for namespace {}",
            mnt_ns_id
        );
    }
}

// ============================================================================
// Vector 4: Inode Cache Device Keying
// ============================================================================

#[test]
fn test_adversarial_inode_cache_device_keying_stress() {
    let store = Arc::new(HashStore::new());
    let target_inode = 999_999;
    let num_devices = 20;

    // Concurrently insert distinct hashes for the same inode number across 20 distinct devices
    let mut handles = Vec::new();
    for dev in 1..=num_devices {
        let store_clone = Arc::clone(&store);
        let handle = thread::spawn(move || {
            let dev_hash = vec![dev as u8; 32];
            for _ in 0..100 {
                store_clone.insert_by_inode(dev as u64, target_inode, dev_hash.clone());
                let retrieved = store_clone.get_by_inode(dev as u64, target_inode);
                assert_eq!(
                    retrieved,
                    Some(dev_hash.clone()),
                    "Device {} got unexpected hash for inode {}",
                    dev,
                    target_inode
                );
            }
        });
        handles.push(handle);
    }

    for handle in handles {
        handle.join().expect("Inode stress thread panicked");
    }

    // Verify all 20 devices preserve distinct hashes for the same inode
    for dev in 1..=num_devices {
        let expected_hash = vec![dev as u8; 32];
        assert_eq!(
            store.get_by_inode(dev as u64, target_inode),
            Some(expected_hash),
            "Cross-device collision detected for dev {} and inode {}",
            dev,
            target_inode
        );
    }

    // Boundary check: Inode 0 must be ignored and return None
    for dev in 1..=num_devices {
        assert_eq!(store.get_by_inode(dev as u64, 0), None);
        store.insert_by_inode(dev as u64, 0, vec![0xFF; 32]);
        assert_eq!(store.get_by_inode(dev as u64, 0), None);
    }
}

// ============================================================================
// Vector 5: Timestamp Sanity Upper Bounds (>= 10^19 ns rejection)
// ============================================================================

#[test]
fn test_adversarial_timestamp_sanity_bounds_stress() {
    const SANITY_CEILING: u64 = 10_000_000_000_000_000_000; // 10^19 ns

    fn make_valid_event() -> ObservationEvent {
        ObservationEvent {
            event_id: "ev-sanity-check".to_string(),
            kernel_sequence: 1,
            syscall_type: 1,
            temporal: Some(TemporalCoordinate {
                event_time_ns: 1_000_000_000,
                observe_time_ns: 1_000_000_100,
                receive_time_ns: 1_000_000_200,
                process_time_ns: 1_000_000_300,
                validity_time_ns: 1_000_001_000,
                clock_dispersion_ns: 50,
            }),
            payload: Some(ObservationPayload::Exec(ProcessExecutionEvent {
                anchor: Some(ProcessAnchor {
                    host_boot_uuid: "11111111-2222-3333-4444-555555555555".to_string(),
                    cgroup_uuid: "123456".to_string(),
                    pidfd_birth_nsec: 500_000_000,
                    host_pid: 1001,
                    mnt_ns_id: 4_026_531_841,
                }),
                binary_path: "/bin/echo".to_string(),
                argv: vec![],
                uid: 1000,
                gid: 1000,
                sha256_binary: vec![],
                exec_flags: 0,
                traversal_uncertainty: false,
                parent_pid: 0,
                parent_anchor: None,
            })),
        }
    }

    // 1. Values exceeding 10^19 ns (e.g. 10^19 + 1 and u64::MAX) must be rejected
    let mut event_exceeding = make_valid_event();
    event_exceeding.temporal.as_mut().unwrap().event_time_ns = SANITY_CEILING + 1;
    event_exceeding.temporal.as_mut().unwrap().observe_time_ns = SANITY_CEILING + 2;
    event_exceeding.temporal.as_mut().unwrap().receive_time_ns = SANITY_CEILING + 3;
    event_exceeding.temporal.as_mut().unwrap().process_time_ns = SANITY_CEILING + 4;
    event_exceeding.temporal.as_mut().unwrap().validity_time_ns = SANITY_CEILING + 100;

    let res = ObservationValidator::validate(&event_exceeding, 1_000_000_200);
    assert!(
        matches!(res, Err(ValidationError::TimestampSanityExceeded(t)) if t > SANITY_CEILING),
        "Expected TimestampSanityExceeded for timestamp > 10^19 ns, got: {:?}",
        res
    );

    // 2. Normalizer rejection for record timestamp exceeding 10^19 ns
    let normalizer = ReusableNormalizer::new();
    let bad_record = KargusEventRecord {
        timestamp_ns: SANITY_CEILING + 1,
        anchor: CanonicalProcessAnchor {
            pidfd_birth_nsec: 500_000,
            host_pid: 1234,
            mnt_ns_id: 4026531841,
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(
        normalizer.normalize(&bad_record, 1_000_000).is_err(),
        "Normalizer permitted record.timestamp_ns > 10^19 ns"
    );

    // 3. CRITICAL BOUNDARY TEST: Exactly 10^19 ns (10_000_000_000_000_000_000)
    // Requirement 5 states: "inject timestamps >= 10^19 ns and verify immediate rejection by the validator"

    // 3a. Exact 10^19 ns in validity_time_ns (with other times strictly less)
    let mut event_validity_10_19 = make_valid_event();
    event_validity_10_19
        .temporal
        .as_mut()
        .unwrap()
        .event_time_ns = SANITY_CEILING - 100;
    event_validity_10_19
        .temporal
        .as_mut()
        .unwrap()
        .observe_time_ns = SANITY_CEILING - 80;
    event_validity_10_19
        .temporal
        .as_mut()
        .unwrap()
        .receive_time_ns = SANITY_CEILING - 60;
    event_validity_10_19
        .temporal
        .as_mut()
        .unwrap()
        .process_time_ns = SANITY_CEILING - 40;
    event_validity_10_19
        .temporal
        .as_mut()
        .unwrap()
        .validity_time_ns = SANITY_CEILING;

    let res_validity_10_19 =
        ObservationValidator::validate(&event_validity_10_19, SANITY_CEILING - 50);
    assert!(
        matches!(res_validity_10_19, Err(ValidationError::TimestampSanityExceeded(t)) if t == SANITY_CEILING),
        "Expected TimestampSanityExceeded for validity_time_ns == 10^19 ns, got: {:?}",
        res_validity_10_19
    );

    // 3b. Exact 10^19 ns in event_time_ns
    let mut event_te_10_19 = make_valid_event();
    event_te_10_19.temporal.as_mut().unwrap().event_time_ns = SANITY_CEILING;
    event_te_10_19.temporal.as_mut().unwrap().observe_time_ns = SANITY_CEILING;
    event_te_10_19.temporal.as_mut().unwrap().receive_time_ns = SANITY_CEILING;
    event_te_10_19.temporal.as_mut().unwrap().process_time_ns = SANITY_CEILING;
    event_te_10_19.temporal.as_mut().unwrap().validity_time_ns = SANITY_CEILING;

    let res_te_10_19 = ObservationValidator::validate(&event_te_10_19, SANITY_CEILING);
    assert!(
        matches!(res_te_10_19, Err(ValidationError::TimestampSanityExceeded(t)) if t == SANITY_CEILING),
        "Expected TimestampSanityExceeded for all temporal points == 10^19 ns, got: {:?}",
        res_te_10_19
    );

    // 3c. Exact 10^19 ns in anchor.pidfd_birth_nsec
    let anchor_boundary = ProcessAnchor {
        host_boot_uuid: "11111111-2222-3333-4444-555555555555".to_string(),
        cgroup_uuid: "123456".to_string(),
        pidfd_birth_nsec: SANITY_CEILING,
        host_pid: 1001,
        mnt_ns_id: 4_026_531_841,
    };
    let anchor_res = ObservationValidator::validate_anchor(&anchor_boundary);
    assert!(
        matches!(anchor_res, Err(ValidationError::TimestampSanityExceeded(t)) if t == SANITY_CEILING),
        "Expected TimestampSanityExceeded for pidfd_birth_nsec == 10^19 ns, got: {:?}",
        anchor_res
    );

    // 3d. Exact 10^19 ns in normalizer record.timestamp_ns
    let exact_10_19_record = KargusEventRecord {
        timestamp_ns: SANITY_CEILING,
        anchor: CanonicalProcessAnchor {
            pidfd_birth_nsec: 500_000,
            host_pid: 1234,
            mnt_ns_id: 4026531841,
            ..Default::default()
        },
        ..Default::default()
    };
    let norm_res_10_19 = normalizer.normalize(&exact_10_19_record, 1_000_000);
    assert!(
        norm_res_10_19.is_err(),
        "ReusableNormalizer permitted record.timestamp_ns == 10^19 ns"
    );
}
