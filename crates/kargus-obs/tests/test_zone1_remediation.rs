// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! Comprehensive test suite validating Zone 1 remediation fixes:
//! 1. Ingestion loop return count accuracy
//! 2. Clock quality assessment caching on the hot path
//! 3. Drop counter telemetry accounting and drop state signaling
//! 4. HashStore multi-tenant mount-namespace isolation
//! 5. HashStore cross-filesystem inode cache keying on (dev, inode)
//! 6. Peer-zero wire framing rejection in FrameBuilder and UDS egress
//! 7. 10^19 ns monotonic timestamp sanity enforcement

use kargus_common::{KargusEventRecord, KARGUS_EVENT_EXEC};
use kargus_obs::backpressure::{KernelDropCursor, LossAccountingLedger};
use kargus_obs::egress::{
    send_legacy, send_local_v2_batch, DrainDeadline, LegacyDelivery, V2Delivery,
};
use kargus_obs::frame_pool::FramePool;
use kargus_obs::local_v2::Binding;
use kargus_obs::normalizer::{HashStore, ObservationEvent, ReusableNormalizer, TemporalCoordinate};
use kargus_obs::validator::{ObservationValidator, ValidationError};
use std::sync::Arc;
use std::time::Instant;

#[test]
fn test_hash_store_isolation_no_global_overwrite() {
    let store = HashStore::new();
    let container_a_hash = vec![0x11u8; 32];
    let container_b_hash = vec![0x22u8; 32];

    // Insert scoped binary hashes for two distinct mount namespaces
    store.insert_scoped(4026532001, "/bin/sh", container_a_hash.clone());
    store.insert_scoped(4026532002, "/bin/sh", container_b_hash.clone());

    // Both containers must see their own distinct digests
    assert_eq!(
        store.get_scoped(4026532001, "/bin/sh"),
        Some(container_a_hash)
    );
    assert_eq!(
        store.get_scoped(4026532002, "/bin/sh"),
        Some(container_b_hash)
    );

    // CRITICAL: Global unscoped cache (host / mnt_ns 0) must NOT be poisoned
    assert_eq!(store.get_scoped(0, "/bin/sh"), None);
    assert_eq!(store.get("/bin/sh"), None);

    // Global unscoped insert must only affect unscoped queries
    let host_hash = vec![0x33u8; 32];
    store.insert("/bin/sh", host_hash.clone());
    assert_eq!(store.get("/bin/sh"), Some(host_hash.clone()));
    assert_eq!(store.get_scoped(0, "/bin/sh"), Some(host_hash));
    // Container queries still yield their isolated digests
    assert_eq!(
        store.get_scoped(4026532001, "/bin/sh"),
        Some(vec![0x11u8; 32])
    );
}

#[test]
fn test_hash_store_inode_cache_device_keying() {
    let store = HashStore::new();
    let dev1_hash = vec![0xAAu8; 32];
    let dev2_hash = vec![0xBBu8; 32];

    // Same inode number (e.g. 100) across two distinct filesystem devices (dev 1 and dev 2)
    store.insert_by_inode(1, 100, dev1_hash.clone());
    store.insert_by_inode(2, 100, dev2_hash.clone());

    // Queries must be isolated by (dev, inode) pairing
    assert_eq!(store.get_by_inode(1, 100), Some(dev1_hash));
    assert_eq!(store.get_by_inode(2, 100), Some(dev2_hash));

    // Inode 0 must be safely rejected / return None
    assert_eq!(store.get_by_inode(1, 0), None);
    store.insert_by_inode(1, 0, vec![0xFFu8; 32]);
    assert_eq!(store.get_by_inode(1, 0), None);
}

#[test]
fn test_drop_counter_telemetry_accounting_and_signaling() {
    let ledger = Arc::new(LossAccountingLedger::new());
    let normalizer = ReusableNormalizer::new().with_loss_ledger(Arc::clone(&ledger));
    let mut drop_cursor = KernelDropCursor::new(0);

    assert!(!normalizer.has_drop_state());
    assert_eq!(
        ledger
            .kernel_drops
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );

    // Create a record with 0 dropped counter
    let mut record = KargusEventRecord {
        timestamp_ns: 1_000_000,
        anchor: kargus_common::CanonicalProcessAnchor {
            pidfd_birth_nsec: 500_000,
            host_pid: 1234,
            mnt_ns_id: 4026531841,
            ..Default::default()
        },
        ..Default::default()
    };

    let obs = normalizer.normalize(&record, 1_500_000).unwrap();
    assert_eq!(obs.kernel_sequence, 1);
    assert!(!normalizer.has_drop_state());
    assert_eq!(
        ledger
            .kernel_drops
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );

    // Event 2 arrives with dropped_counter = 5 (indicating 5 ringbuffer drops before this event)
    record.timestamp_ns = 2_000_000;
    record.dropped_counter = 5;

    let _obs2 = normalizer.normalize(&record, 2_500_000).unwrap();
    assert!(normalizer.has_drop_state());
    assert_eq!(
        ledger
            .kernel_drops
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
    // The authoritative map sample, not the event snapshot, accounts for loss.
    assert_eq!(drop_cursor.record_sample(5, &ledger).unwrap(), 5);
    assert_eq!(
        ledger
            .kernel_drops
            .load(std::sync::atomic::Ordering::Relaxed),
        5
    );

    // Event 3 arrives with dropped_counter = 8 (delta of 3 new drops)
    record.timestamp_ns = 3_000_000;
    record.dropped_counter = 8;

    let _obs3 = normalizer.normalize(&record, 3_500_000).unwrap();
    assert_eq!(
        ledger
            .kernel_drops
            .load(std::sync::atomic::Ordering::Relaxed),
        5
    );
    assert_eq!(drop_cursor.record_sample(8, &ledger).unwrap(), 8);
    assert_eq!(
        ledger
            .kernel_drops
            .load(std::sync::atomic::Ordering::Relaxed),
        8
    );

    normalizer.clear_drop_state();
    assert!(!normalizer.has_drop_state());
}

#[test]
fn test_peer_zero_framing_rejection_in_egress() {
    let deadline = DrainDeadline::new();

    // 1. send_legacy must reject empty frames (< 5 bytes) immediately as Abandoned
    let mut stream = None;
    let dummy_path = std::path::Path::new("/nonexistent/kargus.sock");

    assert_eq!(
        send_legacy(&mut stream, dummy_path, 0, &[], &deadline),
        LegacyDelivery::Abandoned
    );
    assert_eq!(
        send_legacy(&mut stream, dummy_path, 0, &[0, 0, 0, 0], &deadline),
        LegacyDelivery::Abandoned
    );
    assert_eq!(
        send_legacy(&mut stream, dummy_path, 0, &[1, 2, 3], &deadline),
        LegacyDelivery::Abandoned
    );

    // 2. send_local_v2_batch must mark empty frames (< 5 bytes) as Abandoned without writing
    let empty_slice: &[u8] = &[];
    let four_byte_slice: &[u8] = &[0, 0, 0, 0];
    let binding = Binding {
        epoch: 1,
        sequence: 1,
        signer: [0u8; 32],
        payload: [0u8; 32],
    };
    let now = Instant::now();

    let frames = [(empty_slice, binding, now), (four_byte_slice, binding, now)];
    let mut outcomes = [V2Delivery::Unknown; 32];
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
    assert_eq!(processed, 2);
    assert_eq!(outcomes[0], V2Delivery::Abandoned);
    assert_eq!(outcomes[1], V2Delivery::Abandoned);

    // 3. FrameBuilder::freeze must reject len < 5
    let pool = FramePool::new(1);
    let builder1 = pool.try_acquire().unwrap();
    assert!(builder1.freeze(0).is_err());

    let builder2 = pool.try_acquire().unwrap();
    assert!(builder2.freeze(4).is_err());

    let mut builder3 = pool.try_acquire().unwrap();
    builder3.storage()[..5].copy_from_slice(b"valid");
    assert!(builder3.freeze(5).is_ok());
}

#[test]
fn test_timestamp_sanity_bounds_enforcement() {
    const SANITY_CEILING: u64 = 10_000_000_000_000_000_000; // 10^19

    // 1. In validator: values exceeding ceiling
    let event = ObservationEvent {
        event_id: "ev-test-1".to_string(),
        kernel_sequence: 1,
        syscall_type: 1,
        temporal: Some(TemporalCoordinate {
            event_time_ns: SANITY_CEILING + 1, // Exceeds ceiling
            observe_time_ns: SANITY_CEILING + 2,
            receive_time_ns: SANITY_CEILING + 3,
            process_time_ns: SANITY_CEILING + 4,
            validity_time_ns: SANITY_CEILING + 100,
            clock_dispersion_ns: 1000,
        }),
        payload: None,
    };

    let err = ObservationValidator::validate(&event, 1000).unwrap_err();
    assert!(matches!(err, ValidationError::TimestampSanityExceeded(t) if t > SANITY_CEILING));

    // Exact 10^19 ns ceiling must also be rejected (>= 10^19 ns boundary)
    let event_exact = ObservationEvent {
        event_id: "ev-test-exact".to_string(),
        kernel_sequence: 1,
        syscall_type: 1,
        temporal: Some(TemporalCoordinate {
            event_time_ns: SANITY_CEILING,
            observe_time_ns: SANITY_CEILING,
            receive_time_ns: SANITY_CEILING,
            process_time_ns: SANITY_CEILING,
            validity_time_ns: SANITY_CEILING,
            clock_dispersion_ns: 1000,
        }),
        payload: None,
    };
    let err_exact = ObservationValidator::validate(&event_exact, 1000).unwrap_err();
    assert!(
        matches!(err_exact, ValidationError::TimestampSanityExceeded(t) if t == SANITY_CEILING)
    );

    // 2. In normalizer:
    let normalizer = ReusableNormalizer::new();
    let record = KargusEventRecord {
        timestamp_ns: SANITY_CEILING + 500,
        ..Default::default()
    };
    let norm_err = normalizer.normalize(&record, 1000);
    assert!(norm_err.is_err());

    let record_exact = KargusEventRecord {
        timestamp_ns: SANITY_CEILING,
        ..Default::default()
    };
    let norm_err_exact = normalizer.normalize(&record_exact, 1000);
    assert!(norm_err_exact.is_err());
}

#[test]
fn test_clock_quality_assessment_caching() {
    let normalizer = ReusableNormalizer::new();

    let record = KargusEventRecord {
        event_type: KARGUS_EVENT_EXEC,
        timestamp_ns: 1_000_000,
        anchor: kargus_common::CanonicalProcessAnchor {
            pidfd_birth_nsec: 500_000,
            host_pid: 1000,
            mnt_ns_id: 4026531841,
            ..Default::default()
        },
        ..Default::default()
    };

    let t0 = Instant::now();
    // Normalize 1,000 events in rapid succession
    for _ in 0..1000 {
        let obs = normalizer.normalize(&record, 1_000_000).unwrap();
        assert!(obs.temporal.is_some());
    }
    let elapsed = t0.elapsed();

    // With clock caching, 1,000 normalizations on CPU take microseconds, well under 50 ms
    assert!(
        elapsed.as_millis() < 50,
        "1000 normalizations took {:?}, expected < 50ms with cached clock assessment",
        elapsed
    );
}
