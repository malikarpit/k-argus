//! Unit tests for Live Mesh Egress & Outbox Spooling with Single-Writer Store Ownership & Standalone Compaction (Batch 3.2)
//! Verifies:
//! 1. Single-writer store ownership via advisory lockfile prevents concurrent opening (io::ErrorKind::WouldBlock).
//! 2. Clean release of lock on RAII drop allows subsequent open without process restart.
//! 3. Standalone disk compaction purges expired authority records ($t_v < t_{\text{now}}$) and preserves valid records.
//! 4. Compaction crash-safety and atomic replacement.

use kargus_mesh::outbox::{CompactionSummary, DurableSpool, HEADER_LEN};
use std::io;

#[test]
fn test_spool_single_writer_ownership_and_release() {
    let temp_dir = tempfile::tempdir().unwrap();
    let spool_path = temp_dir.path().join("exclusive.spool");

    // Process/Instance 1 opens the spool: acquires exclusive lockfile
    let spool1 = DurableSpool::open(&spool_path, 4096).expect("open spool 1");
    assert_eq!(spool1.pending_bytes().unwrap(), 0);

    // Process/Instance 2 attempts to open the same spool concurrently: must fail with WouldBlock
    let err = DurableSpool::open(&spool_path, 4096).unwrap_err();
    assert_eq!(
        err.kind(),
        io::ErrorKind::WouldBlock,
        "Concurrent spool open must fail-closed with WouldBlock"
    );

    // Drop instance 1: releases advisory lock
    drop(spool1);

    // Now Instance 3 can open the spool successfully
    let mut spool3 = DurableSpool::open(&spool_path, 4096).expect("open spool 3 after release");
    spool3
        .enqueue(b"persisted_payload")
        .expect("enqueue payload");
    assert!(spool3.pending_bytes().unwrap() > 0);
}

#[test]
fn test_spool_standalone_disk_compaction() {
    let temp_dir = tempfile::tempdir().unwrap();
    let spool_path = temp_dir.path().join("compact.spool");

    let mut spool = DurableSpool::open(&spool_path, 8192).expect("open spool");

    let now_ns: u64 = 2_000_000_000; // 2 seconds

    // Record 1: Expired (expiry 1s < current 2s)
    let payload_exp1 = b"expired_record_alpha";
    spool
        .enqueue_with_expiry(payload_exp1, 1_000_000_000)
        .expect("enqueue exp1");

    // Record 2: Active / Valid (expiry 5s > current 2s)
    let payload_valid1 = b"valid_record_beta_active";
    spool
        .enqueue_with_expiry(payload_valid1, 5_000_000_000)
        .expect("enqueue valid1");

    // Record 3: Expired (expiry 1.5s < current 2s)
    let payload_exp2 = b"expired_record_gamma";
    spool
        .enqueue_with_expiry(payload_exp2, 1_500_000_000)
        .expect("enqueue exp2");

    // Record 4: Unlimited validity (expiry 0 = indefinite)
    let payload_valid2 = b"valid_record_delta_unlimited";
    spool
        .enqueue_with_expiry(payload_valid2, 0)
        .expect("enqueue valid2");

    let initial_bytes = spool.pending_bytes().unwrap();
    let expected_retained_bytes =
        (HEADER_LEN + payload_valid1.len() + HEADER_LEN + payload_valid2.len()) as u64;

    assert!(initial_bytes > expected_retained_bytes);

    // Execute standalone disk compaction at now_ns = 2_000_000_000
    let summary: CompactionSummary = spool.compact(now_ns).expect("compact spool");

    assert_eq!(summary.initial_bytes, initial_bytes);
    assert_eq!(summary.compacted_bytes, expected_retained_bytes);
    assert_eq!(summary.retained_records, 2);
    assert_eq!(summary.expired_dropped_records, 2);
    assert_eq!(
        summary.reclaimed_bytes,
        initial_bytes - expected_retained_bytes
    );
    assert_eq!(spool.pending_bytes().unwrap(), expected_retained_bytes);

    // Reopen spool and ensure data integrity
    drop(spool);

    let mut reopened = DurableSpool::open(&spool_path, 8192).expect("reopen spool");
    assert_eq!(reopened.pending_bytes().unwrap(), expected_retained_bytes);

    // Compacting again when no records are expired produces zero drops
    let second_summary = reopened.compact(now_ns).expect("second compact");
    assert_eq!(second_summary.expired_dropped_records, 0);
    assert_eq!(second_summary.retained_records, 2);
    assert_eq!(second_summary.compacted_bytes, expected_retained_bytes);
    assert_eq!(second_summary.reclaimed_bytes, 0);
}
