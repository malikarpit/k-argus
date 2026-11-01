//! OI-13 / ENG-02-B03: independent event snapshots never own aggregate loss.
//! These are native component tests, not Linux ring-overflow qualification.
use kargus_common::{
    CanonicalProcessAnchor, KargusEventRecord, KARGUS_EVENT_EXEC, KARGUS_EVENT_MAGIC,
};
use kargus_obs::{
    backpressure::{KernelDropCursor, LossAccountingLedger},
    normalizer::ReusableNormalizer,
};
use std::sync::{atomic::Ordering, Arc};

fn record(snapshot: u32) -> KargusEventRecord {
    KargusEventRecord {
        magic: KARGUS_EVENT_MAGIC,
        event_type: KARGUS_EVENT_EXEC,
        timestamp_ns: 100,
        observe_time_ns: 110,
        dropped_counter: snapshot,
        anchor: CanonicalProcessAnchor {
            host_boot_uuid: [1; 16],
            cgroup_uuid: [2; 16],
            pidfd_birth_nsec: 50,
            host_pid: 4321,
            mnt_ns_id: 1234,
            ..Default::default()
        },
        ..Default::default()
    }
}

#[test]
fn event_snapshot_and_aggregate_map_sample_count_the_same_three_drops_once() {
    let ledger = Arc::new(LossAccountingLedger::new());
    let normalizer = ReusableNormalizer::new().with_loss_ledger(Arc::clone(&ledger));
    ledger.record_kernel_batch(1, 0);
    normalizer.normalize(&record(3), 120).unwrap();
    assert!(normalizer.has_drop_state());
    assert_eq!(ledger.kernel_drops.load(Ordering::Relaxed), 0);
    let mut cursor = KernelDropCursor::new(0);
    assert_eq!(cursor.record_sample(3, &ledger).unwrap(), 3);
    assert_eq!(ledger.kernel_drops.load(Ordering::Relaxed), 3);
    assert_eq!(ledger.total_loss(), 3);
    assert!(ledger.is_kernel_accounting_closed(4));
    assert_eq!(
        ledger.kernel_drop_snapshot_records.load(Ordering::Relaxed),
        1
    );
}

#[test]
fn prior_loss_and_cpu_local_snapshot_order_cannot_change_the_run_total() {
    let ledger = Arc::new(LossAccountingLedger::new());
    let normalizer = ReusableNormalizer::new().with_loss_ledger(Arc::clone(&ledger));
    let mut cursor = KernelDropCursor::new(100);
    // A cumulative snapshot can include old loss, another CPU's smaller count,
    // or truncated low bits. None establishes a new aggregate loss delta.
    for snapshot in [90, 4, 2, 0, u32::MAX, 1] {
        ledger.record_kernel_batch(1, 0);
        normalizer.normalize(&record(snapshot), 120).unwrap();
        assert_eq!(ledger.kernel_drops.load(Ordering::Relaxed), 0);
    }
    assert_eq!(
        ledger.kernel_drop_snapshot_records.load(Ordering::Relaxed),
        5
    );
    assert_eq!(cursor.record_sample(100, &ledger).unwrap(), 0);
    assert_eq!(cursor.record_sample(104, &ledger).unwrap(), 4);
    assert_eq!(ledger.kernel_drops.load(Ordering::Relaxed), 4);
    assert_eq!(cursor.record_sample(104, &ledger).unwrap(), 4);
    // Shutdown can observe additional drops even with no intervening events.
    assert_eq!(cursor.record_sample(109, &ledger).unwrap(), 9);
    assert_eq!(cursor.record_sample(109, &ledger).unwrap(), 9);
    assert_eq!(ledger.total_loss(), 9);
    assert!(ledger.is_kernel_accounting_closed(15));
}

#[test]
fn diagnostic_signal_does_not_require_a_global_monotonic_event_snapshot() {
    let normalizer = ReusableNormalizer::new();
    normalizer.normalize(&record(u32::MAX), 120).unwrap();
    assert!(normalizer.has_drop_state());
    normalizer.clear_drop_state();
    normalizer.normalize(&record(0), 120).unwrap();
    assert!(!normalizer.has_drop_state());
    normalizer.normalize(&record(1), 120).unwrap();
    assert!(normalizer.has_drop_state());
}

#[test]
fn regressed_or_reset_samples_preserve_the_observed_minimum_and_cursor() {
    let ledger = LossAccountingLedger::new();
    let mut cursor = KernelDropCursor::new(10);
    assert_eq!(cursor.record_sample(13, &ledger).unwrap(), 3);
    for count in [12, 9, 0] {
        let error = cursor.record_sample(count, &ledger).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "kernel drop counter regressed");
        assert_eq!(ledger.kernel_drops.load(Ordering::Relaxed), 3);
    }
    assert_eq!(cursor.record_sample(13, &ledger).unwrap(), 3);
    assert_eq!(cursor.record_sample(14, &ledger).unwrap(), 4);
    assert_eq!(ledger.kernel_drops.load(Ordering::Relaxed), 4);
}

#[test]
fn full_width_samples_do_not_wrap_at_the_event_snapshot_boundary() {
    let ledger = LossAccountingLedger::new();
    let mut cursor = KernelDropCursor::new(u64::from(u32::MAX) - 1);
    assert_eq!(
        cursor
            .record_sample(u64::from(u32::MAX) + 2, &ledger)
            .unwrap(),
        3
    );
    assert_eq!(ledger.kernel_drops.load(Ordering::Relaxed), 3);
    let ledger = LossAccountingLedger::new();
    let mut cursor = KernelDropCursor::new(u64::MAX - 2);
    assert_eq!(cursor.record_sample(u64::MAX, &ledger).unwrap(), 2);
    assert!(cursor.record_sample(0, &ledger).is_err());
    assert_eq!(cursor.record_sample(u64::MAX, &ledger).unwrap(), 2);
    assert_eq!(ledger.kernel_drops.load(Ordering::Relaxed), 2);
}
