//! Loss Accounting and Invariant Verification Test Suite (Batch C02-B04, INV-E06, SEC-KERN-04)
//! Verifies mathematical closure across kernel drops, broker ingestion, validation,
//! deduplication, and egress backpressure.

use kargus_obs::LossAccountingLedger;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;

#[test]
fn test_ledger_initial_zero_state() {
    let ledger = LossAccountingLedger::new();
    assert_eq!(ledger.kernel_received.load(Ordering::Relaxed), 0);
    assert_eq!(ledger.kernel_drops.load(Ordering::Relaxed), 0);
    assert_eq!(ledger.broker_validated.load(Ordering::Relaxed), 0);
    assert_eq!(ledger.broker_rejected.load(Ordering::Relaxed), 0);
    assert_eq!(ledger.broker_queue_drops.load(Ordering::Relaxed), 0);
    assert_eq!(ledger.dedup_duplicates.load(Ordering::Relaxed), 0);
    assert_eq!(ledger.egress_sent.load(Ordering::Relaxed), 0);
    assert_eq!(ledger.egress_drops.load(Ordering::Relaxed), 0);
    assert_eq!(ledger.total_loss(), 0);
    assert!(ledger.is_kernel_accounting_closed(0));
    assert!(ledger.is_broker_accounting_closed());
}

#[test]
fn test_kernel_loss_closure() {
    let ledger = LossAccountingLedger::new();
    let total_injected = 1000u64;
    let received_count = 950usize;
    let drops_delta = 50u64;

    ledger.record_kernel_batch(received_count, drops_delta);

    assert_eq!(ledger.kernel_received.load(Ordering::Relaxed), 950);
    assert_eq!(ledger.kernel_drops.load(Ordering::Relaxed), 50);
    assert!(ledger.is_kernel_accounting_closed(total_injected));
    assert!(!ledger.is_kernel_accounting_closed(total_injected + 1));
    assert!(!ledger.is_kernel_accounting_closed(total_injected - 1));
}

#[test]
fn test_broker_internal_closure() {
    let ledger = LossAccountingLedger::new();
    // 500 events received from kernel
    ledger.record_kernel_batch(500, 0);

    // 400 admitted by validator
    for _ in 0..400 {
        ledger.record_validation_admitted();
    }
    // 60 rejected by validator / sequence check
    for _ in 0..60 {
        ledger.record_validation_rejected();
    }
    // 40 dropped by bounded internal broker queues
    for _ in 0..40 {
        ledger.record_broker_queue_drop();
    }

    assert!(ledger.is_broker_accounting_closed());
    assert_eq!(ledger.total_loss(), 40); // 0 kernel + 40 queue drops
}

#[test]
fn test_end_to_end_loss_closure() {
    let ledger = LossAccountingLedger::new();

    // Workload: 10,000 injected events
    // Kernel: 9,000 received, 1,000 ring buffer drops
    ledger.record_kernel_batch(9000, 1000);
    assert!(ledger.is_kernel_accounting_closed(10000));

    // Broker validation:
    // 8,500 admitted, 300 malformed/rejected, 200 broker queue drops
    for _ in 0..8500 {
        ledger.record_validation_admitted();
    }
    for _ in 0..300 {
        ledger.record_validation_rejected();
    }
    for _ in 0..200 {
        ledger.record_broker_queue_drop();
    }
    assert!(ledger.is_broker_accounting_closed());

    // Egress:
    // 8,000 successfully streamed to Zone 2, 500 dropped due to UDS backpressure
    for _ in 0..8000 {
        ledger.record_egress_success();
    }
    for _ in 0..500 {
        ledger.record_egress_drop();
    }

    // Deduplication tracking: 50 duplicates detected
    for _ in 0..50 {
        ledger.record_dedup_duplicate();
    }

    assert_eq!(ledger.dedup_duplicates.load(Ordering::Relaxed), 50);
    // Total Telemetry Lost = 1000 (kernel) + 200 (broker queue) + 500 (egress) = 1700
    assert_eq!(ledger.total_loss(), 1700);
}

#[test]
fn test_concurrent_loss_accounting() {
    let ledger = Arc::new(LossAccountingLedger::new());
    let mut handles = Vec::new();

    let num_threads = 8;
    let iterations_per_thread = 1000;

    for _ in 0..num_threads {
        let l = Arc::clone(&ledger);
        handles.push(thread::spawn(move || {
            for _ in 0..iterations_per_thread {
                l.record_kernel_batch(1, 0);
                l.record_validation_admitted();
                l.record_egress_success();
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    let expected = (num_threads * iterations_per_thread) as u64;
    assert_eq!(ledger.kernel_received.load(Ordering::Relaxed), expected);
    assert_eq!(ledger.broker_validated.load(Ordering::Relaxed), expected);
    assert_eq!(ledger.egress_sent.load(Ordering::Relaxed), expected);
    assert_eq!(ledger.total_loss(), 0);
    assert!(ledger.is_kernel_accounting_closed(expected));
    assert!(ledger.is_broker_accounting_closed());
}

#[test]
fn test_mesh_fanout_loss_accounting_isolation() {
    let ledger = LossAccountingLedger::new();

    // 100 events admitted by broker
    ledger.record_kernel_batch(100, 0);
    for _ in 0..100 {
        ledger.record_validation_admitted();
    }

    // Local assessor: 100% delivered (0 drops)
    for _ in 0..100 {
        ledger.record_egress_success();
    }

    // Mesh fanout: 40 delivered, 60 dropped due to disconnected/slow peer
    for _ in 0..40 {
        ledger.record_mesh_egress_success();
    }
    for _ in 0..60 {
        ledger.record_mesh_egress_drop();
    }

    assert_eq!(ledger.egress_sent.load(Ordering::Relaxed), 100);
    assert_eq!(ledger.egress_drops.load(Ordering::Relaxed), 0);
    assert_eq!(ledger.mesh_egress_sent.load(Ordering::Relaxed), 40);
    assert_eq!(ledger.mesh_egress_drops.load(Ordering::Relaxed), 60);

    // Total telemetry loss = 0 (kernel) + 0 (broker queue) + 0 (local egress) + 60 (mesh egress) = 60
    assert_eq!(ledger.total_loss(), 60);
}
