use kargus_obs::LossAccountingLedger;
use std::sync::atomic::Ordering;
#[test]
fn stage_equations_do_not_double_count_validated_queue_refusals_or_unknowns() {
    let ledger = LossAccountingLedger::new();
    ledger.record_kernel_batch(3, 0);
    for _ in 0..3 {
        ledger.record_validation_admitted();
        ledger.signed_events.fetch_add(1, Ordering::Relaxed);
        ledger.egress_attempted.fetch_add(1, Ordering::Relaxed);
    }
    ledger.record_broker_queue_drop();
    ledger.egress_enqueued.store(2, Ordering::Relaxed);
    ledger.record_egress_unknown();
    assert!(ledger.is_broker_stage_accounting_closed());
    assert!(!ledger.is_local_egress_accounting_closed());
    ledger.record_egress_success();
    assert!(ledger.is_local_egress_accounting_closed());
    assert!(!ledger.is_broker_accounting_closed()); // Historical aggregate cannot describe this pipeline.
}
