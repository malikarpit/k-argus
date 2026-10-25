//! Receipt replacement must preserve the bounded cache's original FIFO order.
use kargus_common::enforcement::IdempotencyClass;
use kargus_pep::dedup::{DedupCheckResult, DeduplicationStore, ExecutionReceipt};

fn key(index: u32) -> [u8; 32] {
    let mut value = [0u8; 32];
    value[..4].copy_from_slice(&index.to_be_bytes());
    value
}

fn receipt(index: u32) -> ExecutionReceipt {
    ExecutionReceipt {
        execution_id: format!("execution-{index}"),
        capability_id: "fixture-capability".into(),
        timestamp_ns: u64::from(index) + 1,
        outcome_code: 1,
        message: "fixture receipt".into(),
    }
}

#[test]
fn replacement_at_capacity_does_not_duplicate_or_reorder_fifo_entries() {
    let store = DeduplicationStore::new(1024);
    for index in 0..1024 {
        store.record(key(index), IdempotencyClass::ClassI, receipt(index));
    }
    let replacement = receipt(2000);
    store.record(key(0), IdempotencyClass::ClassII, replacement.clone());
    assert_eq!(
        store.check(&key(0), IdempotencyClass::ClassII),
        DedupCheckResult::CachedReceipt(replacement)
    );
    assert_eq!(
        store.check(&key(0), IdempotencyClass::ClassIII),
        DedupCheckResult::RejectedDuplicateClassIII
    );

    // Replacing the oldest receipt does not refresh its FIFO position.
    store.record(key(1024), IdempotencyClass::ClassI, receipt(1024));
    assert_eq!(
        store.check(&key(0), IdempotencyClass::ClassI),
        DedupCheckResult::NewExecution
    );
    assert_eq!(
        store.check(&key(1), IdempotencyClass::ClassI),
        DedupCheckResult::CachedReceipt(receipt(1))
    );
    store.record(key(1025), IdempotencyClass::ClassI, receipt(1025));
    assert_eq!(
        store.check(&key(1), IdempotencyClass::ClassI),
        DedupCheckResult::NewExecution
    );
    assert_eq!(
        store.check(&key(2), IdempotencyClass::ClassI),
        DedupCheckResult::CachedReceipt(receipt(2))
    );
}
