//! # backpressure.rs
//! Bounded Resource Controllers, Memory Ceilings, and Ring Buffer Backpressure.
//! Conforms to System Resource Ceilings (RSS <= 32 MB, CPU <= 0.5%), Problem 11 (INV-P11-01), and ADR-0016.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};

pub const DEFAULT_MAX_QUEUE_CAPACITY: usize = 10_000; // ~8 MB resident bounded queue
pub const DEFAULT_MAX_DEDUP_CAPACITY: usize = 50_000; // ~2 MB resident bounded dedup cache

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackpressureError {
    /// Buffer full; item dropped to maintain resident memory ceiling
    QueueSaturated { dropped_total: u64 },
    /// Burst rate exceeded CPU throttle ceiling
    RateLimited,
}

impl std::fmt::Display for BackpressureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::QueueSaturated { dropped_total } => {
                write!(
                    f,
                    "STREAM_DEGRADATION: event queue saturated (total drops: {})",
                    dropped_total
                )
            }
            Self::RateLimited => write!(f, "STREAM_DEGRADATION: CPU quota burst rate limited"),
        }
    }
}

impl std::error::Error for BackpressureError {}

/// Pre-allocated bounded FIFO queue with atomic drop counters.
/// Guarantees O(1) non-blocking insertion and never triggers dynamic heap reallocations beyond capacity.
#[derive(Debug)]
pub struct BoundedEventQueue<T> {
    queue: VecDeque<T>,
    capacity: usize,
    dropped_counter: AtomicU64,
}

impl<T> BoundedEventQueue<T> {
    pub fn new(capacity: usize) -> Self {
        Self {
            queue: VecDeque::with_capacity(capacity),
            capacity,
            dropped_counter: AtomicU64::new(0),
        }
    }

    pub fn with_default_capacity() -> Self {
        Self::new(DEFAULT_MAX_QUEUE_CAPACITY)
    }

    /// Enqueues an item if capacity allows. If saturated, drops item and increments drop counter.
    pub fn try_push(&mut self, item: T) -> Result<(), BackpressureError> {
        if self.queue.len() >= self.capacity {
            let drops = self.dropped_counter.fetch_add(1, Ordering::Relaxed) + 1;
            return Err(BackpressureError::QueueSaturated {
                dropped_total: drops,
            });
        }
        self.queue.push_back(item);
        Ok(())
    }

    /// Dequeues an item.
    pub fn pop(&mut self) -> Option<T> {
        self.queue.pop_front()
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped_counter.load(Ordering::Relaxed)
    }

    pub fn is_degraded(&self) -> bool {
        self.dropped_count() > 0
    }
}

/// Fixed-capacity deduplication arena using a bounded circular history.
#[derive(Debug)]
pub struct BoundedDedupArena {
    hashes: VecDeque<[u8; 32]>,
    capacity: usize,
}

impl BoundedDedupArena {
    pub fn new(capacity: usize) -> Self {
        Self {
            hashes: VecDeque::with_capacity(capacity),
            capacity,
        }
    }

    pub fn with_default_capacity() -> Self {
        Self::new(DEFAULT_MAX_DEDUP_CAPACITY)
    }

    /// Checks if a hash exists; if not, inserts it, evicting the oldest if full.
    pub fn check_and_insert(&mut self, hash: [u8; 32]) -> bool {
        // Fast search
        if self.hashes.contains(&hash) {
            return false; // Duplicate
        }

        if self.hashes.len() >= self.capacity {
            self.hashes.pop_front();
        }
        self.hashes.push_back(hash);
        true // Fresh
    }

    pub fn len(&self) -> usize {
        self.hashes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }
}

/// Token-bucket CPU burst rate limiter for post-partition recovery sync.
#[derive(Debug)]
pub struct RecoveryRateLimiter {
    tokens: f64,
    max_tokens: f64,
    refill_rate_per_sec: f64,
    last_update_ns: u64,
}

impl RecoveryRateLimiter {
    pub fn new(max_tokens: f64, refill_rate_per_sec: f64, initial_ns: u64) -> Self {
        Self {
            tokens: max_tokens,
            max_tokens,
            refill_rate_per_sec,
            last_update_ns: initial_ns,
        }
    }

    /// Attempts to consume tokens. Returns true if permitted, false if throttled.
    pub fn try_consume(&mut self, tokens: f64, current_ns: u64) -> bool {
        let elapsed_secs =
            (current_ns.saturating_sub(self.last_update_ns) as f64) / 1_000_000_000.0;
        self.last_update_ns = current_ns;

        self.tokens = (self.tokens + elapsed_secs * self.refill_rate_per_sec).min(self.max_tokens);

        if self.tokens >= tokens {
            self.tokens -= tokens;
            true
        } else {
            false
        }
    }
}

/// One broker run's cursor over full-width, aggregate kernel drop samples.
/// Event snapshots never advance it. A decrease (including wrap/reset) refuses
/// without changing the cursor or the ledger; callers must mark accounting
/// incomplete on unavailable or regressed samples.
#[derive(Debug)]
pub struct KernelDropCursor {
    baseline: u64,
    last_count: u64,
}

impl KernelDropCursor {
    pub fn new(baseline: u64) -> Self {
        Self {
            baseline,
            last_count: baseline,
        }
    }

    /// Reconcile one successful map query; returns drops since this run's
    /// baseline. Repeated samples, including shutdown, add no duplicate loss.
    pub fn record_sample(
        &mut self,
        count: u64,
        ledger: &LossAccountingLedger,
    ) -> std::io::Result<u64> {
        let delta = count.checked_sub(self.last_count).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "kernel drop counter regressed",
            )
        })?;
        ledger.record_kernel_batch(0, delta);
        self.last_count = count;
        Ok(count - self.baseline)
    }
}

/// Comprehensive loss and ingress accounting ledger (C02-B04, INV-E06, INV-P11-01).
///
/// Reconciles kernel drops from aggregate BPF map samples with broker queues,
/// deduplication discards, and egress channel backpressure.
/// Asserts the invariant: Total Inputs = Admitted + Dropped + Rejected.
/// Production loss totals use full-width aggregate map samples only. Record
/// snapshots are CPU-local/truncated diagnostics and never add to kernel_drops.
#[derive(Debug, Default)]
pub struct LossAccountingLedger {
    pub payload_encoding_rejected: AtomicU64,
    pub signed_events: AtomicU64,
    pub egress_attempted: AtomicU64,
    pub egress_enqueued: AtomicU64,
    pub egress_encoding_rejected: AtomicU64,
    pub mesh_egress_attempted: AtomicU64,
    pub mesh_egress_enqueued: AtomicU64,
    pub mesh_egress_encoding_rejected: AtomicU64,
    pub kernel_received: AtomicU64,
    pub kernel_drops: AtomicU64,
    /// Number of records advertising a nonzero drop snapshot, not lost events.
    /// This diagnostic is excluded from total_loss and accounting closure.
    pub kernel_drop_snapshot_records: AtomicU64,
    pub broker_validated: AtomicU64,
    pub broker_rejected: AtomicU64,
    /// Kernel records outside an explicitly configured observation scope.
    pub observation_scope_excluded: AtomicU64,
    pub broker_queue_drops: AtomicU64,
    pub dedup_duplicates: AtomicU64,
    pub egress_rejected: AtomicU64,
    pub egress_sent: AtomicU64,
    pub egress_drops: AtomicU64,
    pub egress_abandoned: AtomicU64,
    pub egress_unknown: AtomicU64,
    pub mesh_egress_abandoned: AtomicU64,
    pub mesh_egress_unknown: AtomicU64,
    pub mesh_egress_sent: AtomicU64,
    pub mesh_egress_drops: AtomicU64,
}

impl LossAccountingLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_kernel_batch(&self, count: usize, drops_delta: u64) {
        self.kernel_received
            .fetch_add(count as u64, Ordering::Relaxed);
        if drops_delta > 0 {
            self.kernel_drops.fetch_add(drops_delta, Ordering::Relaxed);
        }
    }

    pub fn record_validation_admitted(&self) {
        self.broker_validated.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_validation_rejected(&self) {
        self.broker_rejected.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_broker_queue_drop(&self) {
        self.broker_queue_drops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_dedup_duplicate(&self) {
        self.dedup_duplicates.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_egress_success(&self) {
        self.egress_sent.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_egress_drop(&self) {
        self.egress_drops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_egress_abandoned(&self) {
        self.egress_abandoned.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_egress_unknown(&self) {
        self.egress_unknown.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_mesh_egress_abandoned(&self) {
        self.mesh_egress_abandoned.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_mesh_egress_unknown(&self) {
        self.mesh_egress_unknown.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_mesh_egress_success(&self) {
        self.mesh_egress_sent.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_mesh_egress_drop(&self) {
        self.mesh_egress_drops.fetch_add(1, Ordering::Relaxed);
    }

    /// Validation and downstream drops are separate stages: an already validated
    /// frame dropped by egress must not be counted as a second kernel input.
    pub fn is_broker_stage_accounting_closed(&self) -> bool {
        let n = |v: &AtomicU64| v.load(Ordering::Relaxed);
        n(&self.kernel_received)
            == n(&self.broker_validated)
                + n(&self.broker_rejected)
                + n(&self.observation_scope_excluded)
            && n(&self.broker_validated)
                == n(&self.payload_encoding_rejected)
                    + n(&self.dedup_duplicates)
                    + n(&self.signed_events)
    }

    pub fn is_local_egress_accounting_closed(&self) -> bool {
        let n = |v: &AtomicU64| v.load(Ordering::Relaxed);
        n(&self.egress_attempted)
            == n(&self.egress_enqueued)
                + n(&self.egress_encoding_rejected)
                + n(&self.broker_queue_drops)
            && n(&self.egress_enqueued)
                == n(&self.egress_sent)
                    + n(&self.egress_rejected)
                    + n(&self.egress_drops)
                    + n(&self.egress_abandoned)
                    + n(&self.egress_unknown)
    }

    pub fn is_mesh_egress_accounting_closed(&self) -> bool {
        let n = |v: &AtomicU64| v.load(Ordering::Relaxed);
        n(&self.mesh_egress_attempted)
            == n(&self.mesh_egress_enqueued)
                + n(&self.mesh_egress_encoding_rejected)
                + n(&self.mesh_egress_drops)
            && n(&self.mesh_egress_enqueued)
                == n(&self.mesh_egress_sent)
                    + n(&self.mesh_egress_abandoned)
                    + n(&self.mesh_egress_unknown)
    }

    /// Computes total telemetry lost across kernel and broker pipelines.
    pub fn total_loss(&self) -> u64 {
        self.kernel_drops.load(Ordering::Relaxed)
            + self.broker_queue_drops.load(Ordering::Relaxed)
            + self.egress_drops.load(Ordering::Relaxed)
            + self.mesh_egress_drops.load(Ordering::Relaxed)
    }

    /// Checks if the accounting equation closes over a known injected workload:
    /// Injected == kernel_received + kernel_drops
    pub fn is_kernel_accounting_closed(&self, total_injected: u64) -> bool {
        let received = self.kernel_received.load(Ordering::Relaxed);
        let drops = self.kernel_drops.load(Ordering::Relaxed);
        received.saturating_add(drops) == total_injected
    }

    /// Checks if broker internal accounting closes:
    /// Received records balance validation, queue drops and explicit scope exclusions.
    pub fn is_broker_accounting_closed(&self) -> bool {
        let received = self.kernel_received.load(Ordering::Relaxed);
        let validated = self.broker_validated.load(Ordering::Relaxed);
        let rejected = self.broker_rejected.load(Ordering::Relaxed);
        let q_drops = self.broker_queue_drops.load(Ordering::Relaxed);
        let excluded = self.observation_scope_excluded.load(Ordering::Relaxed);
        received == validated + rejected + q_drops + excluded
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bounded_queue_saturation_and_drops() {
        let mut queue = BoundedEventQueue::new(5);
        for i in 0..5 {
            assert!(queue.try_push(i).is_ok());
        }
        assert_eq!(queue.len(), 5);
        assert_eq!(queue.dropped_count(), 0);

        // 6th item must be dropped with BackpressureError
        let err = queue.try_push(5);
        assert_eq!(
            err,
            Err(BackpressureError::QueueSaturated { dropped_total: 1 })
        );
        assert_eq!(queue.dropped_count(), 1);
        assert!(queue.is_degraded());

        // Popping makes room for new items
        assert_eq!(queue.pop(), Some(0));
        assert!(queue.try_push(6).is_ok());
    }

    #[test]
    fn test_bounded_dedup_arena() {
        let mut arena = BoundedDedupArena::new(3);
        let h1 = [1u8; 32];
        let h2 = [2u8; 32];
        let h3 = [3u8; 32];
        let h4 = [4u8; 32];

        assert!(arena.check_and_insert(h1));
        assert!(arena.check_and_insert(h2));
        assert!(!arena.check_and_insert(h1)); // Duplicate rejected

        assert!(arena.check_and_insert(h3));
        assert_eq!(arena.len(), 3);

        // Inserting h4 evicts h1 (oldest)
        assert!(arena.check_and_insert(h4));
        assert_eq!(arena.len(), 3);

        // h1 is now evicted, can be inserted again
        assert!(arena.check_and_insert(h1));
    }

    #[test]
    fn test_recovery_rate_limiter() {
        let mut limiter = RecoveryRateLimiter::new(10.0, 5.0, 1_000_000_000);
        // Consume 10 tokens
        assert!(limiter.try_consume(10.0, 1_000_000_000));
        // Next attempt fails immediately
        assert!(!limiter.try_consume(1.0, 1_000_000_000));

        // After 1 second (5 tokens refilled), can consume 5 tokens
        assert!(limiter.try_consume(5.0, 2_000_000_000));
        assert!(!limiter.try_consume(1.0, 2_000_000_000));
    }

    #[test]
    fn test_loss_accounting_ledger_closure_and_invariants() {
        let ledger = LossAccountingLedger::new();
        assert_eq!(ledger.total_loss(), 0);

        // Batch 1: 80 events received, 20 kernel drops
        ledger.record_kernel_batch(80, 20);
        assert_eq!(ledger.kernel_received.load(Ordering::Relaxed), 80);
        assert_eq!(ledger.kernel_drops.load(Ordering::Relaxed), 20);
        assert!(ledger.is_kernel_accounting_closed(100));
        assert!(!ledger.is_kernel_accounting_closed(99));

        // Of the 80 received:
        // 70 validated, 5 rejected by schema/validation, 5 queue drops
        for _ in 0..70 {
            ledger.record_validation_admitted();
        }
        for _ in 0..5 {
            ledger.record_validation_rejected();
        }
        for _ in 0..5 {
            ledger.record_broker_queue_drop();
        }

        assert!(ledger.is_broker_accounting_closed());
        assert_eq!(ledger.total_loss(), 25); // 20 kernel + 5 broker queue

        // Of the 70 validated: 65 sent to egress, 5 dropped due to egress saturation
        for _ in 0..65 {
            ledger.record_egress_success();
        }
        for _ in 0..5 {
            ledger.record_egress_drop();
        }
        assert_eq!(ledger.total_loss(), 30); // 20 + 5 + 5
    }
}
