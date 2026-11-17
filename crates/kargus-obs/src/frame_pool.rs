//! Fixed-byte frame storage for local/mesh egress (REQ-EVID-003).
//! No payload allocation or copy occurs when transferring a frozen lease.
use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const FRAME_BYTES: usize = 65536 + 4;
pub const LOCAL_FRAME_SLOTS: usize = 32;
pub const MESH_FRAME_SLOTS: usize = 16;

struct Slot {
    bytes: UnsafeCell<Box<[u8]>>,
    readers: AtomicUsize,
}

pub struct FramePool {
    slots: Box<[Slot]>,
    available: AtomicU32,
    capacity_drops: AtomicU64,
}

// SAFETY: An available bit grants exactly one mutable builder. Freezing consumes
// that builder; only immutable leases can then exist. Last-lease release publishes
// the bit with Release ordering; acquisition uses Acquire before the next write.
// Every buffer borrow is tied to its builder/lease, so the last reader cannot
// release a slot while its bytes are borrowed. Buffers never move or resize.
unsafe impl Sync for FramePool {}

impl FramePool {
    pub fn new(slots: usize) -> Arc<Self> {
        assert!((1..=32).contains(&slots));
        Arc::new(Self {
            slots: (0..slots)
                .map(|_| Slot {
                    bytes: UnsafeCell::new(vec![0; FRAME_BYTES].into_boxed_slice()),
                    readers: AtomicUsize::new(0),
                })
                .collect(),
            available: AtomicU32::new(u32::MAX >> (32 - slots)),
            capacity_drops: AtomicU64::new(0),
        })
    }

    pub fn storage_bytes(&self) -> usize {
        self.slots.len() * FRAME_BYTES
    }

    pub fn capacity_drops(&self) -> u64 {
        self.capacity_drops.load(Ordering::Relaxed)
    }

    pub fn available_slots(&self) -> usize {
        self.available.load(Ordering::Relaxed).count_ones() as usize
    }

    pub fn try_acquire(self: &Arc<Self>) -> Option<FrameBuilder> {
        let mut free = self.available.load(Ordering::Acquire);
        loop {
            if free == 0 {
                self.capacity_drops.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            let index = free.trailing_zeros() as usize;
            match self.available.compare_exchange_weak(
                free,
                free & !(1 << index),
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.slots[index].readers.store(1, Ordering::Relaxed);
                    return Some(FrameBuilder {
                        lease: FrameLease {
                            pool: Arc::clone(self),
                            index,
                            len: 0,
                            binding: None,
                            queued_at: Instant::now(),
                        },
                    });
                }
                Err(next) => free = next,
            }
        }
    }
}

pub struct FrameBuilder {
    lease: FrameLease,
}
impl FrameBuilder {
    pub fn storage(&mut self) -> &mut [u8] {
        // SAFETY: The builder exclusively owns the unavailable slot. A builder
        // cannot be cloned and is consumed before any immutable lease is exposed.
        unsafe { &mut *self.lease.pool.slots[self.lease.index].bytes.get() }
    }

    // Preserve the builder on failure without boxing or allocating on this path.
    #[allow(clippy::result_large_err)]
    pub fn freeze(mut self, len: usize) -> Result<FrameLease, Self> {
        // Enforce Peer-Zero wire policy: reject frames without payload (< 5 bytes)
        if !(5..=FRAME_BYTES).contains(&len) {
            return Err(self);
        }
        self.lease.len = len;
        Ok(self.lease)
    }
}

pub struct FrameLease {
    pool: Arc<FramePool>,
    index: usize,
    len: usize,
    binding: Option<crate::local_v2::Binding>,
    queued_at: Instant,
}
impl FrameLease {
    pub fn binding(&self) -> Option<crate::local_v2::Binding> {
        self.binding
    }
    pub fn delivery_deadline(&self) -> Instant {
        self.queued_at + Duration::from_secs(2)
    }
    pub fn bytes(&self) -> &[u8] {
        // SAFETY: Mutable builder was consumed; this lease keeps the slot
        // unavailable until all immutable leases and their borrows have ended.
        unsafe {
            let bytes: &[u8] = &*self.pool.slots[self.index].bytes.get();
            &bytes[..self.len]
        }
    }
}
impl Clone for FrameLease {
    fn clone(&self) -> Self {
        self.pool.slots[self.index]
            .readers
            .fetch_add(1, Ordering::Relaxed);
        Self {
            pool: Arc::clone(&self.pool),
            index: self.index,
            len: self.len,
            binding: self.binding,
            queued_at: self.queued_at,
        }
    }
}
impl Drop for FrameLease {
    fn drop(&mut self) {
        if self.pool.slots[self.index]
            .readers
            .fetch_sub(1, Ordering::AcqRel)
            == 1
        {
            self.pool
                .available
                .fetch_or(1 << self.index, Ordering::Release);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueError {
    Capacity,
    Disconnected,
    Encoding,
}

pub fn enqueue(
    evidence: &crate::evidence::EvidenceObject,
    pool: &Arc<FramePool>,
    sender: &SyncSender<FrameLease>,
) -> Result<(), EnqueueError> {
    enqueue_bound(evidence, pool, sender, None)
}

pub fn enqueue_bound(
    evidence: &crate::evidence::EvidenceObject,
    pool: &Arc<FramePool>,
    sender: &SyncSender<FrameLease>,
    binding: Option<crate::local_v2::Binding>,
) -> Result<(), EnqueueError> {
    let mut builder = pool.try_acquire().ok_or(EnqueueError::Capacity)?;
    let len = evidence
        .serialize_framed_into(builder.storage())
        .map_err(|_| EnqueueError::Encoding)?;
    let mut frame = builder.freeze(len).map_err(|_| EnqueueError::Encoding)?;
    frame.binding = binding;
    sender.try_send(frame).map_err(|error| match error {
        TrySendError::Full(_) => EnqueueError::Capacity,
        TrySendError::Disconnected(_) => EnqueueError::Disconnected,
    })
}

/// Bounded local backpressure keeps the existing fixed pool through finite bursts.
/// The single producer waits only when capacity is exhausted; idle ring polling
/// and independent mesh delivery retain their existing behavior.
pub fn enqueue_bound_until(
    evidence: &crate::evidence::EvidenceObject,
    pool: &Arc<FramePool>,
    sender: &SyncSender<FrameLease>,
    binding: Option<crate::local_v2::Binding>,
    deadline: Instant,
    stop: &crate::egress::DrainDeadline,
) -> Result<(), EnqueueError> {
    loop {
        if stop.expired() || Instant::now() >= deadline {
            return Err(EnqueueError::Capacity);
        }
        if pool.available_slots() != 0 {
            match enqueue_bound(evidence, pool, sender, binding) {
                Err(EnqueueError::Capacity) => {}
                outcome => return outcome,
            }
        }
        // No wait on the available-slot path. A full pool retains ownership in
        // the existing buffers and leaves new kernel records in the bounded ring.
        std::thread::sleep(
            Duration::from_millis(1).min(deadline.saturating_duration_since(Instant::now())),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_bytes_hold_through_last_reader_and_failed_serialization() {
        let pool = FramePool::new(2);
        assert_eq!(pool.storage_bytes(), 2 * FRAME_BYTES);
        let mut one = pool.try_acquire().unwrap();
        one.storage()[..5].copy_from_slice(b"test1");
        let lease = one.freeze(5).ok().unwrap();
        let copy = lease.clone();
        let second = pool.try_acquire().unwrap();
        assert!(pool.try_acquire().is_none());
        drop(lease);
        assert!(pool.try_acquire().is_none());
        assert_eq!(copy.bytes(), b"test1");
        drop(copy);
        let next = pool.try_acquire().unwrap();
        assert!(pool.try_acquire().is_none());
        drop(next.freeze(FRAME_BYTES + 1).err().unwrap());
        assert!(pool.try_acquire().is_some());
        drop(second);
    }
    #[test]
    fn immutable_lease_can_cross_threads_and_prevents_slot_reuse() {
        let pool = FramePool::new(1);
        for index in 0..1000u32 {
            let mut slot = pool.try_acquire().unwrap();
            slot.storage()[..8].copy_from_slice(&((index as u64).to_be_bytes()));
            let lease = slot.freeze(8).ok().unwrap();
            let copy = lease.clone();
            let thread =
                std::thread::spawn(move || assert_eq!(copy.bytes(), (index as u64).to_be_bytes()));
            drop(lease);
            thread.join().unwrap();
            assert!(pool.try_acquire().is_some());
        }
    }
    #[test]
    fn test_reject_empty_zero_byte_frame() {
        let pool = FramePool::new(1);
        let b1 = pool.try_acquire().unwrap();
        assert!(b1.freeze(0).is_err());
        let b2 = pool.try_acquire().unwrap();
        assert!(b2.freeze(4).is_err());
        let mut b3 = pool.try_acquire().unwrap();
        b3.storage()[..5].copy_from_slice(b"valid");
        assert!(b3.freeze(5).is_ok());
    }
}
