//! Unit tests for Zero-Syscall Hybrid Ingestion & Loss-Accounted Zero-Copy Frame Pooling (Batch 3.1)
//! Verifies:
//! 1. FramePool capacity accounting, drops tracking, and slot availability invariants.
//! 2. Zero-allocation lease acquire and release cycles under active load.
//! 3. BpfObserver burst consume draining without blocking, falling back to poll when empty.

use kargus_common::KargusEventRecord;
use kargus_ebpf::BpfObserver;
use kargus_obs::frame_pool::FramePool;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct TestAllocTracker;
thread_local! {
    static ACTIVE: Cell<bool> = const { Cell::new(false) };
    static ALLOC_COUNT: Cell<usize> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for TestAllocTracker {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if ACTIVE.try_with(|a| a.get()).unwrap_or(false) {
            let _ = ALLOC_COUNT.try_with(|c| c.set(c.get() + 1));
        }
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if ACTIVE.try_with(|a| a.get()).unwrap_or(false) {
            let _ = ALLOC_COUNT.try_with(|c| c.set(c.get() + 1));
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC_TRACKER: TestAllocTracker = TestAllocTracker;

#[test]
fn test_frame_pool_capacity_drops_and_accounting() {
    let slots = 4;
    let pool = FramePool::new(slots);

    assert_eq!(pool.available_slots(), 4);
    assert_eq!(pool.capacity_drops(), 0);

    // Acquire all slots
    let b0 = pool.try_acquire().expect("acquire 0");
    assert_eq!(pool.available_slots(), 3);
    assert_eq!(pool.capacity_drops(), 0);

    let b1 = pool.try_acquire().expect("acquire 1");
    let b2 = pool.try_acquire().expect("acquire 2");
    let b3 = pool.try_acquire().expect("acquire 3");

    assert_eq!(pool.available_slots(), 0);
    assert_eq!(pool.capacity_drops(), 0);

    // Pool is full: acquire should fail and increment capacity_drops
    assert!(pool.try_acquire().is_none());
    assert_eq!(pool.capacity_drops(), 1);

    assert!(pool.try_acquire().is_none());
    assert_eq!(pool.capacity_drops(), 2);

    assert!(pool.try_acquire().is_none());
    assert_eq!(pool.capacity_drops(), 3);

    // Release one slot
    drop(b0);
    assert_eq!(pool.available_slots(), 1);
    assert_eq!(pool.capacity_drops(), 3);

    // Now acquire succeeds
    let b_new = pool.try_acquire().expect("acquire after release");
    assert_eq!(pool.available_slots(), 0);
    assert_eq!(pool.capacity_drops(), 3);

    // Release all
    drop(b1);
    drop(b2);
    drop(b3);
    drop(b_new);

    assert_eq!(pool.available_slots(), 4);
    assert_eq!(pool.capacity_drops(), 3);
}

#[test]
fn test_frame_pool_zero_allocation_in_hot_path() {
    let pool = FramePool::new(8);

    // Warm up / ensure initial structures are allocated
    {
        let b = pool.try_acquire().unwrap();
        let lease = b.freeze(1024);
        drop(lease);
    }

    ALLOC_COUNT.with(|c| c.set(0));
    ACTIVE.with(|a| a.set(true));

    for _ in 0..100 {
        let b = pool.try_acquire().expect("acquire slot");
        let lease = b.freeze(2048);
        drop(lease);
    }

    ACTIVE.with(|a| a.set(false));
    let allocs = ALLOC_COUNT.with(|c| c.get());
    assert_eq!(
        allocs, 0,
        "FramePool acquire/freeze/drop allocated {} times on hot path",
        allocs
    );
}

#[test]
fn test_hybrid_drain_burst_and_empty_fallback() {
    let mut observer = BpfObserver::new_mock();

    // Inject mock events
    let num_events = 250;
    for i in 0..num_events {
        let rec = KargusEventRecord {
            event_type: 1,
            ppid: 1000 + i as u32,
            ..Default::default()
        };
        observer.inject_mock_event(rec);
    }

    const MAX_CONSUME_BURST: usize = 128;
    let mut total_drained = 0;

    // Simulate adaptive hybrid drain loop
    loop {
        let mut burst = 0;
        loop {
            match observer.consume_events(|_ev| Ok(())) {
                Ok(n) if n > 0 => {
                    burst += n;
                    if burst >= MAX_CONSUME_BURST {
                        break;
                    }
                }
                Ok(_) => break, // empty
                Err(e) => panic!("consume error: {:?}", e),
            }
        }

        total_drained += burst;

        if burst == 0 {
            // Buffer empty: fallback to poll
            let polled = observer.poll_events(10, |_ev| Ok(())).expect("poll");
            total_drained += polled;
            if polled == 0 {
                break; // Fully drained
            }
        }
    }

    assert_eq!(
        total_drained, num_events,
        "Hybrid drain should process exactly all mock events"
    );

    // Second check: buffer is now empty, consume returns 0
    let empty_consume = observer
        .consume_events(|_ev| Ok(()))
        .expect("empty consume");
    assert_eq!(empty_consume, 0);

    // Poll on empty returns 0
    let empty_poll = observer.poll_events(5, |_ev| Ok(())).expect("empty poll");
    assert_eq!(empty_poll, 0);
}
