//! Independent per-thread allocator oracle for an already-reserved output frame.
use kargus_obs::evidence::{EvidenceObject, SignatureEntry};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
struct Observed;
thread_local! {static ACTIVE:Cell<bool>=const{Cell::new(false)};static ALLOCATIONS:Cell<usize>=const{Cell::new(0)};}
unsafe impl GlobalAlloc for Observed {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if ACTIVE.try_with(|a| a.get()).unwrap_or(false) {
            let _ = ALLOCATIONS.try_with(|n| n.set(n.get() + 1));
        }
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        unsafe { System.dealloc(p, layout) }
    }
    unsafe fn realloc(&self, p: *mut u8, layout: Layout, n: usize) -> *mut u8 {
        if ACTIVE.try_with(|a| a.get()).unwrap_or(false) {
            let _ = ALLOCATIONS.try_with(|v| v.set(v.get() + 1));
        }
        unsafe { System.realloc(p, layout, n) }
    }
}
#[global_allocator]
static OBSERVED: Observed = Observed;
#[test]
fn reserved_frame_serialization_does_not_allocate_a_second_temporary() {
    let evidence = EvidenceObject {
        payload_type: "application/vnd.kargus.observation.v1+proto".into(),
        payload: vec![7; 1000],
        signatures: vec![SignatureEntry {
            key_id: "fixture".into(),
            sig: vec![9; 64],
        }],
    };
    let mut output = Vec::with_capacity(65540);
    ALLOCATIONS.with(|n| n.set(0));
    ACTIVE.with(|a| a.set(true));
    let result = evidence.serialize_framed(&mut output);
    ACTIVE.with(|a| a.set(false));
    assert!(result.is_ok());
    assert_eq!(
        ALLOCATIONS.with(|n| n.get()),
        0,
        "serializer materialized another buffer despite reserved capacity"
    );
}

#[test]
fn fixed_pool_encoding_matches_wire_and_allocates_nothing_after_initialization() {
    let evidence = EvidenceObject {
        payload_type: "application/vnd.kargus.observation.v1+proto".into(),
        payload: vec![7; 1000],
        signatures: vec![SignatureEntry {
            key_id: "fixture".into(),
            sig: vec![9; 64],
        }],
    };
    let pool = kargus_obs::frame_pool::FramePool::new(1);
    let mut reference = Vec::with_capacity(65540);
    evidence.serialize_framed(&mut reference).unwrap();
    let mut slot = pool.try_acquire().unwrap();
    ALLOCATIONS.with(|n| n.set(0));
    ACTIVE.with(|a| a.set(true));
    let size = evidence.serialize_framed_into(slot.storage()).unwrap();
    let frame = slot.freeze(size).ok().unwrap();
    ACTIVE.with(|a| a.set(false));
    assert_eq!(ALLOCATIONS.with(|n| n.get()), 0);
    assert_eq!(frame.bytes(), reference);
    assert!(pool.try_acquire().is_none());
    drop(frame);
    assert!(pool.try_acquire().is_some());
}

#[test]
fn independent_mesh_pool_exhaustion_does_not_consume_local_slots() {
    use kargus_obs::frame_pool::{enqueue, EnqueueError, FramePool};
    let evidence = EvidenceObject {
        payload_type: "fixture".into(),
        payload: vec![1; 100],
        signatures: vec![],
    };
    let local = FramePool::new(2);
    let mesh = FramePool::new(1);
    let (local_tx, local_rx) = std::sync::mpsc::sync_channel(2);
    let (mesh_tx, mesh_rx) = std::sync::mpsc::sync_channel(1);
    enqueue(&evidence, &mesh, &mesh_tx).unwrap();
    assert_eq!(
        enqueue(&evidence, &mesh, &mesh_tx),
        Err(EnqueueError::Capacity)
    );
    for _ in 0..1000 {
        enqueue(&evidence, &local, &local_tx).unwrap();
        drop(local_rx.recv().unwrap());
    }
    drop(mesh_rx);
    assert!(mesh.try_acquire().is_some());
}
