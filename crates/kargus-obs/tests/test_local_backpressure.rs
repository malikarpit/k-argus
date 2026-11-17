//! Finite-burst and bounded-refusal checks against the actual fixed frame pool.
use kargus_obs::egress::DrainDeadline;
use kargus_obs::evidence::EvidenceObject;
use kargus_obs::frame_pool::{enqueue, enqueue_bound_until, EnqueueError, FramePool, FRAME_BYTES};
use std::sync::mpsc::sync_channel;
use std::thread;
use std::time::{Duration, Instant};
fn evidence() -> EvidenceObject {
    EvidenceObject {
        payload_type: "fixture".into(),
        payload: vec![1; 100],
        signatures: vec![],
    }
}
#[test]
fn finite_burst_waits_for_held_slot_and_preserves_exact_frame_bytes() {
    let pool = FramePool::new(1);
    let (tx, rx) = sync_channel(1);
    let e = evidence();
    enqueue(&e, &pool, &tx).unwrap();
    let held = rx.recv().unwrap();
    let expected = held.bytes().to_vec();
    let reader = thread::spawn(move || {
        thread::sleep(Duration::from_millis(15));
        drop(held);
        rx.recv_timeout(Duration::from_secs(1))
            .map(|f| f.bytes().to_vec())
    });
    let result = enqueue_bound_until(
        &e,
        &pool,
        &tx,
        None,
        Instant::now() + Duration::from_secs(1),
        &DrainDeadline::new(),
    );
    drop(tx);
    assert_eq!(result, Ok(()));
    assert_eq!(reader.join().unwrap().unwrap(), expected);
    assert_eq!(pool.storage_bytes(), FRAME_BYTES);
    assert_eq!(pool.available_slots(), 1);
}
#[test]
fn saturation_and_shutdown_refuse_within_bound_without_growing_storage() {
    let pool = FramePool::new(1);
    let (tx, rx) = sync_channel(1);
    let e = evidence();
    enqueue(&e, &pool, &tx).unwrap();
    let start = Instant::now();
    assert_eq!(
        enqueue_bound_until(
            &e,
            &pool,
            &tx,
            None,
            start + Duration::from_millis(20),
            &DrainDeadline::new()
        ),
        Err(EnqueueError::Capacity)
    );
    assert!(start.elapsed() < Duration::from_millis(500));
    let stop = DrainDeadline::new();
    stop.request();
    assert_eq!(
        enqueue_bound_until(&e, &pool, &tx, None, Instant::now(), &stop),
        Err(EnqueueError::Capacity)
    );
    assert_eq!(pool.storage_bytes(), FRAME_BYTES);
    drop(rx.recv().unwrap());
    drop(rx);
    assert_eq!(
        enqueue_bound_until(
            &e,
            &pool,
            &tx,
            None,
            Instant::now() + Duration::from_secs(1),
            &DrainDeadline::new()
        ),
        Err(EnqueueError::Disconnected)
    );
    assert_eq!(pool.available_slots(), 1);
}
