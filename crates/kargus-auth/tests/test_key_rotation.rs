//! # test_key_rotation.rs
//! Concurrency and Zero-Downtime Cryptographic Key Ring Rollover Tests.
//! Validates Theorem 24.1, ADR-0005, and Invariants INV-KEY-01 through INV-KEY-05.

use ed25519_dalek::Signer;
use kargus_auth::rotation::KeyRotationManager;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[test]
fn test_concurrent_zero_downtime_key_rotation() {
    let grace_period_sec = 60;
    let manager = Arc::new(RwLock::new(KeyRotationManager::new(
        "auth-authority-test".into(),
        grace_period_sec,
    )));

    // Shared key ring accessible by simulated PEP admission gates
    let initial_ring = manager.read().unwrap().export_public_key_ring();
    let ring_holder = Arc::new(RwLock::new(initial_ring));

    let stop_signal = Arc::new(AtomicBool::new(false));
    let total_admitted = Arc::new(AtomicUsize::new(0));
    let total_vetoed = Arc::new(AtomicUsize::new(0));

    let mut worker_handles = Vec::new();

    // Spawn 8 concurrent worker threads generating and verifying capability tokens
    for worker_id in 0..8 {
        let mgr_ref = Arc::clone(&manager);
        let ring_ref = Arc::clone(&ring_holder);
        let stop_ref = Arc::clone(&stop_signal);
        let admitted_ref = Arc::clone(&total_admitted);
        let vetoed_ref = Arc::clone(&total_vetoed);

        let handle = thread::spawn(move || {
            let mut local_count = 0;
            while !stop_ref.load(Ordering::Relaxed) {
                // 1. Minter signs payload with current active key
                let payload = format!("TOKEN_PAYLOAD_WORKER_{}_{}", worker_id, local_count);
                let (key_id, signature) = {
                    let mgr = mgr_ref.read().unwrap();
                    mgr.sign_payload(payload.as_bytes())
                };

                // 2. PEP admission gate verifies signature against current public key ring
                let now_sec = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();

                let ring = ring_ref.read().unwrap().clone();
                match ring.verify_signature(&key_id, payload.as_bytes(), &signature, now_sec) {
                    Ok(()) => {
                        admitted_ref.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_err) => {
                        vetoed_ref.fetch_add(1, Ordering::Relaxed);
                    }
                }

                local_count += 1;
                thread::yield_now();
            }
        });
        worker_handles.push(handle);
    }

    // Allow workers to ramp up to full throughput
    thread::sleep(Duration::from_millis(50));

    // Mid-stream asynchronous key rotation 1: Stage Key 2
    let staged_id = {
        let mut mgr = manager.write().unwrap();
        let id = mgr.stage_new_key();
        // Propagate updated public key ring to PEP ring holder
        *ring_holder.write().unwrap() = mgr.export_public_key_ring();
        id
    };
    assert!(!staged_id.is_empty());

    thread::sleep(Duration::from_millis(50));

    // Rotate Key 1 -> Key 2
    {
        let mut mgr = manager.write().unwrap();
        let (old_id, new_id) = mgr.rotate_active_key().expect("rotation should succeed");
        assert_eq!(new_id, staged_id);
        assert_ne!(old_id, new_id);
        // Propagate rotated key ring with active Key 2 & retiring Key 1
        *ring_holder.write().unwrap() = mgr.export_public_key_ring();
    }

    thread::sleep(Duration::from_millis(50));

    // Mid-stream asynchronous key rotation 2: Stage Key 3 & Rotate Key 2 -> Key 3
    {
        let mut mgr = manager.write().unwrap();
        let _key3_id = mgr.stage_new_key();
        *ring_holder.write().unwrap() = mgr.export_public_key_ring();
        let _ = mgr
            .rotate_active_key()
            .expect("second rotation should succeed");
        *ring_holder.write().unwrap() = mgr.export_public_key_ring();
    }

    // Keep the drill running for at least 250ms post-rotation and until the target
    // volume of 500 verified tokens is reached (bounded by a 10s ceiling for debug CI VMs).
    let post_rotation_start = Instant::now();
    while post_rotation_start.elapsed() < Duration::from_millis(250)
        || (total_admitted.load(Ordering::Relaxed) < 500
            && post_rotation_start.elapsed() < Duration::from_secs(10))
    {
        thread::sleep(Duration::from_millis(25));
    }

    // Stop workers and join threads
    stop_signal.store(true, Ordering::SeqCst);
    for handle in worker_handles {
        handle.join().unwrap();
    }

    let admitted = total_admitted.load(Ordering::SeqCst);
    let vetoed = total_vetoed.load(Ordering::SeqCst);

    println!(
        "Concurrent Key Rotation Drill Results: Admitted = {}, False Vetoes = {}",
        admitted, vetoed
    );

    // ZERO DOWNTIME THEOREM VERIFICATION (Theorem 24.1)
    assert!(
        admitted >= 500,
        "High-throughput worker pool must process >=500 tokens during drill (actual: {})",
        admitted
    );
    assert_eq!(
        vetoed, 0,
        "Zero False Vetoes Mandate: Zero legitimate tokens must be rejected during key rollover (actual: {})",
        vetoed
    );
}

#[test]
fn test_neg_key_01_staged_key_rejection() {
    let mut mgr = KeyRotationManager::new("auth-test".into(), 60);
    let staged_id = mgr.stage_new_key();

    // Fabricate signature using staged key directly
    let staged_key = mgr.staged_key().unwrap();
    let payload = b"UNAUTHORIZED_EARLY_PAYLOAD";
    let sig = staged_key.signing_key.sign(payload).to_bytes();

    let ring = mgr.export_public_key_ring();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // Verification must fail closed because key is not yet active
    let res = ring.verify_signature(&staged_id, payload, &sig, now);
    assert_eq!(res, Err("KEY_ID_UNKNOWN")); // Staged keys are omitted from active PEP verification ring
}

#[test]
fn test_neg_key_02_expired_grace_period_rejection() {
    let mut mgr = KeyRotationManager::new("auth-test".into(), 10); // 10s grace period
    let (key1_id, sig1) = mgr.sign_payload(b"CANONICAL_ACTION");

    mgr.stage_new_key();
    mgr.rotate_active_key().unwrap();

    let ring = mgr.export_public_key_ring();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // Within grace period (t = now + 5s): allowed
    assert!(ring
        .verify_signature(&key1_id, b"CANONICAL_ACTION", &sig1, now + 5)
        .is_ok());

    // Beyond grace period (t = now + 11s): vetoed
    assert_eq!(
        ring.verify_signature(&key1_id, b"CANONICAL_ACTION", &sig1, now + 11),
        Err("KEY_REVOKED_OR_EXPIRED")
    );
}

#[test]
fn test_neg_key_03_unknown_key_id_rejection() {
    let mgr = KeyRotationManager::new("auth-test".into(), 60);
    let ring = mgr.export_public_key_ring();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let fake_sig = [0u8; 64];
    assert_eq!(
        ring.verify_signature("nonexistent_key_id", b"PAYLOAD", &fake_sig, now),
        Err("KEY_ID_UNKNOWN")
    );
}

#[test]
fn test_neg_key_04_revoked_key_rejection() {
    let mut mgr = KeyRotationManager::new("auth-test".into(), 60);
    let (key_id, sig) = mgr.sign_payload(b"AUTHORIZED_PAYLOAD");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // Revoke key
    mgr.revoke_key(&key_id, now);
    let ring = mgr.export_public_key_ring();

    assert_eq!(
        ring.verify_signature(&key_id, b"AUTHORIZED_PAYLOAD", &sig, now),
        Err("KEY_REVOKED")
    );
}
