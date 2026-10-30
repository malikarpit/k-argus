// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! Adversarial Stress Testing Suite for `kargus-crypto` C-ABI FFI Boundary.
//!
//! Evaluates:
//! 1. Deliberate pointer misalignment (+1..+7 byte offsets) on all public FFI symbols.
//! 2. Zero-length payload handling for DSSE in-toto compatibility.
//! 3. Batch boundary conditions: 0, 1, 64, 65, 1024, 1025, and usize::MAX.
//! 4. Fail-closed guarantees under adversarial corruption and mixed batches.
//! 5. Concurrency and zero-abort resilience under stress.

#![allow(clippy::manual_dangling_ptr)]

use ed25519_dalek::{Signer, SigningKey};
use kargus_crypto::*;
use rand::thread_rng;

// Helper to construct a deliberately misaligned pointer by byte offset
fn misalign_ptr<T>(ptr: *const T, offset: usize) -> *const T {
    ((ptr as usize) + offset) as *const T
}

fn misalign_mut_ptr<T>(ptr: *mut T, offset: usize) -> *mut T {
    ((ptr as usize) + offset) as *mut T
}

#[test]
fn test_adversarial_key_destroy_misaligned_and_null() {
    let mut rng = thread_rng();
    let sk = SigningKey::generate(&mut rng);
    let vk = sk.verifying_key();
    let pk_bytes = vk.to_bytes();

    unsafe {
        // Null pointer destroy must not panic or abort
        kargus_verifying_key_destroy(std::ptr::null_mut());

        let key_ptr = kargus_verifying_key_create(pk_bytes.as_ptr());
        assert!(!key_ptr.is_null());

        // Test misalignment offsets 1 through 7
        for offset in 1..=7 {
            let bad_ptr = misalign_mut_ptr(key_ptr, offset);
            // Must safely no-op without SIGABRT or LLVM non-unwinding panic
            kargus_verifying_key_destroy(bad_ptr);
        }

        // Clean up the actual valid pointer safely
        kargus_verifying_key_destroy(key_ptr);
    }
}

#[test]
fn test_adversarial_verify_chunked_misaligned_pointers() {
    let mut rng = thread_rng();
    let sk = SigningKey::generate(&mut rng);
    let vk = sk.verifying_key();
    let pk_bytes = vk.to_bytes();

    let pae = b"DSSEv1 4 test 5 ";
    let payload = b"hello";
    let mut msg = Vec::new();
    msg.extend_from_slice(pae);
    msg.extend_from_slice(payload);
    let sig = sk.sign(&msg);
    let sig_bytes = sig.to_bytes();

    unsafe {
        let key_ptr = kargus_verifying_key_create(pk_bytes.as_ptr());
        assert!(!key_ptr.is_null());

        // Test key_ptr misaligned with offsets 1 through 7
        for offset in 1..=7 {
            let unaligned_key = misalign_ptr(key_ptr, offset);
            let res = kargus_verify_dsse_chunked(
                unaligned_key,
                sig_bytes.as_ptr(),
                pae.as_ptr(),
                pae.len(),
                payload.as_ptr(),
                payload.len(),
            );
            assert_eq!(
                res,
                KargusVerifyResult::NullPointer as i32,
                "Expected NullPointer (-4) for key_ptr misaligned by {} bytes, got {}",
                offset,
                res
            );
        }

        // Test null key_ptr
        let res_null_key = kargus_verify_dsse_chunked(
            std::ptr::null(),
            sig_bytes.as_ptr(),
            pae.as_ptr(),
            pae.len(),
            payload.as_ptr(),
            payload.len(),
        );
        assert_eq!(res_null_key, KargusVerifyResult::NullPointer as i32);

        // Test null sig_ptr
        let res_null_sig = kargus_verify_dsse_chunked(
            key_ptr,
            std::ptr::null(),
            pae.as_ptr(),
            pae.len(),
            payload.as_ptr(),
            payload.len(),
        );
        assert_eq!(res_null_sig, KargusVerifyResult::NullPointer as i32);

        // Test null pae_prefix_ptr
        let res_null_pae = kargus_verify_dsse_chunked(
            key_ptr,
            sig_bytes.as_ptr(),
            std::ptr::null(),
            pae.len(),
            payload.as_ptr(),
            payload.len(),
        );
        assert_eq!(res_null_pae, KargusVerifyResult::NullPointer as i32);

        // Test null payload_ptr when payload_len > 0
        let res_null_payload = kargus_verify_dsse_chunked(
            key_ptr,
            sig_bytes.as_ptr(),
            pae.as_ptr(),
            pae.len(),
            std::ptr::null(),
            payload.len(),
        );
        assert_eq!(res_null_payload, KargusVerifyResult::NullPointer as i32);

        kargus_verifying_key_destroy(key_ptr);
    }
}

#[test]
fn test_adversarial_verify_batch_misaligned_pointers() {
    let mut rng = thread_rng();
    let sk = SigningKey::generate(&mut rng);
    let vk = sk.verifying_key();
    let pk_bytes = vk.to_bytes();

    let msg = b"adversarial batch item";
    let sig = sk.sign(msg);
    let sig_bytes = sig.to_bytes();

    unsafe {
        let key_ptr = kargus_verifying_key_create(pk_bytes.as_ptr());
        assert!(!key_ptr.is_null());

        let items = [KargusVerifyBatchItem {
            key_ptr,
            sig_ptr: sig_bytes.as_ptr(),
            message_ptr: msg.as_ptr(),
            message_len: msg.len(),
        }];
        let mut results = [999i32; 1];

        // 1. Misaligned items pointer (offsets 1 through 7)
        for offset in 1..=7 {
            let unaligned_items = misalign_ptr(items.as_ptr(), offset);
            let res = kargus_verify_dsse_batch(unaligned_items, 1, results.as_mut_ptr());
            assert_eq!(
                res,
                KargusVerifyResult::NullPointer as i32,
                "Expected NullPointer (-4) for items pointer misaligned by {} bytes, got {}",
                offset,
                res
            );
        }

        // 2. Misaligned out_results pointer (offsets 1 through 3)
        for offset in 1..=3 {
            let unaligned_res = misalign_mut_ptr(results.as_mut_ptr(), offset);
            let res = kargus_verify_dsse_batch(items.as_ptr(), 1, unaligned_res);
            assert_eq!(
                res,
                KargusVerifyResult::NullPointer as i32,
                "Expected NullPointer (-4) for out_results pointer misaligned by {} bytes, got {}",
                offset,
                res
            );
        }

        // 3. Misaligned individual key_ptr within an item (offsets 1 through 7)
        for offset in 1..=7 {
            let unaligned_key = misalign_ptr(key_ptr, offset);
            let bad_item = [KargusVerifyBatchItem {
                key_ptr: unaligned_key,
                sig_ptr: sig_bytes.as_ptr(),
                message_ptr: msg.as_ptr(),
                message_len: msg.len(),
            }];
            let mut item_res = [999i32; 1];
            let outcome = kargus_verify_dsse_batch(bad_item.as_ptr(), 1, item_res.as_mut_ptr());
            assert_eq!(outcome, KargusVerifyResult::Ok as i32);
            assert_eq!(
                item_res[0],
                KargusVerifyResult::NullPointer as i32,
                "Item result must be NullPointer (-4) for misaligned key_ptr offset {}",
                offset
            );
        }

        kargus_verifying_key_destroy(key_ptr);
    }
}

#[test]
fn test_adversarial_empty_payload_in_toto_semantics() {
    let mut rng = thread_rng();
    let sk = SigningKey::generate(&mut rng);
    let vk = sk.verifying_key();
    let pk_bytes = vk.to_bytes();

    // Standard in-toto DSSE empty payload PAE string: "DSSEv1 4 test 0 "
    let pae_prefix = b"DSSEv1 4 test 0 ";
    let sig_valid = sk.sign(pae_prefix);
    let sig_valid_bytes = sig_valid.to_bytes();

    unsafe {
        let key_ptr = kargus_verifying_key_create(pk_bytes.as_ptr());
        assert!(!key_ptr.is_null());

        // Case A: payload_len = 0, payload_ptr = NULL -> MUST SUCCEED (0)
        let res_null = kargus_verify_dsse_chunked(
            key_ptr,
            sig_valid_bytes.as_ptr(),
            pae_prefix.as_ptr(),
            pae_prefix.len(),
            std::ptr::null(),
            0,
        );
        assert_eq!(res_null, KargusVerifyResult::Ok as i32);

        // Case B: payload_len = 0, payload_ptr = valid non-null pointer -> MUST SUCCEED (0)
        let dummy = [0x42u8; 16];
        let res_valid_ptr = kargus_verify_dsse_chunked(
            key_ptr,
            sig_valid_bytes.as_ptr(),
            pae_prefix.as_ptr(),
            pae_prefix.len(),
            dummy.as_ptr(),
            0,
        );
        assert_eq!(res_valid_ptr, KargusVerifyResult::Ok as i32);

        // Case C: payload_len = 0, payload_ptr = misaligned odd address (0x1) -> MUST SUCCEED (0)
        let unaligned_dummy = 0x1 as *const u8;
        let res_unaligned = kargus_verify_dsse_chunked(
            key_ptr,
            sig_valid_bytes.as_ptr(),
            pae_prefix.as_ptr(),
            pae_prefix.len(),
            unaligned_dummy,
            0,
        );
        assert_eq!(res_unaligned, KargusVerifyResult::Ok as i32);

        // Case D: payload_len = 0 with TAMPERED signature -> MUST FAIL (-1)
        let mut bad_sig = sig_valid_bytes;
        bad_sig[5] ^= 0xFF;
        let res_tampered = kargus_verify_dsse_chunked(
            key_ptr,
            bad_sig.as_ptr(),
            pae_prefix.as_ptr(),
            pae_prefix.len(),
            std::ptr::null(),
            0,
        );
        assert_eq!(res_tampered, KargusVerifyResult::InvalidSignature as i32);

        // Case E: Batch verification with message_len = 0 and message_ptr = NULL
        let sig_empty_msg = sk.sign(b"");
        let sig_empty_bytes = sig_empty_msg.to_bytes();

        let batch_items = [
            KargusVerifyBatchItem {
                key_ptr,
                sig_ptr: sig_empty_bytes.as_ptr(),
                message_ptr: std::ptr::null(),
                message_len: 0,
            },
            KargusVerifyBatchItem {
                key_ptr,
                sig_ptr: sig_empty_bytes.as_ptr(),
                message_ptr: dummy.as_ptr(),
                message_len: 0,
            },
            KargusVerifyBatchItem {
                key_ptr,
                sig_ptr: sig_empty_bytes.as_ptr(),
                message_ptr: 0x1 as *const u8,
                message_len: 0,
            },
        ];
        let mut batch_results = [999i32; 3];
        let outcome = kargus_verify_dsse_batch(
            batch_items.as_ptr(),
            3,
            batch_results.as_mut_ptr(),
        );
        assert_eq!(outcome, KargusVerifyResult::Ok as i32);
        assert_eq!(batch_results[0], KargusVerifyResult::Ok as i32);
        assert_eq!(batch_results[1], KargusVerifyResult::Ok as i32);
        assert_eq!(batch_results[2], KargusVerifyResult::Ok as i32);

        kargus_verifying_key_destroy(key_ptr);
    }
}

#[test]
fn test_adversarial_batch_boundary_cases() {
    let mut rng = thread_rng();
    let sk = SigningKey::generate(&mut rng);
    let vk = sk.verifying_key();
    let pk_bytes = vk.to_bytes();

    let msg = b"batch boundary testing payload";
    let sig = sk.sign(msg);
    let sig_bytes = sig.to_bytes();

    unsafe {
        let key_ptr = kargus_verifying_key_create(pk_bytes.as_ptr());
        assert!(!key_ptr.is_null());

        // Boundary 1: count = 0 (Empty batch)
        // With NULL pointers
        let res_zero_null = kargus_verify_dsse_batch(std::ptr::null(), 0, std::ptr::null_mut());
        assert_eq!(res_zero_null, KargusVerifyResult::Ok as i32);

        // Boundary 2: count = 1 (Single item batch)
        let single_item = [KargusVerifyBatchItem {
            key_ptr,
            sig_ptr: sig_bytes.as_ptr(),
            message_ptr: msg.as_ptr(),
            message_len: msg.len(),
        }];
        let mut single_res = [999i32; 1];
        let res_one = kargus_verify_dsse_batch(single_item.as_ptr(), 1, single_res.as_mut_ptr());
        assert_eq!(res_one, KargusVerifyResult::Ok as i32);
        assert_eq!(single_res[0], KargusVerifyResult::Ok as i32);

        // Boundary 3: count = 64 (Stack allocation upper limit)
        let mut items_64 = Vec::with_capacity(64);
        for _ in 0..64 {
            items_64.push(KargusVerifyBatchItem {
                key_ptr,
                sig_ptr: sig_bytes.as_ptr(),
                message_ptr: msg.as_ptr(),
                message_len: msg.len(),
            });
        }
        let mut results_64 = [999i32; 64];
        let res_64 = kargus_verify_dsse_batch(items_64.as_ptr(), 64, results_64.as_mut_ptr());
        assert_eq!(res_64, KargusVerifyResult::Ok as i32);
        for (idx, &r) in results_64.iter().enumerate() {
            assert_eq!(r, KargusVerifyResult::Ok as i32, "Item {} failed", idx);
        }

        // Boundary 4: count = 65 (Stack limit crossing boundary)
        let mut items_65 = Vec::with_capacity(65);
        for _ in 0..65 {
            items_65.push(KargusVerifyBatchItem {
                key_ptr,
                sig_ptr: sig_bytes.as_ptr(),
                message_ptr: msg.as_ptr(),
                message_len: msg.len(),
            });
        }
        let mut results_65 = [999i32; 65];
        let res_65 = kargus_verify_dsse_batch(items_65.as_ptr(), 65, results_65.as_mut_ptr());
        // In kargus-crypto, the architectural design caps hot-path batches at MAX_BATCH = 64.
        // Therefore, count = 65 returns BufferTooLarge (-6) to prevent heap allocation.
        assert_eq!(
            res_65,
            KargusVerifyResult::BufferTooLarge as i32,
            "Expected BufferTooLarge (-6) for count = 65 exceeding MAX_BATCH=64"
        );
        // Verify results buffer was NOT touched / remained fail-closed
        assert_eq!(results_65[0], 999i32);

        // Boundary 5: count = 1024
        let mut results_1024 = vec![999i32; 1024];
        let res_1024 = kargus_verify_dsse_batch(items_64.as_ptr(), 1024, results_1024.as_mut_ptr());
        assert_eq!(res_1024, KargusVerifyResult::BufferTooLarge as i32);

        // Boundary 6: count = 1025 (> 1024)
        let mut results_1025 = vec![999i32; 1025];
        let res_1025 = kargus_verify_dsse_batch(items_64.as_ptr(), 1025, results_1025.as_mut_ptr());
        assert_eq!(res_1025, KargusVerifyResult::BufferTooLarge as i32);

        // Boundary 7: count = usize::MAX (Integer overflow protection)
        let mut dummy_res = [999i32; 1];
        let res_overflow = kargus_verify_dsse_batch(items_64.as_ptr(), usize::MAX, dummy_res.as_mut_ptr());
        assert_eq!(res_overflow, KargusVerifyResult::BufferTooLarge as i32);

        kargus_verifying_key_destroy(key_ptr);
    }
}

#[test]
fn test_adversarial_fail_closed_mixed_batch_isolation() {
    let mut rng = thread_rng();
    let sk1 = SigningKey::generate(&mut rng);
    let vk1 = sk1.verifying_key();
    let pk1_bytes = vk1.to_bytes();

    let sk2 = SigningKey::generate(&mut rng);
    let vk2 = sk2.verifying_key();
    let pk2_bytes = vk2.to_bytes();

    let msg1 = b"valid message 1";
    let msg2 = b"valid message 2";
    let sig1 = sk1.sign(msg1).to_bytes();
    let sig2 = sk2.sign(msg2).to_bytes();

    // Corrupted signature (flipped bit in scalar part)
    let mut corrupted_sig = sig1;
    corrupted_sig[0] ^= 0x01;

    // Malformed signature (all 0xFF bytes - non-canonical scalar)
    let malformed_sig = [0xFFu8; 64];

    unsafe {
        let key1 = kargus_verifying_key_create(pk1_bytes.as_ptr());
        let key2 = kargus_verifying_key_create(pk2_bytes.as_ptr());

        let batch_items = [
            // Item 0: Valid item (Key 1, Sig 1, Msg 1)
            KargusVerifyBatchItem {
                key_ptr: key1,
                sig_ptr: sig1.as_ptr(),
                message_ptr: msg1.as_ptr(),
                message_len: msg1.len(),
            },
            // Item 1: Corrupted signature
            KargusVerifyBatchItem {
                key_ptr: key1,
                sig_ptr: corrupted_sig.as_ptr(),
                message_ptr: msg1.as_ptr(),
                message_len: msg1.len(),
            },
            // Item 2: Valid item (Key 2, Sig 2, Msg 2)
            KargusVerifyBatchItem {
                key_ptr: key2,
                sig_ptr: sig2.as_ptr(),
                message_ptr: msg2.as_ptr(),
                message_len: msg2.len(),
            },
            // Item 3: Malformed signature (non-canonical encoding)
            KargusVerifyBatchItem {
                key_ptr: key1,
                sig_ptr: malformed_sig.as_ptr(),
                message_ptr: msg1.as_ptr(),
                message_len: msg1.len(),
            },
            // Item 4: Null key pointer
            KargusVerifyBatchItem {
                key_ptr: std::ptr::null(),
                sig_ptr: sig1.as_ptr(),
                message_ptr: msg1.as_ptr(),
                message_len: msg1.len(),
            },
            // Item 5: Misaligned key pointer (odd address)
            KargusVerifyBatchItem {
                key_ptr: misalign_ptr(key1, 1),
                sig_ptr: sig1.as_ptr(),
                message_ptr: msg1.as_ptr(),
                message_len: msg1.len(),
            },
            // Item 6: Message length exceeding max buffer (65536 + 256 + 1)
            KargusVerifyBatchItem {
                key_ptr: key1,
                sig_ptr: sig1.as_ptr(),
                message_ptr: msg1.as_ptr(),
                message_len: 65536 + 256 + 1,
            },
            // Item 7: Valid item (Key 1, Sig 1, Msg 1)
            KargusVerifyBatchItem {
                key_ptr: key1,
                sig_ptr: sig1.as_ptr(),
                message_ptr: msg1.as_ptr(),
                message_len: msg1.len(),
            },
        ];

        // Initialize results with non-zero, non-error sentinel (e.g. 777)
        let mut results = [777i32; 8];

        let outcome = kargus_verify_dsse_batch(batch_items.as_ptr(), 8, results.as_mut_ptr());
        assert_eq!(outcome, KargusVerifyResult::Ok as i32);

        // Assert exact, rigorous status per item:
        assert_eq!(
            results[0],
            KargusVerifyResult::Ok as i32,
            "Item 0 (valid) must succeed"
        );
        assert_eq!(
            results[1],
            KargusVerifyResult::InvalidSignature as i32,
            "Item 1 (corrupted sig) must fail-closed with InvalidSignature (-1)"
        );
        assert_eq!(
            results[2],
            KargusVerifyResult::Ok as i32,
            "Item 2 (valid) must succeed"
        );
        assert_eq!(
            results[3],
            KargusVerifyResult::MalformedSignature as i32,
            "Item 3 (malformed sig) must return MalformedSignature (-3)"
        );
        assert_eq!(
            results[4],
            KargusVerifyResult::NullPointer as i32,
            "Item 4 (null key) must return NullPointer (-4)"
        );
        assert_eq!(
            results[5],
            KargusVerifyResult::NullPointer as i32,
            "Item 5 (misaligned key) must return NullPointer (-4)"
        );
        assert_eq!(
            results[6],
            KargusVerifyResult::BufferTooLarge as i32,
            "Item 6 (oversized msg) must return BufferTooLarge (-6)"
        );
        assert_eq!(
            results[7],
            KargusVerifyResult::Ok as i32,
            "Item 7 (valid) must succeed"
        );

        kargus_verifying_key_destroy(key1);
        kargus_verifying_key_destroy(key2);
    }
}

#[test]
fn test_adversarial_concurrent_stress() {
    use std::sync::Arc;
    use std::thread;

    let mut rng = thread_rng();
    let sk = SigningKey::generate(&mut rng);
    let vk = sk.verifying_key();
    let pk_bytes = Arc::new(vk.to_bytes());

    let msg = Arc::new(b"concurrent stress test payload".to_vec());
    let sig = Arc::new(sk.sign(&msg).to_bytes());

    let mut handles = Vec::new();
    for thread_id in 0..4 {
        let pk = Arc::clone(&pk_bytes);
        let m = Arc::clone(&msg);
        let s = Arc::clone(&sig);

        handles.push(thread::spawn(move || {
            for iter in 0..500 {
                unsafe {
                    let key = kargus_verifying_key_create(pk.as_ptr());
                    assert!(!key.is_null());

                    // Mix of valid and adversarial checks
                    if iter % 5 == 0 {
                        // Misaligned key check
                        let unaligned = misalign_ptr(key, (thread_id % 7) + 1);
                        let res = kargus_verify_dsse_chunked(
                            unaligned,
                            s.as_ptr(),
                            b"DSSEv1 4 test 5 ".as_ptr(),
                            16,
                            m.as_ptr(),
                            m.len(),
                        );
                        assert_eq!(res, KargusVerifyResult::NullPointer as i32);
                    } else if iter % 5 == 1 {
                        // Empty payload check
                        let pae = b"DSSEv1 4 test 0 ";
                        let res = kargus_verify_dsse_chunked(
                            key,
                            s.as_ptr(),
                            pae.as_ptr(),
                            pae.len(),
                            std::ptr::null(),
                            0,
                        );
                        // Signature is for `m`, not `pae`, so expect InvalidSignature (-1) safely
                        assert_eq!(res, KargusVerifyResult::InvalidSignature as i32);
                    } else {
                        // Valid micro-batch
                        let items = [KargusVerifyBatchItem {
                            key_ptr: key,
                            sig_ptr: s.as_ptr(),
                            message_ptr: m.as_ptr(),
                            message_len: m.len(),
                        }];
                        let mut results = [999i32; 1];
                        let outcome = kargus_verify_dsse_batch(items.as_ptr(), 1, results.as_mut_ptr());
                        assert_eq!(outcome, KargusVerifyResult::Ok as i32);
                        assert_eq!(results[0], KargusVerifyResult::Ok as i32);
                    }

                    kargus_verifying_key_destroy(key);
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("Concurrent stress thread panicked");
    }
}
