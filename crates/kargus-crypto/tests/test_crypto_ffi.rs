// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

use ed25519_dalek::{Signer, SigningKey};
use kargus_crypto::*;

#[test]
fn test_verifying_key_lifecycle() {
    let mut rng = rand::thread_rng();
    let signing_key = SigningKey::generate(&mut rng);
    let verifying_key = signing_key.verifying_key();
    let pk_bytes = verifying_key.to_bytes();

    unsafe {
        let key_ptr = kargus_verifying_key_create(pk_bytes.as_ptr());
        assert!(!key_ptr.is_null());
        kargus_verifying_key_destroy(key_ptr);
    }
}

#[test]
fn test_verify_chunked_valid_and_invalid() {
    let mut rng = rand::thread_rng();
    let signing_key = SigningKey::generate(&mut rng);
    let verifying_key = signing_key.verifying_key();
    let pk_bytes = verifying_key.to_bytes();

    let pae_prefix = b"DSSEv1 4 test 5 ";
    let payload = b"hello";
    let mut full_msg = Vec::new();
    full_msg.extend_from_slice(pae_prefix);
    full_msg.extend_from_slice(payload);

    let sig = signing_key.sign(&full_msg);
    let sig_bytes = sig.to_bytes();

    unsafe {
        let key_ptr = kargus_verifying_key_create(pk_bytes.as_ptr());
        assert!(!key_ptr.is_null());

        // Valid signature
        let res = kargus_verify_dsse_chunked(
            key_ptr,
            sig_bytes.as_ptr(),
            pae_prefix.as_ptr(),
            pae_prefix.len(),
            payload.as_ptr(),
            payload.len(),
        );
        assert_eq!(res, KargusVerifyResult::Ok as i32);

        // Tampered signature
        let mut bad_sig = sig_bytes;
        bad_sig[0] ^= 0x01;
        let res_bad = kargus_verify_dsse_chunked(
            key_ptr,
            bad_sig.as_ptr(),
            pae_prefix.as_ptr(),
            pae_prefix.len(),
            payload.as_ptr(),
            payload.len(),
        );
        assert_eq!(res_bad, KargusVerifyResult::InvalidSignature as i32);

        kargus_verifying_key_destroy(key_ptr);
    }
}

#[test]
fn test_verify_batch_mixed() {
    let mut rng = rand::thread_rng();
    let sk1 = SigningKey::generate(&mut rng);
    let vk1 = sk1.verifying_key();
    let pk1_bytes = vk1.to_bytes();

    let sk2 = SigningKey::generate(&mut rng);
    let vk2 = sk2.verifying_key();
    let pk2_bytes = vk2.to_bytes();

    let msg1 = b"batch_msg_1";
    let msg2 = b"batch_msg_2";

    let sig1 = sk1.sign(msg1);
    let sig2 = sk2.sign(msg2);

    let sig1_bytes = sig1.to_bytes();
    let sig2_bytes = sig2.to_bytes();

    unsafe {
        let key1 = kargus_verifying_key_create(pk1_bytes.as_ptr());
        let key2 = kargus_verifying_key_create(pk2_bytes.as_ptr());

        let items = [
            KargusVerifyBatchItem {
                key_ptr: key1,
                sig_ptr: sig1_bytes.as_ptr(),
                message_ptr: msg1.as_ptr(),
                message_len: msg1.len(),
            },
            KargusVerifyBatchItem {
                key_ptr: key2,
                sig_ptr: sig2_bytes.as_ptr(),
                message_ptr: msg2.as_ptr(),
                message_len: msg2.len(),
            },
            KargusVerifyBatchItem {
                key_ptr: key1,
                sig_ptr: sig2_bytes.as_ptr(), // wrong signature
                message_ptr: msg1.as_ptr(),
                message_len: msg1.len(),
            },
        ];

        let mut results = [0i32; 3];
        let outcome = kargus_verify_dsse_batch(items.as_ptr(), 3, results.as_mut_ptr());
        assert_eq!(outcome, KargusVerifyResult::Ok as i32);

        assert_eq!(results[0], KargusVerifyResult::Ok as i32);
        assert_eq!(results[1], KargusVerifyResult::Ok as i32);
        assert_eq!(results[2], KargusVerifyResult::InvalidSignature as i32);

        kargus_verifying_key_destroy(key1);
        kargus_verifying_key_destroy(key2);
    }
}

#[test]
fn test_pointer_misalignment_safety() {
    let mut rng = rand::thread_rng();
    let signing_key = SigningKey::generate(&mut rng);
    let verifying_key = signing_key.verifying_key();
    let pk_bytes = verifying_key.to_bytes();

    let pae_prefix = b"DSSEv1 4 test 5 ";
    let payload = b"hello";
    let mut full_msg = Vec::new();
    full_msg.extend_from_slice(pae_prefix);
    full_msg.extend_from_slice(payload);
    let sig = signing_key.sign(&full_msg);
    let sig_bytes = sig.to_bytes();

    unsafe {
        let key_ptr = kargus_verifying_key_create(pk_bytes.as_ptr());
        assert!(!key_ptr.is_null());

        // Construct deliberately misaligned pointer (odd address)
        let unaligned_key_ptr = ((key_ptr as usize) | 1) as *const ed25519_dalek::VerifyingKey;

        // Verification must return NullPointer (-4) without SIGABRT or non-unwinding abort
        let res = kargus_verify_dsse_chunked(
            unaligned_key_ptr,
            sig_bytes.as_ptr(),
            pae_prefix.as_ptr(),
            pae_prefix.len(),
            payload.as_ptr(),
            payload.len(),
        );
        assert_eq!(res, KargusVerifyResult::NullPointer as i32);

        // Destroy on unaligned pointer must safely no-op without abort
        kargus_verifying_key_destroy(unaligned_key_ptr as *mut _);

        // Batch verification with unaligned items pointer
        let items = [KargusVerifyBatchItem {
            key_ptr,
            sig_ptr: sig_bytes.as_ptr(),
            message_ptr: full_msg.as_ptr(),
            message_len: full_msg.len(),
        }];
        let mut results = [0i32; 1];

        let unaligned_items_ptr = ((items.as_ptr() as usize) | 1) as *const KargusVerifyBatchItem;
        let batch_res = kargus_verify_dsse_batch(unaligned_items_ptr, 1, results.as_mut_ptr());
        assert_eq!(batch_res, KargusVerifyResult::NullPointer as i32);

        // Unaligned out_results pointer
        let unaligned_results_ptr = ((results.as_mut_ptr() as usize) | 1) as *mut i32;
        let batch_res2 = kargus_verify_dsse_batch(items.as_ptr(), 1, unaligned_results_ptr);
        assert_eq!(batch_res2, KargusVerifyResult::NullPointer as i32);

        kargus_verifying_key_destroy(key_ptr);
    }
}

#[test]
fn test_empty_payload_support() {
    let mut rng = rand::thread_rng();
    let signing_key = SigningKey::generate(&mut rng);
    let verifying_key = signing_key.verifying_key();
    let pk_bytes = verifying_key.to_bytes();

    // Standard in-toto empty payload PAE: "DSSEv1 <len_type> <type> 0 "
    let pae_prefix = b"DSSEv1 4 test 0 ";
    let sig = signing_key.sign(pae_prefix);
    let sig_bytes = sig.to_bytes();

    unsafe {
        let key_ptr = kargus_verifying_key_create(pk_bytes.as_ptr());
        assert!(!key_ptr.is_null());

        // 1. Chunked verification with null payload pointer and length 0
        let res = kargus_verify_dsse_chunked(
            key_ptr,
            sig_bytes.as_ptr(),
            pae_prefix.as_ptr(),
            pae_prefix.len(),
            std::ptr::null(),
            0,
        );
        assert_eq!(res, KargusVerifyResult::Ok as i32);

        // 2. Batch verification with null message pointer and length 0
        let sig_empty = signing_key.sign(b"");
        let sig_empty_bytes = sig_empty.to_bytes();

        let items = [KargusVerifyBatchItem {
            key_ptr,
            sig_ptr: sig_empty_bytes.as_ptr(),
            message_ptr: std::ptr::null(),
            message_len: 0,
        }];
        let mut results = [0i32; 1];
        let outcome = kargus_verify_dsse_batch(items.as_ptr(), 1, results.as_mut_ptr());
        assert_eq!(outcome, KargusVerifyResult::Ok as i32);
        assert_eq!(results[0], KargusVerifyResult::Ok as i32);

        kargus_verifying_key_destroy(key_ptr);
    }
}

#[test]
fn test_batch_count_zero_and_fail_closed_defaults() {
    // Count == 0 should return Ok(0) immediately
    unsafe {
        let outcome = kargus_verify_dsse_batch(std::ptr::null(), 0, std::ptr::null_mut());
        assert_eq!(outcome, KargusVerifyResult::Ok as i32);
    }

    let mut rng = rand::thread_rng();
    let signing_key = SigningKey::generate(&mut rng);
    let verifying_key = signing_key.verifying_key();
    let pk_bytes = verifying_key.to_bytes();

    unsafe {
        let key = kargus_verifying_key_create(pk_bytes.as_ptr());

        // Malformed signature (all 0xFF bytes - non-canonical scalar)
        let malformed_sig = [0xFFu8; 64];
        let msg = b"test message";

        let items = [
            KargusVerifyBatchItem {
                key_ptr: key,
                sig_ptr: malformed_sig.as_ptr(),
                message_ptr: msg.as_ptr(),
                message_len: msg.len(),
            },
            KargusVerifyBatchItem {
                key_ptr: std::ptr::null(), // Null pointer item
                sig_ptr: malformed_sig.as_ptr(),
                message_ptr: msg.as_ptr(),
                message_len: msg.len(),
            },
        ];

        let mut results = [999i32; 2];
        let outcome = kargus_verify_dsse_batch(items.as_ptr(), 2, results.as_mut_ptr());
        assert_eq!(outcome, KargusVerifyResult::Ok as i32);
        // Item 0: malformed signature should yield MalformedSignature (-3)
        assert_eq!(results[0], KargusVerifyResult::MalformedSignature as i32);
        // Item 1: null pointer should yield NullPointer (-4)
        assert_eq!(results[1], KargusVerifyResult::NullPointer as i32);

        kargus_verifying_key_destroy(key);
    }
}

#[test]
fn test_batch_maximum_capacity_64() {
    let mut rng = rand::thread_rng();
    let sk = SigningKey::generate(&mut rng);
    let vk = sk.verifying_key();
    let pk_bytes = vk.to_bytes();

    let msg = b"benchmark micro batch message";
    let sig = sk.sign(msg);
    let sig_bytes = sig.to_bytes();

    unsafe {
        let key = kargus_verifying_key_create(pk_bytes.as_ptr());
        assert!(!key.is_null());

        let mut items = Vec::with_capacity(64);
        for _ in 0..64 {
            items.push(KargusVerifyBatchItem {
                key_ptr: key,
                sig_ptr: sig_bytes.as_ptr(),
                message_ptr: msg.as_ptr(),
                message_len: msg.len(),
            });
        }

        let mut results = [0i32; 64];
        let outcome = kargus_verify_dsse_batch(items.as_ptr(), 64, results.as_mut_ptr());
        assert_eq!(outcome, KargusVerifyResult::Ok as i32);
        for &res in &results {
            assert_eq!(res, KargusVerifyResult::Ok as i32);
        }

        // 65 items exceeds capacity and must be rejected as BufferTooLarge (-6)
        items.push(KargusVerifyBatchItem {
            key_ptr: key,
            sig_ptr: sig_bytes.as_ptr(),
            message_ptr: msg.as_ptr(),
            message_len: msg.len(),
        });
        let mut results_overflow = [0i32; 65];
        let outcome_overflow =
            kargus_verify_dsse_batch(items.as_ptr(), 65, results_overflow.as_mut_ptr());
        assert_eq!(outcome_overflow, KargusVerifyResult::BufferTooLarge as i32);

        kargus_verifying_key_destroy(key);
    }
}
