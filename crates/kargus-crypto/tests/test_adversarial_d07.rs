// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! Rust-Side Adversarial Stress Suite for D07 Cryptographic Datapath FFI.
//! Tests:
//! 1. Systematic bit-flips across all 64 bytes of signature under pure RFC 8032 streaming.
//! 2. Edge-case payload lengths (0B, 1B, 65536B, 65537B).
//! 3. Rapid burst loop of 2,500 verifications to verify monotonic stability.
//! 4. Malformed public key points (non-decompressible Edwards points).

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use kargus_crypto::*;
use rand::thread_rng;

#[test]
fn test_d07_adversarial_malformed_public_keys() {
    let mut found_fail = false;
    for b in 0..=255u8 {
        let bytes = [b; 32];
        if VerifyingKey::from_bytes(&bytes).is_err() {
            let ptr = unsafe { kargus_verifying_key_create(bytes.as_ptr()) };
            assert!(ptr.is_null());
            found_fail = true;
            break;
        }
    }
    assert!(
        found_fail,
        "Expected at least one non-decompressible point byte"
    );
}

#[test]
fn test_d07_adversarial_exhaustive_signature_bitflips() {
    let mut rng = thread_rng();
    let sk = SigningKey::generate(&mut rng);
    let vk = sk.verifying_key();
    let pk_bytes = vk.to_bytes();

    let pae_prefix = b"DSSEv1 4 test 32 ";
    let payload = [0x5Au8; 32];
    let mut full_msg = Vec::new();
    full_msg.extend_from_slice(pae_prefix);
    full_msg.extend_from_slice(&payload);
    let sig = sk.sign(&full_msg);
    let sig_bytes = sig.to_bytes();

    unsafe {
        let key_ptr = kargus_verifying_key_create(pk_bytes.as_ptr());
        assert!(!key_ptr.is_null());

        // Baseline valid signature
        let res_valid = kargus_verify_dsse_chunked(
            key_ptr,
            sig_bytes.as_ptr(),
            pae_prefix.as_ptr(),
            pae_prefix.len(),
            payload.as_ptr(),
            payload.len(),
        );
        assert_eq!(res_valid, KargusVerifyResult::Ok as i32);

        // Exhaustive bit-flip across all 64 bytes (8 bits per byte = 512 bit flips)
        for byte_idx in 0..64 {
            for bit_idx in 0..8 {
                let mut corrupted = sig_bytes;
                corrupted[byte_idx] ^= 1 << bit_idx;

                let res = kargus_verify_dsse_chunked(
                    key_ptr,
                    corrupted.as_ptr(),
                    pae_prefix.as_ptr(),
                    pae_prefix.len(),
                    payload.as_ptr(),
                    payload.len(),
                );
                assert!(
                    res == KargusVerifyResult::InvalidSignature as i32
                        || res == KargusVerifyResult::MalformedSignature as i32,
                    "Expected InvalidSignature or MalformedSignature, got {}",
                    res
                );
            }
        }

        kargus_verifying_key_destroy(key_ptr);
    }
}

#[test]
fn test_d07_adversarial_payload_boundaries() {
    let mut rng = thread_rng();
    let sk = SigningKey::generate(&mut rng);
    let vk = sk.verifying_key();
    let pk_bytes = vk.to_bytes();

    unsafe {
        let key_ptr = kargus_verifying_key_create(pk_bytes.as_ptr());
        assert!(!key_ptr.is_null());

        // 1. 0-byte payload with NULL pointer
        let pae_0 = b"DSSEv1 4 test 0 ";
        let sig_0 = sk.sign(pae_0).to_bytes();
        let res_0 = kargus_verify_dsse_chunked(
            key_ptr,
            sig_0.as_ptr(),
            pae_0.as_ptr(),
            pae_0.len(),
            std::ptr::null(),
            0,
        );
        assert_eq!(res_0, KargusVerifyResult::Ok as i32);

        // 2. 1-byte payload
        let pae_1 = b"DSSEv1 4 test 1 ";
        let payload_1 = [0x42u8; 1];
        let mut msg_1 = Vec::new();
        msg_1.extend_from_slice(pae_1);
        msg_1.extend_from_slice(&payload_1);
        let sig_1 = sk.sign(&msg_1).to_bytes();
        let res_1 = kargus_verify_dsse_chunked(
            key_ptr,
            sig_1.as_ptr(),
            pae_1.as_ptr(),
            pae_1.len(),
            payload_1.as_ptr(),
            1,
        );
        assert_eq!(res_1, KargusVerifyResult::Ok as i32);

        // 3. 65,536-byte payload (exact boundary)
        let pae_max = b"DSSEv1 4 test 65536 ";
        let payload_max = vec![0x7Eu8; 65536];
        let mut msg_max = Vec::new();
        msg_max.extend_from_slice(pae_max);
        msg_max.extend_from_slice(&payload_max);
        let sig_max = sk.sign(&msg_max).to_bytes();
        let res_max = kargus_verify_dsse_chunked(
            key_ptr,
            sig_max.as_ptr(),
            pae_max.as_ptr(),
            pae_max.len(),
            payload_max.as_ptr(),
            payload_max.len(),
        );
        assert_eq!(res_max, KargusVerifyResult::Ok as i32);

        // 4. 65,537-byte payload (> MAX_FRAME_SIZE)
        let payload_overflow = vec![0x7Eu8; 65537];
        let dummy_sig = [0u8; 64];
        let res_overflow = kargus_verify_dsse_chunked(
            key_ptr,
            dummy_sig.as_ptr(),
            pae_max.as_ptr(),
            pae_max.len(),
            payload_overflow.as_ptr(),
            payload_overflow.len(),
        );
        assert_eq!(res_overflow, KargusVerifyResult::BufferTooLarge as i32);

        kargus_verifying_key_destroy(key_ptr);
    }
}

#[test]
fn test_d07_adversarial_rapid_burst_loop() {
    let mut rng = thread_rng();
    let sk = SigningKey::generate(&mut rng);
    let vk = sk.verifying_key();
    let pk_bytes = vk.to_bytes();

    let pae_prefix = b"DSSEv1 4 test 64 ";
    let payload = [0x33u8; 64];
    let mut msg = Vec::new();
    msg.extend_from_slice(pae_prefix);
    msg.extend_from_slice(&payload);
    let sig = sk.sign(&msg).to_bytes();

    unsafe {
        let key_ptr = kargus_verifying_key_create(pk_bytes.as_ptr());
        assert!(!key_ptr.is_null());

        // Run 2,500 iterations in rapid loop
        for _ in 0..2500 {
            let res = kargus_verify_dsse_chunked(
                key_ptr,
                sig.as_ptr(),
                pae_prefix.as_ptr(),
                pae_prefix.len(),
                payload.as_ptr(),
                payload.len(),
            );
            assert_eq!(res, KargusVerifyResult::Ok as i32);
        }

        kargus_verifying_key_destroy(key_ptr);
    }
}
