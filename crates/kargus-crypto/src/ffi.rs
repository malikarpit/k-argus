// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! Pure Ed25519 C-ABI FFI implementation for K-ARGUS Zero-Copy Datapath.
//! Provides streaming chunked verification (`verify_stream`) and micro-batching (`verify_batch`).

#[repr(C)]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum KargusVerifyResult {
    Ok = 0,
    InvalidSignature = -1,
    MalformedPublicKey = -2,
    MalformedSignature = -3,
    NullPointer = -4,
    MalformedPae = -5,
    BufferTooLarge = -6,
    PanicEncountered = -99,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KargusVerifyBatchItem {
    pub key_ptr: *const ed25519_dalek::VerifyingKey,
    pub sig_ptr: *const u8,
    pub message_ptr: *const u8,
    pub message_len: usize,
}

/// Creates a heap-allocated VerifyingKey from 32 raw public key bytes.
/// Returns null pointer if the key pointer is null or public key is malformed.
#[no_mangle]
pub unsafe extern "C" fn kargus_verifying_key_create(
    public_key_32: *const u8,
) -> *mut ed25519_dalek::VerifyingKey {
    let outcome = std::panic::catch_unwind(|| {
        if public_key_32.is_null() {
            return std::ptr::null_mut();
        }
        let pk_slice = std::slice::from_raw_parts(public_key_32, 32);
        let pk_bytes: &[u8; 32] = match pk_slice.try_into() {
            Ok(b) => b,
            Err(_) => return std::ptr::null_mut(),
        };
        match ed25519_dalek::VerifyingKey::from_bytes(pk_bytes) {
            Ok(key) => Box::into_raw(Box::new(key)),
            Err(_) => std::ptr::null_mut(),
        }
    });
    outcome.unwrap_or(std::ptr::null_mut())
}

#[inline(always)]
fn is_aligned<T>(ptr: *const T) -> bool {
    (ptr as usize).is_multiple_of(std::mem::align_of::<T>())
}

#[inline(always)]
fn is_aligned_mut<T>(ptr: *mut T) -> bool {
    (ptr as usize).is_multiple_of(std::mem::align_of::<T>())
}

/// Destroys a VerifyingKey allocated via `kargus_verifying_key_create`.
#[no_mangle]
pub unsafe extern "C" fn kargus_verifying_key_destroy(key: *mut ed25519_dalek::VerifyingKey) {
    if !key.is_null() && is_aligned_mut(key) {
        let _ = std::panic::catch_unwind(|| {
            drop(Box::from_raw(key));
        });
    }
}

/// Chunked single-signature verification (true zero payload copying).
/// Uses `ed25519_dalek::VerifyingKey::verify_stream` enabled via `features = ["hazmat"]`.
/// Directly updates the SHA-512 state with borrowed PAE prefix and payload slices,
/// verifying RFC 8032 pure Ed25519 with zero heap allocation and zero memory copies.
#[no_mangle]
pub unsafe extern "C" fn kargus_verify_dsse_chunked(
    key_ptr: *const ed25519_dalek::VerifyingKey,
    sig_ptr: *const u8,
    pae_prefix_ptr: *const u8,
    pae_prefix_len: usize,
    payload_ptr: *const u8,
    payload_len: usize,
) -> i32 {
    let outcome = std::panic::catch_unwind(|| {
        if key_ptr.is_null()
            || !is_aligned(key_ptr)
            || sig_ptr.is_null()
            || !is_aligned(sig_ptr)
            || pae_prefix_ptr.is_null()
            || !is_aligned(pae_prefix_ptr)
        {
            return KargusVerifyResult::NullPointer as i32;
        }
        if payload_len > 0 && (payload_ptr.is_null() || !is_aligned(payload_ptr)) {
            return KargusVerifyResult::NullPointer as i32;
        }
        if !(10..=256).contains(&pae_prefix_len) {
            return KargusVerifyResult::MalformedPae as i32;
        }
        let pae_prefix = std::slice::from_raw_parts(pae_prefix_ptr, pae_prefix_len);
        if !pae_prefix.starts_with(b"DSSEv1 ") {
            return KargusVerifyResult::MalformedPae as i32;
        }
        if payload_len > 65536 {
            return KargusVerifyResult::BufferTooLarge as i32;
        }

        let vk = &*key_ptr;
        let sig_slice = std::slice::from_raw_parts(sig_ptr, 64);
        let sig = match ed25519_dalek::Signature::from_slice(sig_slice) {
            Ok(s) => s,
            Err(_) => return KargusVerifyResult::MalformedSignature as i32,
        };

        let mut stream = match vk.verify_stream(&sig) {
            Ok(s) => s,
            Err(_) => return KargusVerifyResult::MalformedSignature as i32,
        };
        stream.update(pae_prefix);
        if payload_len > 0 && !payload_ptr.is_null() {
            stream.update(std::slice::from_raw_parts(payload_ptr, payload_len));
        }

        match stream.finalize_and_verify() {
            Ok(()) => KargusVerifyResult::Ok as i32,
            Err(_) => KargusVerifyResult::InvalidSignature as i32,
        }
    });

    match outcome {
        Ok(code) => code,
        Err(_) => KargusVerifyResult::PanicEncountered as i32,
    }
}

/// Batched multi-signature verification over accumulated micro-windows.
/// CRITICAL: `ed25519_dalek::verify_batch` requires unhashed contiguous messages ($M$),
/// NOT SHA-512 digests, because `verify_batch` internally computes $H(R \parallel A \parallel M)$.
#[no_mangle]
pub unsafe extern "C" fn kargus_verify_dsse_batch(
    items: *const KargusVerifyBatchItem,
    count: usize,
    out_results: *mut i32,
) -> i32 {
    let outcome = std::panic::catch_unwind(|| {
        if count == 0 {
            return KargusVerifyResult::Ok as i32;
        }
        if items.is_null()
            || !is_aligned(items)
            || out_results.is_null()
            || !is_aligned_mut(out_results)
        {
            return KargusVerifyResult::NullPointer as i32;
        }
        if count > 64 {
            return KargusVerifyResult::BufferTooLarge as i32;
        }

        let batch_items = std::slice::from_raw_parts(items, count);
        let results = std::slice::from_raw_parts_mut(out_results, count);

        // Pre-initialize results to fail-closed default (-1)
        for res in results.iter_mut().take(count) {
            *res = KargusVerifyResult::InvalidSignature as i32;
        }

        const MAX_BATCH: usize = 64;
        let mut messages: [&[u8]; MAX_BATCH] = [&[]; MAX_BATCH];
        let mut signatures: [std::mem::MaybeUninit<ed25519_dalek::Signature>; MAX_BATCH] =
            [const { std::mem::MaybeUninit::uninit() }; MAX_BATCH];
        let mut vks: [std::mem::MaybeUninit<ed25519_dalek::VerifyingKey>; MAX_BATCH] =
            [const { std::mem::MaybeUninit::uninit() }; MAX_BATCH];
        let mut item_indices: [usize; MAX_BATCH] = [0; MAX_BATCH];
        let mut valid_count = 0;

        for (i, it) in batch_items.iter().enumerate() {
            if it.key_ptr.is_null()
                || !is_aligned(it.key_ptr)
                || it.sig_ptr.is_null()
                || !is_aligned(it.sig_ptr)
            {
                results[i] = KargusVerifyResult::NullPointer as i32;
                continue;
            }
            if it.message_len > 65536 + 256 {
                results[i] = KargusVerifyResult::BufferTooLarge as i32;
                continue;
            }
            if it.message_len > 0 && (it.message_ptr.is_null() || !is_aligned(it.message_ptr)) {
                results[i] = KargusVerifyResult::NullPointer as i32;
                continue;
            }

            let msg_slice = if it.message_len == 0 {
                &[] as &[u8]
            } else {
                std::slice::from_raw_parts(it.message_ptr, it.message_len)
            };

            let sig_slice = std::slice::from_raw_parts(it.sig_ptr, 64);
            let sig = match ed25519_dalek::Signature::from_slice(sig_slice) {
                Ok(s) => s,
                Err(_) => {
                    results[i] = KargusVerifyResult::MalformedSignature as i32;
                    continue;
                }
            };

            signatures[valid_count].write(sig);
            messages[valid_count] = msg_slice;
            vks[valid_count].write(*it.key_ptr);
            item_indices[valid_count] = i;
            valid_count += 1;
        }

        if valid_count == 0 {
            return KargusVerifyResult::Ok as i32;
        }

        let msgs_slice = &messages[..valid_count];
        let sigs_slice = unsafe {
            std::slice::from_raw_parts(
                signatures.as_ptr() as *const ed25519_dalek::Signature,
                valid_count,
            )
        };
        let vks_slice = unsafe {
            std::slice::from_raw_parts(
                vks.as_ptr() as *const ed25519_dalek::VerifyingKey,
                valid_count,
            )
        };

        match ed25519_dalek::verify_batch(msgs_slice, sigs_slice, vks_slice) {
            Ok(()) => {
                for &idx in &item_indices[..valid_count] {
                    results[idx] = KargusVerifyResult::Ok as i32;
                }
            }
            Err(_) => {
                // Pinpoint specific invalid signature via strict individual verification fallback
                for j in 0..valid_count {
                    let idx = item_indices[j];
                    let vk = &vks_slice[j];
                    results[idx] = match vk.verify_stream(&sigs_slice[j]) {
                        Ok(mut stream) => {
                            stream.update(msgs_slice[j]);
                            match stream.finalize_and_verify() {
                                Ok(()) => KargusVerifyResult::Ok as i32,
                                Err(_) => KargusVerifyResult::InvalidSignature as i32,
                            }
                        }
                        Err(_) => KargusVerifyResult::MalformedSignature as i32,
                    };
                }
            }
        }
        KargusVerifyResult::Ok as i32
    });

    match outcome {
        Ok(code) => code,
        Err(_) => KargusVerifyResult::PanicEncountered as i32,
    }
}
