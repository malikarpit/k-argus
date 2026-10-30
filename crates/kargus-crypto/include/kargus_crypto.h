/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright (c) 2026 Arpit. All rights reserved. */

#ifndef KARGUS_CRYPTO_H
#define KARGUS_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    KARGUS_VERIFY_OK = 0,
    KARGUS_VERIFY_INVALID_SIGNATURE = -1,
    KARGUS_VERIFY_MALFORMED_PUBLIC_KEY = -2,
    KARGUS_VERIFY_MALFORMED_SIGNATURE = -3,
    KARGUS_VERIFY_NULL_POINTER = -4,
    KARGUS_VERIFY_MALFORMED_PAE = -5,
    KARGUS_VERIFY_BUFFER_TOO_LARGE = -6,
    KARGUS_VERIFY_PANIC = -99
} KargusVerifyResult;

typedef struct {
    const void* key_ptr;
    const uint8_t* sig_ptr;
    const uint8_t* message_ptr;
    size_t message_len;
} KargusVerifyBatchItem;

void* kargus_verifying_key_create(const uint8_t* public_key_32);
void kargus_verifying_key_destroy(void* key);

int32_t kargus_verify_dsse_chunked(
    const void* key_ptr,
    const uint8_t* sig_ptr,
    const uint8_t* pae_prefix_ptr,
    size_t pae_prefix_len,
    const uint8_t* payload_ptr,
    size_t payload_len
);

int32_t kargus_verify_dsse_batch(
    const KargusVerifyBatchItem* items,
    size_t count,
    int32_t* out_results
);

#ifdef __cplusplus
}
#endif

#endif /* KARGUS_CRYPTO_H */
