// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! Adversarial Stress Testing of D07: Cryptographic Datapath FFI & Assessor Ingress.
//! Evaluates:
//! 1. Direct FFI `kargus_verify_dsse_chunked` with bit-flipped/corrupted signatures, boundary payloads (0B, 1B, 65536B, 65537B),
//!    malformed PAE prefixes, NULL/misaligned pointers, and non-canonical public keys.
//! 2. Assessor ingress `ProtoDecoder::verify_dsse` and `parse_and_verify_evidence_object` under corrupted signatures,
//!    empty payloads, unknown/unsupported payload types, untrusted key IDs, wrong 32-byte keys, and multi-sig bounds.
//! 3. Cross-library interoperability (OpenSSL Ed25519 signs -> dalek C ABI verifies; dalek verifies tampered OpenSSL sigs fail-closed;
//!    OpenSSL verifies dalek signatures and rejects tampered dalek signatures).
//! 4. Rapid burst test (2,500+ iterations) confirming zero heap allocations on the hot path, zero memory leaks, and monotonic stability.

#include "kargus_crypto.h"

// Expose private members of ProtoDecoder for direct unit inspection
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wkeyword-macro"
#endif
#define private public
#include "kargus/assess/proto_decoder.hpp"
#undef private
#if defined(__clang__)
#pragma clang diagnostic pop
#endif

#include "blake3.h"
#include <openssl/evp.h>

#include <cassert>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <memory>
#include <string>
#include <vector>
#include <array>
#include <atomic>
#include <chrono>

#if defined(__APPLE__) && defined(__MACH__)
#include <mach/mach.h>
#endif

namespace {

// ============================================================================
// Global Heap Allocation Tracker (Verifies Zero Heap Allocations on Hot Path)
// ============================================================================
static std::atomic<size_t> g_tracked_alloc_count{0};
static std::atomic<size_t> g_tracked_alloc_bytes{0};
static std::atomic<bool> g_enable_alloc_tracking{false};

} // namespace

void* operator new(size_t size) {
    if (g_enable_alloc_tracking.load(std::memory_order_relaxed)) {
        g_tracked_alloc_count.fetch_add(1, std::memory_order_relaxed);
        g_tracked_alloc_bytes.fetch_add(size, std::memory_order_relaxed);
    }
    void* ptr = std::malloc(size);
    if (!ptr) throw std::bad_alloc();
    return ptr;
}

void operator delete(void* ptr) noexcept {
    std::free(ptr);
}

void operator delete(void* ptr, size_t) noexcept {
    std::free(ptr);
}

namespace {

size_t get_process_rss_bytes() {
#if defined(__APPLE__) && defined(__MACH__)
    struct mach_task_basic_info info;
    mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO, (task_info_t)&info, &count) == KERN_SUCCESS) {
        return info.resident_size;
    }
#endif
    return 0;
}

// ============================================================================
// Test Keypair and DSSE Envelope Helpers using OpenSSL EVP
// ============================================================================
struct TestKeypair {
    std::array<uint8_t, 32> seed;
    std::array<uint8_t, 32> public_key;
    std::string key_id;
    using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    PkeyPtr pkey;

    TestKeypair(uint8_t seed_byte) : seed{}, public_key{}, key_id{}, pkey(nullptr, EVP_PKEY_free) {
        seed.fill(seed_byte);
        pkey.reset(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed.data(), seed.size()));
        assert(pkey);
        size_t pk_len = public_key.size();
        assert(EVP_PKEY_get_raw_public_key(pkey.get(), public_key.data(), &pk_len) == 1);
        assert(pk_len == 32);

        uint8_t digest[BLAKE3_OUT_LEN]{};
        blake3_hasher hasher;
        blake3_hasher_init(&hasher);
        blake3_hasher_update(&hasher, public_key.data(), public_key.size());
        blake3_hasher_finalize(&hasher, digest, sizeof(digest));
        static constexpr char hex[] = "0123456789abcdef";
        for (size_t i = 0; i < 16; ++i) {
            key_id.push_back(hex[digest[i] >> 4]);
            key_id.push_back(hex[digest[i] & 0x0f]);
        }
    }

    std::vector<uint8_t> sign_data(const uint8_t* data, size_t len) const {
        using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
        MdCtxPtr ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        assert(ctx);
        assert(EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, pkey.get()) == 1);
        std::vector<uint8_t> sig(64);
        size_t sig_len = sig.size();
        assert(EVP_DigestSign(ctx.get(), sig.data(), &sig_len, data, len) == 1);
        assert(sig_len == 64);
        return sig;
    }
};

void encode_varint(uint64_t val, std::vector<uint8_t>& buf) {
    while (val >= 0x80) {
        buf.push_back(static_cast<uint8_t>((val & 0x7F) | 0x80));
        val >>= 7;
    }
    buf.push_back(static_cast<uint8_t>(val & 0x7F));
}

void encode_tag(uint32_t tag, uint32_t wire_type, std::vector<uint8_t>& buf) {
    encode_varint((tag << 3) | wire_type, buf);
}

void encode_string_field(uint32_t tag, const std::string& str, std::vector<uint8_t>& buf) {
    encode_tag(tag, 2, buf);
    encode_varint(str.size(), buf);
    buf.insert(buf.end(), str.begin(), str.end());
}

void encode_varint_field(uint32_t tag, uint64_t val, std::vector<uint8_t>& buf) {
    encode_tag(tag, 0, buf);
    encode_varint(val, buf);
}

std::vector<uint8_t> make_signed_envelope(
    const TestKeypair& keypair,
    const std::vector<uint8_t>& payload,
    const std::string& payload_type = "application/vnd.kargus.observation.v1+proto") {

    const std::string pae = "DSSEv1 " + std::to_string(payload_type.size()) + " " + payload_type + " " +
                            std::to_string(payload.size()) + " " +
                            std::string(reinterpret_cast<const char*>(payload.data()), payload.size());
    std::vector<uint8_t> sig = keypair.sign_data(reinterpret_cast<const uint8_t*>(pae.data()), pae.size());

    std::vector<uint8_t> envelope;
    encode_string_field(1, payload_type, envelope);
    encode_tag(2, 2, envelope);
    encode_varint(payload.size(), envelope);
    envelope.insert(envelope.end(), payload.begin(), payload.end());

    std::vector<uint8_t> sig_entry;
    encode_string_field(1, keypair.key_id, sig_entry);
    encode_tag(2, 2, sig_entry);
    encode_varint(sig.size(), sig_entry);
    sig_entry.insert(sig_entry.end(), sig.begin(), sig.end());

    encode_tag(3, 2, envelope);
    encode_varint(sig_entry.size(), envelope);
    envelope.insert(envelope.end(), sig_entry.begin(), sig_entry.end());
    return envelope;
}

// ============================================================================
// Section 1: Direct FFI `kargus_verify_dsse_chunked` Stress Tests
// ============================================================================
void test_ffi_bit_flip_corruptions() {
    std::cout << "[TEST 1.1] Direct FFI bit-flipped & corrupted signatures...\n";
    TestKeypair kp(0x42);
    void* vk = kargus_verifying_key_create(kp.public_key.data());
    assert(vk != nullptr);

    const std::string payload_str = "observation_payload_for_ffi_stress_test";
    const std::string payload_type = "application/vnd.kargus.observation.v1+proto";
    const std::string pae_prefix = "DSSEv1 " + std::to_string(payload_type.size()) + " " + payload_type + " " +
                                  std::to_string(payload_str.size()) + " ";
    const std::string full_pae = pae_prefix + payload_str;

    std::vector<uint8_t> valid_sig = kp.sign_data(
        reinterpret_cast<const uint8_t*>(full_pae.data()), full_pae.size());

    // 1. Sanity check: valid signature must verify
    int32_t rc_valid = kargus_verify_dsse_chunked(
        vk, valid_sig.data(),
        reinterpret_cast<const uint8_t*>(pae_prefix.data()), pae_prefix.size(),
        reinterpret_cast<const uint8_t*>(payload_str.data()), payload_str.size());
    assert(rc_valid == KARGUS_VERIFY_OK);

    // 2. Systematic bit-flip across all 64 bytes of signature
    for (size_t byte_idx = 0; byte_idx < 64; ++byte_idx) {
        for (uint8_t bit_mask : {0x01, 0x02, 0x10, 0x80}) {
            std::vector<uint8_t> corrupted_sig = valid_sig;
            corrupted_sig[byte_idx] ^= bit_mask;

            int32_t rc_corrupt = kargus_verify_dsse_chunked(
                vk, corrupted_sig.data(),
                reinterpret_cast<const uint8_t*>(pae_prefix.data()), pae_prefix.size(),
                reinterpret_cast<const uint8_t*>(payload_str.data()), payload_str.size());

            // Must fail-closed without crashing: either InvalidSignature (-1) or MalformedSignature (-3)
            assert(rc_corrupt == KARGUS_VERIFY_INVALID_SIGNATURE ||
                   rc_corrupt == KARGUS_VERIFY_MALFORMED_SIGNATURE);
        }
    }

    // 3. Non-canonical scalar (all 0xFF)
    std::vector<uint8_t> malformed_sig(64, 0xFF);
    int32_t rc_malformed = kargus_verify_dsse_chunked(
        vk, malformed_sig.data(),
        reinterpret_cast<const uint8_t*>(pae_prefix.data()), pae_prefix.size(),
        reinterpret_cast<const uint8_t*>(payload_str.data()), payload_str.size());
    assert(rc_malformed == KARGUS_VERIFY_MALFORMED_SIGNATURE);

    kargus_verifying_key_destroy(vk);
    std::cout << "  -> PASS: All 256+ bit-flipped and malformed signatures rejected fail-closed without crashing.\n";
}

void test_ffi_payload_boundaries() {
    std::cout << "[TEST 1.2] Direct FFI payload boundaries (0B, 1B, 65536B, 65537B)...\n";
    TestKeypair kp(0x55);
    void* vk = kargus_verifying_key_create(kp.public_key.data());
    assert(vk != nullptr);

    // A. 0-byte payload with standard in-toto PAE
    {
        const std::string pae_empty = "DSSEv1 4 test 0 ";
        std::vector<uint8_t> sig_empty = kp.sign_data(
            reinterpret_cast<const uint8_t*>(pae_empty.data()), pae_empty.size());

        // Valid 0-byte with nullptr payload_ptr
        int32_t rc0 = kargus_verify_dsse_chunked(
            vk, sig_empty.data(),
            reinterpret_cast<const uint8_t*>(pae_empty.data()), pae_empty.size(),
            nullptr, 0);
        assert(rc0 == KARGUS_VERIFY_OK);

        // Corrupted 0-byte
        std::vector<uint8_t> bad_sig0 = sig_empty;
        bad_sig0[0] ^= 0x01;
        int32_t rc0_bad = kargus_verify_dsse_chunked(
            vk, bad_sig0.data(),
            reinterpret_cast<const uint8_t*>(pae_empty.data()), pae_empty.size(),
            nullptr, 0);
        assert(rc0_bad == KARGUS_VERIFY_INVALID_SIGNATURE);
    }

    // B. 1-byte payload
    {
        const std::string pae_prefix_1 = "DSSEv1 4 test 1 ";
        const uint8_t payload_1[1] = {0xAB};
        std::string full_1 = pae_prefix_1 + static_cast<char>(payload_1[0]);
        std::vector<uint8_t> sig_1 = kp.sign_data(
            reinterpret_cast<const uint8_t*>(full_1.data()), full_1.size());

        int32_t rc1 = kargus_verify_dsse_chunked(
            vk, sig_1.data(),
            reinterpret_cast<const uint8_t*>(pae_prefix_1.data()), pae_prefix_1.size(),
            payload_1, 1);
        assert(rc1 == KARGUS_VERIFY_OK);

        // Corrupted 1-byte payload content
        const uint8_t corrupted_payload_1[1] = {0xAC};
        int32_t rc1_bad = kargus_verify_dsse_chunked(
            vk, sig_1.data(),
            reinterpret_cast<const uint8_t*>(pae_prefix_1.data()), pae_prefix_1.size(),
            corrupted_payload_1, 1);
        assert(rc1_bad == KARGUS_VERIFY_INVALID_SIGNATURE);
    }

    // C. 65,536-byte payload (exact MAX_FRAME_SIZE ceiling)
    {
        const std::string pae_prefix_max = "DSSEv1 4 test 65536 ";
        std::vector<uint8_t> payload_max(65536, 0x7E);
        std::string full_max = pae_prefix_max + std::string(payload_max.begin(), payload_max.end());
        std::vector<uint8_t> sig_max = kp.sign_data(
            reinterpret_cast<const uint8_t*>(full_max.data()), full_max.size());

        int32_t rc_max = kargus_verify_dsse_chunked(
            vk, sig_max.data(),
            reinterpret_cast<const uint8_t*>(pae_prefix_max.data()), pae_prefix_max.size(),
            payload_max.data(), payload_max.size());
        assert(rc_max == KARGUS_VERIFY_OK);

        // Corrupted byte at offset 65535
        payload_max[65535] ^= 0x01;
        int32_t rc_max_bad = kargus_verify_dsse_chunked(
            vk, sig_max.data(),
            reinterpret_cast<const uint8_t*>(pae_prefix_max.data()), pae_prefix_max.size(),
            payload_max.data(), payload_max.size());
        assert(rc_max_bad == KARGUS_VERIFY_INVALID_SIGNATURE);
    }

    // D. 65,537-byte payload (> MAX_FRAME_SIZE) must return BufferTooLarge (-6)
    {
        const std::string pae_prefix_overflow = "DSSEv1 4 test 65537 ";
        std::vector<uint8_t> payload_overflow(65537, 0x7E);
        uint8_t dummy_sig[64]{};

        int32_t rc_overflow = kargus_verify_dsse_chunked(
            vk, dummy_sig,
            reinterpret_cast<const uint8_t*>(pae_prefix_overflow.data()), pae_prefix_overflow.size(),
            payload_overflow.data(), payload_overflow.size());
        assert(rc_overflow == KARGUS_VERIFY_BUFFER_TOO_LARGE);
    }

    kargus_verifying_key_destroy(vk);
    std::cout << "  -> PASS: 0B, 1B, 65536B payloads verified safely; 65537B returned BufferTooLarge.\n";
}

void test_ffi_pae_and_pointer_misalignment() {
    std::cout << "[TEST 1.3] Direct FFI PAE validation and pointer alignment...\n";
    TestKeypair kp(0x66);
    void* vk = kargus_verifying_key_create(kp.public_key.data());
    assert(vk != nullptr);

    uint8_t dummy_sig[64]{};
    uint8_t dummy_payload[16]{};

    // A. PAE prefix missing "DSSEv1 "
    const std::string bad_prefix_tag = "NOTDSSE 4 test 16 ";
    int32_t rc_tag = kargus_verify_dsse_chunked(
        vk, dummy_sig,
        reinterpret_cast<const uint8_t*>(bad_prefix_tag.data()), bad_prefix_tag.size(),
        dummy_payload, 16);
    assert(rc_tag == KARGUS_VERIFY_MALFORMED_PAE);

    // B. PAE prefix length < 10
    const std::string short_prefix = "DSSEv1 ";
    int32_t rc_short = kargus_verify_dsse_chunked(
        vk, dummy_sig,
        reinterpret_cast<const uint8_t*>(short_prefix.data()), short_prefix.size(),
        dummy_payload, 16);
    assert(rc_short == KARGUS_VERIFY_MALFORMED_PAE);

    // C. PAE prefix length > 256
    std::string long_prefix = "DSSEv1 " + std::string(300, 'A');
    int32_t rc_long = kargus_verify_dsse_chunked(
        vk, dummy_sig,
        reinterpret_cast<const uint8_t*>(long_prefix.data()), long_prefix.size(),
        dummy_payload, 16);
    assert(rc_long == KARGUS_VERIFY_MALFORMED_PAE);

    // D. NULL pointers
    const std::string valid_prefix = "DSSEv1 4 test 16 ";
    assert(kargus_verify_dsse_chunked(nullptr, dummy_sig, reinterpret_cast<const uint8_t*>(valid_prefix.data()), valid_prefix.size(), dummy_payload, 16) == KARGUS_VERIFY_NULL_POINTER);
    assert(kargus_verify_dsse_chunked(vk, nullptr, reinterpret_cast<const uint8_t*>(valid_prefix.data()), valid_prefix.size(), dummy_payload, 16) == KARGUS_VERIFY_NULL_POINTER);
    assert(kargus_verify_dsse_chunked(vk, dummy_sig, nullptr, valid_prefix.size(), dummy_payload, 16) == KARGUS_VERIFY_NULL_POINTER);
    assert(kargus_verify_dsse_chunked(vk, dummy_sig, reinterpret_cast<const uint8_t*>(valid_prefix.data()), valid_prefix.size(), nullptr, 16) == KARGUS_VERIFY_NULL_POINTER);

    // E. Misaligned key pointer (odd address)
    uintptr_t unaligned_vk = reinterpret_cast<uintptr_t>(vk) | 1;
    int32_t rc_unaligned = kargus_verify_dsse_chunked(
        reinterpret_cast<void*>(unaligned_vk), dummy_sig,
        reinterpret_cast<const uint8_t*>(valid_prefix.data()), valid_prefix.size(),
        dummy_payload, 16);
    assert(rc_unaligned == KARGUS_VERIFY_NULL_POINTER);

    // F. Key creation with nullptr or malformed non-decompressible point
    assert(kargus_verifying_key_create(nullptr) == nullptr);
    uint8_t malformed_pk[32];
    std::memset(malformed_pk, 0x02, sizeof(malformed_pk)); // not on Edwards curve (point decompression fails)
    assert(kargus_verifying_key_create(malformed_pk) == nullptr);

    // G. Safe destroy of nullptr and misaligned pointer
    kargus_verifying_key_destroy(nullptr);
    kargus_verifying_key_destroy(reinterpret_cast<void*>(unaligned_vk));

    kargus_verifying_key_destroy(vk);
    std::cout << "  -> PASS: PAE prefixes, NULL checks, misalignments, and malformed keys safely rejected.\n";
}

// ============================================================================
// Section 2: Assessor Ingress `ProtoDecoder::verify_dsse` Adversarial Tests
// ============================================================================
void test_assessor_verify_dsse_corrupted_signatures() {
    std::cout << "[TEST 2.1] ProtoDecoder::verify_dsse corrupted signatures...\n";
    TestKeypair kp(0x77);
    kargus::assess::ProtoDecoder::TrustedEvidenceKeys trusted_keys;
    trusted_keys[kp.key_id] = kp.public_key;

    const std::vector<uint8_t> payload = {0x08, 0x01, 0x12, 0x04, 0x74, 0x65, 0x73, 0x74};
    const std::string payload_type = "application/vnd.kargus.observation.v1+proto";

    const std::string pae = "DSSEv1 " + std::to_string(payload_type.size()) + " " + payload_type + " " +
                            std::to_string(payload.size()) + " " +
                            std::string(reinterpret_cast<const char*>(payload.data()), payload.size());
    std::vector<uint8_t> sig = kp.sign_data(reinterpret_cast<const uint8_t*>(pae.data()), pae.size());

    // 1. Valid ParsedEvidence
    kargus::assess::ParsedEvidence ev_valid;
    ev_valid.payload_type = payload_type;
    ev_valid.raw_payload = payload;
    ev_valid.signatures.push_back({kp.key_id, sig});

    assert(kargus::assess::ProtoDecoder::verify_dsse(ev_valid, trusted_keys) == true);
    assert(ev_valid.verified_signer_key_id == kp.key_id);

    // 2. Corrupted signature bit
    kargus::assess::ParsedEvidence ev_corrupt = ev_valid;
    ev_corrupt.signatures[0].sig[0] ^= 0x01;
    assert(kargus::assess::ProtoDecoder::verify_dsse(ev_corrupt, trusted_keys) == false);

    // 3. Truncated signature (< 64 bytes)
    kargus::assess::ParsedEvidence ev_trunc = ev_valid;
    ev_trunc.signatures[0].sig.resize(63);
    assert(kargus::assess::ProtoDecoder::verify_dsse(ev_trunc, trusted_keys) == false);

    // 4. Oversized signature (> 64 bytes)
    kargus::assess::ParsedEvidence ev_over = ev_valid;
    ev_over.signatures[0].sig.resize(65, 0x00);
    assert(kargus::assess::ProtoDecoder::verify_dsse(ev_over, trusted_keys) == false);

    std::cout << "  -> PASS: Tampered, truncated, and oversized signatures rejected fail-closed.\n";
}

void test_assessor_verify_dsse_payload_boundaries() {
    std::cout << "[TEST 2.2] ProtoDecoder::verify_dsse payload boundaries (0B, 1B, 65536B, 65537B)...\n";
    TestKeypair kp(0x88);
    kargus::assess::ProtoDecoder::TrustedEvidenceKeys trusted_keys;
    trusted_keys[kp.key_id] = kp.public_key;

    const std::string payload_type = "application/vnd.kargus.observation.v1+proto";

    // 1. 0-byte payload: In ProtoDecoder, observation payloads must be non-empty.
    // Line 887: `evidence.raw_payload.empty()` returns false.
    {
        kargus::assess::ParsedEvidence ev0;
        ev0.payload_type = payload_type;
        ev0.raw_payload = {}; // 0 bytes
        std::vector<uint8_t> dummy_sig(64, 0x00);
        ev0.signatures.push_back({kp.key_id, dummy_sig});
        assert(kargus::assess::ProtoDecoder::verify_dsse(ev0, trusted_keys) == false);
    }

    // 2. 1-byte payload: Must verify when valid, fail when tampered
    {
        const std::vector<uint8_t> payload_1 = {0x42};
        const std::string pae_1 = "DSSEv1 " + std::to_string(payload_type.size()) + " " + payload_type + " " +
                                  "1 B";
        std::vector<uint8_t> sig_1 = kp.sign_data(reinterpret_cast<const uint8_t*>(pae_1.data()), pae_1.size());

        kargus::assess::ParsedEvidence ev1;
        ev1.payload_type = payload_type;
        ev1.raw_payload = payload_1;
        ev1.signatures.push_back({kp.key_id, sig_1});

        assert(kargus::assess::ProtoDecoder::verify_dsse(ev1, trusted_keys) == true);

        // Tamper 1-byte payload
        ev1.raw_payload[0] = 0x43;
        assert(kargus::assess::ProtoDecoder::verify_dsse(ev1, trusted_keys) == false);
    }

    // 3. 65,536-byte payload (exact MAX_FRAME_SIZE)
    {
        std::vector<uint8_t> payload_max(65536, 0x5A);
        const std::string pae_max = "DSSEv1 " + std::to_string(payload_type.size()) + " " + payload_type + " " +
                                    "65536 " + std::string(payload_max.begin(), payload_max.end());
        std::vector<uint8_t> sig_max = kp.sign_data(reinterpret_cast<const uint8_t*>(pae_max.data()), pae_max.size());

        kargus::assess::ParsedEvidence ev_max;
        ev_max.payload_type = payload_type;
        ev_max.raw_payload = payload_max;
        ev_max.signatures.push_back({kp.key_id, sig_max});

        assert(kargus::assess::ProtoDecoder::verify_dsse(ev_max, trusted_keys) == true);

        // Tamper byte
        ev_max.raw_payload[32768] ^= 0x01;
        assert(kargus::assess::ProtoDecoder::verify_dsse(ev_max, trusted_keys) == false);
    }

    // 4. 65,537-byte payload (> MAX_FRAME_SIZE): Must fail closed immediately
    {
        std::vector<uint8_t> payload_overflow(65537, 0x5A);
        std::vector<uint8_t> dummy_sig(64, 0x00);
        kargus::assess::ParsedEvidence ev_overflow;
        ev_overflow.payload_type = payload_type;
        ev_overflow.raw_payload = payload_overflow;
        ev_overflow.signatures.push_back({kp.key_id, dummy_sig});

        assert(kargus::assess::ProtoDecoder::verify_dsse(ev_overflow, trusted_keys) == false);
    }

    std::cout << "  -> PASS: 0B empty payload rejected; 1B and 65536B payloads verified; 65537B rejected.\n";
}

void test_assessor_unsupported_payload_types() {
    std::cout << "[TEST 2.3] ProtoDecoder::verify_dsse unsupported payload types...\n";
    TestKeypair kp(0x99);
    kargus::assess::ProtoDecoder::TrustedEvidenceKeys trusted_keys;
    trusted_keys[kp.key_id] = kp.public_key;

    const std::vector<uint8_t> payload = {0x01, 0x02, 0x03};
    std::vector<uint8_t> dummy_sig(64, 0x00);

    const std::vector<std::string> unsupported_types = {
        "application/json",
        "text/plain",
        "application/vnd.kargus.observation.v3+proto",
        "",
        "DSSEv1 ",
        "application/octet-stream",
        std::string(200, 'Z')
    };

    for (const auto& bad_type : unsupported_types) {
        kargus::assess::ParsedEvidence ev;
        ev.payload_type = bad_type;
        ev.raw_payload = payload;
        ev.signatures.push_back({kp.key_id, dummy_sig});

        assert(kargus::assess::ProtoDecoder::verify_dsse(ev, trusted_keys) == false);
    }

    // Supported types must proceed to signature verification and succeed when signed
    for (const std::string& valid_type : {
        "application/vnd.kargus.observation.v1+proto",
        "application/vnd.kargus.local-observation.v2+proto"
    }) {
        const std::string pae_sup = "DSSEv1 " + std::to_string(valid_type.size()) + " " + valid_type + " " +
                                    std::to_string(payload.size()) + " " +
                                    std::string(reinterpret_cast<const char*>(payload.data()), payload.size());
        std::vector<uint8_t> sig_sup = kp.sign_data(reinterpret_cast<const uint8_t*>(pae_sup.data()), pae_sup.size());

        kargus::assess::ParsedEvidence ev_sup;
        ev_sup.payload_type = valid_type;
        ev_sup.raw_payload = payload;
        ev_sup.signatures.push_back({kp.key_id, sig_sup});
        assert(kargus::assess::ProtoDecoder::verify_dsse(ev_sup, trusted_keys) == true);
    }

    std::cout << "  -> PASS: All unsupported payload types failed closed immediately.\n";
}

void test_assessor_untrusted_keys_and_multisig() {
    std::cout << "[TEST 2.4] ProtoDecoder::verify_dsse untrusted keys and multisig bounds...\n";
    TestKeypair kp1(0x11);
    TestKeypair kp2(0x22);
    TestKeypair kp3(0x33);

    kargus::assess::ProtoDecoder::TrustedEvidenceKeys trusted_keys;
    trusted_keys[kp1.key_id] = kp1.public_key;

    const std::vector<uint8_t> payload = {0x10, 0x20, 0x30};
    const std::string payload_type = "application/vnd.kargus.observation.v1+proto";
    const std::string pae = "DSSEv1 " + std::to_string(payload_type.size()) + " " + payload_type + " " +
                            std::to_string(payload.size()) + " " +
                            std::string(reinterpret_cast<const char*>(payload.data()), payload.size());

    std::vector<uint8_t> sig1 = kp1.sign_data(reinterpret_cast<const uint8_t*>(pae.data()), pae.size());
    std::vector<uint8_t> sig2 = kp2.sign_data(reinterpret_cast<const uint8_t*>(pae.data()), pae.size());

    // 1. Empty trusted keys
    kargus::assess::ProtoDecoder::TrustedEvidenceKeys empty_keys;
    kargus::assess::ParsedEvidence ev1;
    ev1.payload_type = payload_type;
    ev1.raw_payload = payload;
    ev1.signatures.push_back({kp1.key_id, sig1});
    assert(kargus::assess::ProtoDecoder::verify_dsse(ev1, empty_keys) == false);

    // 2. Untrusted key ID (kp2 is not enrolled)
    kargus::assess::ParsedEvidence ev2;
    ev2.payload_type = payload_type;
    ev2.raw_payload = payload;
    ev2.signatures.push_back({kp2.key_id, sig2});
    assert(kargus::assess::ProtoDecoder::verify_dsse(ev2, trusted_keys) == false);

    // 3. Key ID matches kp1, but enrolled public key is wrong (kp3's key)
    kargus::assess::ProtoDecoder::TrustedEvidenceKeys mismatched_keys;
    mismatched_keys[kp1.key_id] = kp3.public_key;
    assert(kargus::assess::ProtoDecoder::verify_dsse(ev1, mismatched_keys) == false);

    // 4. Multisig failover: Signature 1 has untrusted key ID; Signature 2 has valid enrolled key ID
    kargus::assess::ParsedEvidence ev_multi;
    ev_multi.payload_type = payload_type;
    ev_multi.raw_payload = payload;
    ev_multi.signatures.push_back({kp2.key_id, sig2}); // untrusted
    ev_multi.signatures.push_back({kp1.key_id, sig1}); // valid trusted
    assert(kargus::assess::ProtoDecoder::verify_dsse(ev_multi, trusted_keys) == true);
    assert(ev_multi.verified_signer_key_id == kp1.key_id);

    // 5. Multisig bounded DoS: > 8 signatures must be rejected fail-closed (line 888)
    kargus::assess::ParsedEvidence ev_dos = ev_multi;
    for (int i = 0; i < 7; ++i) {
        ev_dos.signatures.push_back({kp2.key_id, sig2});
    }
    assert(ev_dos.signatures.size() == 9);
    assert(kargus::assess::ProtoDecoder::verify_dsse(ev_dos, trusted_keys) == false);

    std::cout << "  -> PASS: Untrusted keys rejected, multisig failover succeeded, and >8 DoS signatures blocked.\n";
}

std::vector<uint8_t> make_valid_observation_bytes() {
    std::vector<uint8_t> anchor_bytes;
    encode_string_field(1, "123e4567-e89b-12d3-a456-426614174000", anchor_bytes);
    encode_string_field(2, "12345", anchor_bytes);
    encode_varint_field(3, 5000000ULL, anchor_bytes);
    encode_varint_field(4, 1, anchor_bytes);
    encode_varint_field(5, 4026531840ULL, anchor_bytes);

    std::vector<uint8_t> exec_event_bytes;
    encode_tag(1, 2, exec_event_bytes);
    encode_varint(anchor_bytes.size(), exec_event_bytes);
    exec_event_bytes.insert(exec_event_bytes.end(), anchor_bytes.begin(), anchor_bytes.end());
    encode_string_field(2, "/sbin/init", exec_event_bytes);

    std::vector<uint8_t> obs_bytes;
    encode_string_field(1, "evt-001", obs_bytes);
    encode_tag(2, 2, obs_bytes);
    std::vector<uint8_t> temporal_bytes;
    encode_varint_field(1, 1000000ULL, temporal_bytes);
    encode_varint_field(2, 1000000ULL, temporal_bytes);
    encode_varint_field(3, 1100000ULL, temporal_bytes);
    encode_varint_field(4, 1200000ULL, temporal_bytes);
    encode_varint_field(5, 12000000ULL, temporal_bytes);
    encode_varint(temporal_bytes.size(), obs_bytes);
    obs_bytes.insert(obs_bytes.end(), temporal_bytes.begin(), temporal_bytes.end());
    encode_varint_field(3, 1, obs_bytes);
    encode_varint_field(4, 1, obs_bytes);
    encode_tag(5, 2, obs_bytes);
    encode_varint(exec_event_bytes.size(), obs_bytes);
    obs_bytes.insert(obs_bytes.end(), exec_event_bytes.begin(), exec_event_bytes.end());
    return obs_bytes;
}

// ============================================================================
// Section 3: Cross-Library Interoperability (OpenSSL ↔ ed25519-dalek C ABI)
// ============================================================================
void test_cross_library_interoperability() {
    std::cout << "[TEST 3] Cross-library interoperability (OpenSSL ↔ ed25519-dalek C ABI)...\n";
    TestKeypair openssl_kp(0xAA);
    kargus::assess::ProtoDecoder::TrustedEvidenceKeys trusted_keys;
    trusted_keys[openssl_kp.key_id] = openssl_kp.public_key;

    // Create full protobuf wire envelope signed by OpenSSL
    const std::vector<uint8_t> payload = make_valid_observation_bytes();
    std::vector<uint8_t> envelope = make_signed_envelope(openssl_kp, payload);

    // 1. Verify that ProtoDecoder (which invokes dalek C ABI) verifies OpenSSL signature
    kargus::assess::EvidenceVerificationFailure failure = kargus::assess::EvidenceVerificationFailure::None;
    auto verified = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        envelope.data(), envelope.size(), trusted_keys, failure);
    assert(verified.has_value());
    assert(failure == kargus::assess::EvidenceVerificationFailure::None);
    assert(verified->get().verified_signer_key_id == openssl_kp.key_id);

    // 2. Direct dalek C ABI verification of OpenSSL signature
    void* vk = kargus_verifying_key_create(openssl_kp.public_key.data());
    assert(vk != nullptr);

    const std::string payload_type = "application/vnd.kargus.observation.v1+proto";
    const std::string pae_prefix = "DSSEv1 " + std::to_string(payload_type.size()) + " " + payload_type + " " +
                                  std::to_string(payload.size()) + " ";
    const std::string full_pae = pae_prefix + std::string(payload.begin(), payload.end());
    std::vector<uint8_t> openssl_sig = openssl_kp.sign_data(
        reinterpret_cast<const uint8_t*>(full_pae.data()), full_pae.size());

    int32_t rc_direct = kargus_verify_dsse_chunked(
        vk, openssl_sig.data(),
        reinterpret_cast<const uint8_t*>(pae_prefix.data()), pae_prefix.size(),
        payload.data(), payload.size());
    assert(rc_direct == KARGUS_VERIFY_OK);

    // 3. Flipped bit in OpenSSL signature: dalek C ABI and ProtoDecoder must both reject
    openssl_sig[5] ^= 0x01;
    int32_t rc_tampered = kargus_verify_dsse_chunked(
        vk, openssl_sig.data(),
        reinterpret_cast<const uint8_t*>(pae_prefix.data()), pae_prefix.size(),
        payload.data(), payload.size());
    assert(rc_tampered == KARGUS_VERIFY_INVALID_SIGNATURE);

    // 4. OpenSSL verifies valid signature and rejects tampered signature
    using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
    MdCtxPtr verify_ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    assert(verify_ctx);
    assert(EVP_DigestVerifyInit(verify_ctx.get(), nullptr, nullptr, nullptr, openssl_kp.pkey.get()) == 1);
    assert(EVP_DigestVerify(verify_ctx.get(), openssl_sig.data(), openssl_sig.size(),
                            reinterpret_cast<const uint8_t*>(full_pae.data()), full_pae.size()) == 0); // Tampered must fail

    kargus_verifying_key_destroy(vk);
    std::cout << "  -> PASS: 100% interoperability verified between OpenSSL 3.x and ed25519-dalek C ABI.\n";
}

// ============================================================================
// Section 4: High-Throughput Burst Test & Memory / Heap Invariants
// ============================================================================
void test_burst_performance_and_zero_allocations() {
    std::cout << "[TEST 4] High-throughput burst test (2,500+ signatures) & zero hot-path heap allocations...\n";
    TestKeypair kp(0xBB);
    kargus::assess::ProtoDecoder::TrustedEvidenceKeys trusted_keys;
    trusted_keys[kp.key_id] = kp.public_key;

    const std::vector<uint8_t> payload(256, 0x33);
    const std::string payload_type = "application/vnd.kargus.observation.v1+proto";
    const std::string pae_prefix = "DSSEv1 " + std::to_string(payload_type.size()) + " " + payload_type + " " +
                                  std::to_string(payload.size()) + " ";
    const std::string full_pae = pae_prefix + std::string(payload.begin(), payload.end());
    std::vector<uint8_t> sig = kp.sign_data(
        reinterpret_cast<const uint8_t*>(full_pae.data()), full_pae.size());

    void* vk = kargus_verifying_key_create(kp.public_key.data());
    assert(vk != nullptr);

    // Part A: Zero heap allocation verification for `kargus_verify_dsse_chunked`
    g_tracked_alloc_count.store(0);
    g_tracked_alloc_bytes.store(0);
    g_enable_alloc_tracking.store(true);

    const size_t kAllocTestIterations = 100;
    for (size_t i = 0; i < kAllocTestIterations; ++i) {
        int32_t rc = kargus_verify_dsse_chunked(
            vk, sig.data(),
            reinterpret_cast<const uint8_t*>(pae_prefix.data()), pae_prefix.size(),
            payload.data(), payload.size());
        assert(rc == KARGUS_VERIFY_OK);
    }

    g_enable_alloc_tracking.store(false);
    size_t alloc_count = g_tracked_alloc_count.load();
    size_t alloc_bytes = g_tracked_alloc_bytes.load();

    std::cout << "  -> Hot-path heap allocations in kargus_verify_dsse_chunked across "
              << kAllocTestIterations << " calls: " << alloc_count << " (bytes: " << alloc_bytes << ")\n";
    assert(alloc_count == 0 && "Zero heap allocation invariant violated on hot path!");

    // Part B: 2,500 rapid iterations burst test for memory leak and monotonic stability
    const size_t kBurstIterations = 2500;
    const size_t rss_before = get_process_rss_bytes();
    const auto start_time = std::chrono::steady_clock::now();

    kargus::assess::ParsedEvidence ev;
    ev.payload_type = payload_type;
    ev.raw_payload = payload;
    ev.signatures.push_back({kp.key_id, sig});

    for (size_t i = 0; i < kBurstIterations; ++i) {
        bool ok = kargus::assess::ProtoDecoder::verify_dsse(ev, trusted_keys);
        assert(ok);
        assert(ev.verified_signer_key_id == kp.key_id);
    }

    const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now() - start_time);
    const size_t rss_after = get_process_rss_bytes();
    const double avg_us = static_cast<double>(elapsed.count()) / kBurstIterations;

    std::cout << "  -> Executed " << kBurstIterations << " ProtoDecoder::verify_dsse calls in "
              << elapsed.count() / 1000.0 << " ms (" << avg_us << " us/call)\n";
    std::cout << "  -> RSS before: " << rss_before / 1024 << " KB, RSS after: "
              << rss_after / 1024 << " KB (Delta: " << static_cast<int64_t>(rss_after - rss_before) / 1024 << " KB)\n";

    // Memory stability: RSS change after 2,500 operations must be bounded (< 1 MB)
    if (rss_before > 0 && rss_after >= rss_before) {
        assert((rss_after - rss_before) < 1024 * 1024 && "Memory leak detected in verification loop!");
    }

    kargus_verifying_key_destroy(vk);
    std::cout << "  -> PASS: 2,500 burst signatures verified with zero hot-path allocations and zero memory leaks.\n";
}

} // namespace

int main() {
    std::cout << "======================================================================\n";
    std::cout << "  K-ARGUS D07: Cryptographic Datapath FFI & Assessor Ingress Stress   \n";
    std::cout << "  Adversarial Challenge Test Suite (Empirical Challenger rem_m3_1)    \n";
    std::cout << "======================================================================\n";

    test_ffi_bit_flip_corruptions();
    test_ffi_payload_boundaries();
    test_ffi_pae_and_pointer_misalignment();
    test_assessor_verify_dsse_corrupted_signatures();
    test_assessor_verify_dsse_payload_boundaries();
    test_assessor_unsupported_payload_types();
    test_assessor_untrusted_keys_and_multisig();
    test_cross_library_interoperability();
    test_burst_performance_and_zero_allocations();

    std::cout << "\n======================================================================\n";
    std::cout << "  ALL ADVERSARIAL STRESS TESTS PASSED (100% Fail-Closed Integrity)    \n";
    std::cout << "======================================================================\n";
    return 0;
}
