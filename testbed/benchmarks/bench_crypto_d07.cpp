// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

// Standalone benchmark for D07: OpenSSL vs ed25519-dalek C ABI on identical DSSE frames
#include <iostream>
#include <fstream>
#include <vector>
#include <array>
#include <chrono>
#include <cstring>
#include <iomanip>
#include <openssl/evp.h>
#include "kargus_crypto.h"

static uint64_t cpu_ns() {
    timespec t{};
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t) != 0) {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
    }
    return uint64_t(t.tv_sec) * 1000000000ULL + uint64_t(t.tv_nsec);
}

int main(int argc, char** argv) {
    std::string json_out;
    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == "--json" && i + 1 < argc) {
            json_out = argv[++i];
        }
    }

    std::cout << "=== K-ARGUS D07 Cryptographic Datapath Overhead Benchmark ===" << std::endl;
    std::cout << "Target CPU Budget: 20,000 ns/frame (0.5% of 4 vCPUs at 1,000 frames/s)" << std::endl;

    // Generate a test keypair using OpenSSL
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
    if (!pctx) { std::cerr << "EVP_PKEY_CTX_new_id failed" << std::endl; return 1; }
    if (EVP_PKEY_keygen_init(pctx) <= 0) { std::cerr << "keygen_init failed" << std::endl; return 1; }
    EVP_PKEY* pkey = nullptr;
    if (EVP_PKEY_keygen(pctx, &pkey) <= 0) { std::cerr << "keygen failed" << std::endl; return 1; }
    EVP_PKEY_CTX_free(pctx);

    std::array<uint8_t, 32> pub_key_bytes{};
    size_t pub_len = pub_key_bytes.size();
    if (EVP_PKEY_get_raw_public_key(pkey, pub_key_bytes.data(), &pub_len) <= 0) {
        std::cerr << "get_raw_public_key failed" << std::endl; return 1;
    }

    // Construct representative DSSE frame & PAE
    // Matching in-toto DSSE: PAE = "DSSEv1 " || len(type) || " " || type || " " || len(payload) || " " || payload
    std::string payload_type = "application/vnd.kargus.observation.v1+proto";
    std::string payload(323, 'X'); // 323 bytes matching representative-v2.frame payload
    
    std::string pae_prefix = "DSSEv1 " + std::to_string(payload_type.size()) + " " + payload_type + " " + std::to_string(payload.size()) + " ";
    std::string full_pae = pae_prefix + payload;

    // Sign using OpenSSL
    EVP_MD_CTX* sign_ctx = EVP_MD_CTX_new();
    if (EVP_DigestSignInit(sign_ctx, nullptr, nullptr, nullptr, pkey) <= 0) {
        std::cerr << "DigestSignInit failed" << std::endl; return 1;
    }
    std::array<uint8_t, 64> sig_bytes{};
    size_t sig_len = sig_bytes.size();
    if (EVP_DigestSign(sign_ctx, sig_bytes.data(), &sig_len, reinterpret_cast<const uint8_t*>(full_pae.data()), full_pae.size()) <= 0) {
        std::cerr << "DigestSign failed" << std::endl; return 1;
    }
    EVP_MD_CTX_free(sign_ctx);

    // Verify signature with ed25519-dalek C ABI to confirm cross-library interoperability
    void* dalek_vk = kargus_verifying_key_create(pub_key_bytes.data());
    if (!dalek_vk) { std::cerr << "kargus_verifying_key_create failed" << std::endl; return 1; }
    
    int dalek_check = kargus_verify_dsse_chunked(
        dalek_vk,
        sig_bytes.data(),
        reinterpret_cast<const uint8_t*>(pae_prefix.data()),
        pae_prefix.size(),
        reinterpret_cast<const uint8_t*>(payload.data()),
        payload.size()
    );
    if (dalek_check != 0) {
        std::cerr << "Interoperability check failed! Dalek returned " << dalek_check << std::endl;
        return 1;
    }
    std::cout << "[PASS] OpenSSL signature successfully verified by ed25519-dalek C ABI" << std::endl;

    constexpr uint64_t WARMUP = 1000;
    constexpr uint64_t ITERATIONS = 10000;

    // -------------------------------------------------------------
    // Benchmark 1: OpenSSL EVP_DigestSign (Signing)
    // -------------------------------------------------------------
    double sign_ns = 0.0;
    {
        for (uint64_t i = 0; i < WARMUP; ++i) {
            EVP_MD_CTX* ctx = EVP_MD_CTX_new();
            EVP_DigestSignInit(ctx, nullptr, nullptr, nullptr, pkey);
            size_t slen = 64;
            EVP_DigestSign(ctx, sig_bytes.data(), &slen, reinterpret_cast<const uint8_t*>(full_pae.data()), full_pae.size());
            EVP_MD_CTX_free(ctx);
        }
        uint64_t start = cpu_ns();
        for (uint64_t i = 0; i < ITERATIONS; ++i) {
            EVP_MD_CTX* ctx = EVP_MD_CTX_new();
            EVP_DigestSignInit(ctx, nullptr, nullptr, nullptr, pkey);
            size_t slen = 64;
            EVP_DigestSign(ctx, sig_bytes.data(), &slen, reinterpret_cast<const uint8_t*>(full_pae.data()), full_pae.size());
            EVP_MD_CTX_free(ctx);
        }
        uint64_t elapsed = cpu_ns() - start;
        sign_ns = double(elapsed) / ITERATIONS;
        std::cout << std::left << std::setw(45) << "1. OpenSSL EVP_DigestSign (fresh ctx):"
                  << std::right << std::setw(10) << std::fixed << std::setprecision(1) << sign_ns << " ns ("
                  << sign_ns / 1000.0 << " us)" << std::endl;
    }

    // -------------------------------------------------------------
    // Benchmark 2: OpenSSL EVP Verify (Fresh PKEY + Fresh CTX)
    // -------------------------------------------------------------
    double verify_openssl_fresh_ns = 0.0;
    {
        for (uint64_t i = 0; i < WARMUP; ++i) {
            EVP_PKEY* vk = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, pub_key_bytes.data(), 32);
            EVP_MD_CTX* ctx = EVP_MD_CTX_new();
            EVP_DigestVerifyInit(ctx, nullptr, nullptr, nullptr, vk);
            EVP_DigestVerify(ctx, sig_bytes.data(), 64, reinterpret_cast<const uint8_t*>(full_pae.data()), full_pae.size());
            EVP_MD_CTX_free(ctx);
            EVP_PKEY_free(vk);
        }
        uint64_t start = cpu_ns();
        for (uint64_t i = 0; i < ITERATIONS; ++i) {
            EVP_PKEY* vk = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, pub_key_bytes.data(), 32);
            EVP_MD_CTX* ctx = EVP_MD_CTX_new();
            EVP_DigestVerifyInit(ctx, nullptr, nullptr, nullptr, vk);
            EVP_DigestVerify(ctx, sig_bytes.data(), 64, reinterpret_cast<const uint8_t*>(full_pae.data()), full_pae.size());
            EVP_MD_CTX_free(ctx);
            EVP_PKEY_free(vk);
        }
        uint64_t elapsed = cpu_ns() - start;
        verify_openssl_fresh_ns = double(elapsed) / ITERATIONS;
        std::cout << std::left << std::setw(45) << "2. OpenSSL EVP Verify (fresh pkey + ctx):"
                  << std::right << std::setw(10) << std::fixed << std::setprecision(1) << verify_openssl_fresh_ns << " ns ("
                  << verify_openssl_fresh_ns / 1000.0 << " us)" << std::endl;
    }

    // -------------------------------------------------------------
    // Benchmark 3: OpenSSL EVP Verify (Cached PKEY + Reused CTX reset)
    // -------------------------------------------------------------
    double verify_openssl_cached_ns = 0.0;
    {
        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        for (uint64_t i = 0; i < WARMUP; ++i) {
            EVP_MD_CTX_reset(ctx);
            EVP_DigestVerifyInit(ctx, nullptr, nullptr, nullptr, pkey);
            EVP_DigestVerify(ctx, sig_bytes.data(), 64, reinterpret_cast<const uint8_t*>(full_pae.data()), full_pae.size());
        }
        uint64_t start = cpu_ns();
        for (uint64_t i = 0; i < ITERATIONS; ++i) {
            EVP_MD_CTX_reset(ctx);
            EVP_DigestVerifyInit(ctx, nullptr, nullptr, nullptr, pkey);
            EVP_DigestVerify(ctx, sig_bytes.data(), 64, reinterpret_cast<const uint8_t*>(full_pae.data()), full_pae.size());
        }
        uint64_t elapsed = cpu_ns() - start;
        EVP_MD_CTX_free(ctx);
        verify_openssl_cached_ns = double(elapsed) / ITERATIONS;
        std::cout << std::left << std::setw(45) << "3. OpenSSL EVP Verify (cached pkey, reused ctx):"
                  << std::right << std::setw(10) << std::fixed << std::setprecision(1) << verify_openssl_cached_ns << " ns ("
                  << verify_openssl_cached_ns / 1000.0 << " us)" << std::endl;
    }

    // -------------------------------------------------------------
    // Benchmark 4: ed25519-dalek C ABI (kargus_verify_dsse_chunked)
    // -------------------------------------------------------------
    double verify_dalek_chunked_ns = 0.0;
    {
        for (uint64_t i = 0; i < WARMUP; ++i) {
            kargus_verify_dsse_chunked(
                dalek_vk,
                sig_bytes.data(),
                reinterpret_cast<const uint8_t*>(pae_prefix.data()),
                pae_prefix.size(),
                reinterpret_cast<const uint8_t*>(payload.data()),
                payload.size()
            );
        }
        uint64_t start = cpu_ns();
        for (uint64_t i = 0; i < ITERATIONS; ++i) {
            kargus_verify_dsse_chunked(
                dalek_vk,
                sig_bytes.data(),
                reinterpret_cast<const uint8_t*>(pae_prefix.data()),
                pae_prefix.size(),
                reinterpret_cast<const uint8_t*>(payload.data()),
                payload.size()
            );
        }
        uint64_t elapsed = cpu_ns() - start;
        verify_dalek_chunked_ns = double(elapsed) / ITERATIONS;
        std::cout << std::left << std::setw(45) << "4. ed25519-dalek C ABI chunked streaming:"
                  << std::right << std::setw(10) << std::fixed << std::setprecision(1) << verify_dalek_chunked_ns << " ns ("
                  << verify_dalek_chunked_ns / 1000.0 << " us)" << std::endl;
    }

    // -------------------------------------------------------------
    // Benchmark 5: ed25519-dalek C ABI Micro-Batching (kargus_verify_dsse_batch, batch size 8)
    // -------------------------------------------------------------
    double verify_dalek_batch8_ns = 0.0;
    {
        constexpr size_t BATCH_SIZE = 8;
        std::vector<KargusVerifyBatchItem> items(BATCH_SIZE);
        for (size_t b = 0; b < BATCH_SIZE; ++b) {
            items[b].key_ptr = dalek_vk;
            items[b].sig_ptr = sig_bytes.data();
            items[b].message_ptr = reinterpret_cast<const uint8_t*>(full_pae.data());
            items[b].message_len = full_pae.size();
        }
        std::array<int32_t, BATCH_SIZE> results{};

        for (uint64_t i = 0; i < WARMUP / BATCH_SIZE; ++i) {
            kargus_verify_dsse_batch(items.data(), BATCH_SIZE, results.data());
        }
        uint64_t start = cpu_ns();
        for (uint64_t i = 0; i < ITERATIONS / BATCH_SIZE; ++i) {
            kargus_verify_dsse_batch(items.data(), BATCH_SIZE, results.data());
        }
        uint64_t elapsed = cpu_ns() - start;
        verify_dalek_batch8_ns = double(elapsed) / ITERATIONS;
        std::cout << std::left << std::setw(45) << "5. ed25519-dalek C ABI batch (size 8):"
                  << std::right << std::setw(10) << std::fixed << std::setprecision(1) << verify_dalek_batch8_ns << " ns/sig ("
                  << verify_dalek_batch8_ns / 1000.0 << " us)" << std::endl;
    }

    // -------------------------------------------------------------
    // Benchmark 6: ed25519-dalek C ABI Micro-Batching (kargus_verify_dsse_batch, batch size 16)
    // -------------------------------------------------------------
    double verify_dalek_batch16_ns = 0.0;
    {
        constexpr size_t BATCH_SIZE = 16;
        std::vector<KargusVerifyBatchItem> items(BATCH_SIZE);
        for (size_t b = 0; b < BATCH_SIZE; ++b) {
            items[b].key_ptr = dalek_vk;
            items[b].sig_ptr = sig_bytes.data();
            items[b].message_ptr = reinterpret_cast<const uint8_t*>(full_pae.data());
            items[b].message_len = full_pae.size();
        }
        std::array<int32_t, BATCH_SIZE> results{};

        for (uint64_t i = 0; i < WARMUP / BATCH_SIZE; ++i) {
            kargus_verify_dsse_batch(items.data(), BATCH_SIZE, results.data());
        }
        uint64_t start = cpu_ns();
        for (uint64_t i = 0; i < ITERATIONS / BATCH_SIZE; ++i) {
            kargus_verify_dsse_batch(items.data(), BATCH_SIZE, results.data());
        }
        uint64_t elapsed = cpu_ns() - start;
        verify_dalek_batch16_ns = double(elapsed) / ITERATIONS;
        std::cout << std::left << std::setw(45) << "6. ed25519-dalek C ABI batch (size 16):"
                  << std::right << std::setw(10) << std::fixed << std::setprecision(1) << verify_dalek_batch16_ns << " ns/sig ("
                  << verify_dalek_batch16_ns / 1000.0 << " us)" << std::endl;
    }

    // Calculations for 4-vCPU at 1,000 frames/s:
    // Total capacity = 4,000,000,000 ns/s.
    // 1,000 frames/s * T ns/frame = 1,000 * T ns/s.
    // % of 4 vCPUs = (1,000 * T) / 4,000,000,000 * 100 = T / 40,000.
    double openssl_4vcpu_pct = verify_openssl_cached_ns / 40000.0;
    double dalek_chunked_4vcpu_pct = verify_dalek_chunked_ns / 40000.0;
    double dalek_batch16_4vcpu_pct = verify_dalek_batch16_ns / 40000.0;

    std::cout << "\n=== 4-vCPU Overhead at 1,000 frames/s (Budget Allowance: 0.50% / 20.0 us) ===" << std::endl;
    std::cout << "OpenSSL (cached key):             " << std::fixed << std::setprecision(3) << openssl_4vcpu_pct << "% ("
              << (openssl_4vcpu_pct <= 0.50 ? "PASS" : "EXCEEDS") << ")" << std::endl;
    std::cout << "ed25519-dalek (chunked stream):   " << std::fixed << std::setprecision(3) << dalek_chunked_4vcpu_pct << "% ("
              << (dalek_chunked_4vcpu_pct <= 0.50 ? "PASS" : "EXCEEDS single-core inline") << ")" << std::endl;
    std::cout << "ed25519-dalek (batch-16):         " << std::fixed << std::setprecision(3) << dalek_batch16_4vcpu_pct << "% ("
              << (dalek_batch16_4vcpu_pct <= 0.50 ? "PASS" : "EXCEEDS single-core inline") << ")" << std::endl;

    if (!json_out.empty()) {
        std::ofstream jf(json_out);
        jf << "{\n"
           << "  \"benchmark\": \"D07_cryptographic_datapath_overhead\",\n"
           << "  \"budget_ns\": 20000,\n"
           << "  \"budget_four_vcpu_percent\": 0.50,\n"
           << "  \"rate_frames_per_s\": 1000,\n"
           << "  \"sign_openssl_ns\": " << std::fixed << std::setprecision(1) << sign_ns << ",\n"
           << "  \"verify_openssl_fresh_ns\": " << verify_openssl_fresh_ns << ",\n"
           << "  \"verify_openssl_cached_ns\": " << verify_openssl_cached_ns << ",\n"
           << "  \"verify_dalek_chunked_ns\": " << verify_dalek_chunked_ns << ",\n"
           << "  \"verify_dalek_batch8_ns\": " << verify_dalek_batch8_ns << ",\n"
           << "  \"verify_dalek_batch16_ns\": " << verify_dalek_batch16_ns << ",\n"
           << "  \"four_vcpu_percent_openssl_cached\": " << std::setprecision(4) << openssl_4vcpu_pct << ",\n"
           << "  \"four_vcpu_percent_dalek_chunked\": " << dalek_chunked_4vcpu_pct << ",\n"
           << "  \"four_vcpu_percent_dalek_batch16\": " << dalek_batch16_4vcpu_pct << ",\n"
           << "  \"streaming_speedup_vs_openssl\": " << (verify_openssl_cached_ns / verify_dalek_chunked_ns) << ",\n"
           << "  \"batch16_speedup_vs_openssl\": " << (verify_openssl_cached_ns / verify_dalek_batch16_ns) << ",\n"
           << "  \"cross_library_interop_pass\": true\n"
           << "}\n";
        jf.close();
        std::cout << "Receipt written to: " << json_out << std::endl;
    }

    kargus_verifying_key_destroy(dalek_vk);
    EVP_PKEY_free(pkey);
    return 0;
}
