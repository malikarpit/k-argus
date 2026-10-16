// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#include "kargus/assess/proto_decoder.hpp"
#include "blake3.h"
#include <openssl/evp.h>
#include <cassert>
#include <array>
#include <iostream>
#include <memory>
#include <unordered_map>
#include <vector>
#include <string>

namespace {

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

std::vector<uint8_t> sign_observation_envelope(
    const std::vector<uint8_t>& payload,
    kargus::assess::ProtoDecoder::TrustedEvidenceKeys& trusted_keys) {
    const std::array<uint8_t, 32> seed{}; // deterministic test-only seed
    using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
    PkeyPtr private_key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed.data(), seed.size()), EVP_PKEY_free);
    assert(private_key);
    std::array<uint8_t, 32> public_key{};
    size_t public_key_len = public_key.size();
    assert(EVP_PKEY_get_raw_public_key(private_key.get(), public_key.data(), &public_key_len) == 1);
    assert(public_key_len == public_key.size());
    (void)public_key_len;

    uint8_t digest[BLAKE3_OUT_LEN]{};
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher, public_key.data(), public_key.size());
    blake3_hasher_finalize(&hasher, digest, sizeof(digest));
    static constexpr char hex[] = "0123456789abcdef";
    std::string key_id;
    for (size_t i = 0; i < 16; ++i) {
        key_id.push_back(hex[digest[i] >> 4]);
        key_id.push_back(hex[digest[i] & 0x0f]);
    }
    trusted_keys.emplace(key_id, public_key);

    const std::string payload_type = "application/vnd.kargus.observation.v1+proto";
    const std::string pae = "DSSEv1 " + std::to_string(payload_type.size()) + " " + payload_type + " " +
                            std::to_string(payload.size()) + " " +
                            std::string(reinterpret_cast<const char*>(payload.data()), payload.size());
    MdCtxPtr context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    assert(context);
    assert(EVP_DigestSignInit(context.get(), nullptr, nullptr, nullptr, private_key.get()) == 1);
    std::vector<uint8_t> signature(64);
    size_t signature_len = signature.size();
    assert(EVP_DigestSign(context.get(), signature.data(), &signature_len,
                          reinterpret_cast<const uint8_t*>(pae.data()), pae.size()) == 1);
    assert(signature_len == signature.size());
    (void)signature_len;

    std::vector<uint8_t> envelope;
    encode_string_field(1, payload_type, envelope);
    encode_tag(2, 2, envelope);
    encode_varint(payload.size(), envelope);
    envelope.insert(envelope.end(), payload.begin(), payload.end());
    std::vector<uint8_t> signature_entry;
    encode_string_field(1, key_id, signature_entry);
    encode_tag(2, 2, signature_entry);
    encode_varint(signature.size(), signature_entry);
    signature_entry.insert(signature_entry.end(), signature.begin(), signature.end());
    encode_tag(3, 2, envelope);
    encode_varint(signature_entry.size(), envelope);
    envelope.insert(envelope.end(), signature_entry.begin(), signature_entry.end());
    return envelope;
}

void test_reject_legacy_process_exec_payload() {
    std::cout << "[TEST] Running test_reject_legacy_process_exec_payload...\n";

    // Build ProcessExecPayload bytes
    std::vector<uint8_t> exec_bytes;
    encode_string_field(1, "boot-uuid-1111", exec_bytes);
    encode_string_field(2, "cgroup-uuid-2222", exec_bytes);
    encode_varint_field(3, 1000000ULL, exec_bytes); // birth_time_ns
    encode_varint_field(4, 4242, exec_bytes);        // host_pid
    encode_varint_field(5, 4026531840ULL, exec_bytes); // mnt_ns_id
    encode_varint_field(6, 1000, exec_bytes);        // uid
    encode_varint_field(7, 1000, exec_bytes);        // gid
    encode_string_field(8, "/usr/bin/curl", exec_bytes);
    encode_string_field(9, "curl", exec_bytes);

    // Build EvidenceObject bytes
    std::vector<uint8_t> evidence_bytes;
    encode_string_field(1, "application/vnd.kargus.process_exec.v1+proto", evidence_bytes);

    // Tag 2: payload (bytes)
    encode_tag(2, 2, evidence_bytes);
    encode_varint(exec_bytes.size(), evidence_bytes);
    evidence_bytes.insert(evidence_bytes.end(), exec_bytes.begin(), exec_bytes.end());

    // Tag 3: SignatureEntry
    std::vector<uint8_t> sig_bytes;
    encode_string_field(1, "0123456789abcdef0123456789abcdef", sig_bytes);
    encode_tag(2, 2, sig_bytes);
    std::vector<uint8_t> raw_sig(64, 0xAA);
    encode_varint(raw_sig.size(), sig_bytes);
    sig_bytes.insert(sig_bytes.end(), raw_sig.begin(), raw_sig.end());

    encode_tag(3, 2, evidence_bytes);
    encode_varint(sig_bytes.size(), evidence_bytes);
    evidence_bytes.insert(evidence_bytes.end(), sig_bytes.begin(), sig_bytes.end());

    kargus::assess::ProtoDecoder::TrustedEvidenceKeys no_trusted_keys;
    auto result = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        evidence_bytes.data(), evidence_bytes.size(), no_trusted_keys);
    assert(!result.has_value());
    std::cout << "  ✔ PASS: legacy unanchored payload rejected.\n";
}

void test_parse_observation_event_payload() {
    std::cout << "[TEST] Running test_parse_observation_event_payload...\n";

    // Build ProcessAnchor bytes
    std::vector<uint8_t> anchor_bytes;
    encode_string_field(1, "123e4567-e89b-12d3-a456-426614174000", anchor_bytes);
    encode_string_field(2, "12345", anchor_bytes);
    encode_varint_field(3, 5000000ULL, anchor_bytes); // pidfd_birth_nsec
    encode_varint_field(4, 1, anchor_bytes);           // host_pid (systemd/init)
    encode_varint_field(5, 4026531840ULL, anchor_bytes);

    // Build ProcessExecutionEvent bytes
    std::vector<uint8_t> exec_event_bytes;
    encode_tag(1, 2, exec_event_bytes);
    encode_varint(anchor_bytes.size(), exec_event_bytes);
    exec_event_bytes.insert(exec_event_bytes.end(), anchor_bytes.begin(), anchor_bytes.end());
    encode_string_field(2, "/sbin/init", exec_event_bytes);

    // Build ObservationEvent bytes
    std::vector<uint8_t> obs_bytes;
    encode_string_field(1, "evt-001", obs_bytes);
    encode_tag(2, 2, obs_bytes); // complete five-point temporal coordinate
    std::vector<uint8_t> temporal_bytes;
    encode_varint_field(1, 1000000ULL, temporal_bytes);
    encode_varint_field(2, 1000000ULL, temporal_bytes);
    encode_varint_field(3, 1100000ULL, temporal_bytes);
    encode_varint_field(4, 1200000ULL, temporal_bytes);
    encode_varint_field(5, 12000000ULL, temporal_bytes);
    encode_varint(temporal_bytes.size(), obs_bytes);
    obs_bytes.insert(obs_bytes.end(), temporal_bytes.begin(), temporal_bytes.end());
    encode_varint_field(3, 1, obs_bytes); // SYSCALL_TYPE_BPRM_EXEC
    encode_varint_field(4, 1, obs_bytes); // kernel_sequence
    encode_tag(5, 2, obs_bytes); // exec
    encode_varint(exec_event_bytes.size(), obs_bytes);
    obs_bytes.insert(obs_bytes.end(), exec_event_bytes.begin(), exec_event_bytes.end());

    kargus::assess::ProtoDecoder::TrustedEvidenceKeys trusted_keys;
    const auto evidence_bytes = sign_observation_envelope(obs_bytes, trusted_keys);
    auto result = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        evidence_bytes.data(), evidence_bytes.size(), trusted_keys);
    assert(result.has_value());
    assert(result->get().exec_payload.has_value());
    const auto& exec = result->get().exec_payload.value();
    assert(exec.host_boot_uuid == "123e4567-e89b-12d3-a456-426614174000");
    assert(exec.cgroup_uuid == "12345");
    assert(exec.host_pid == 1);
    assert(exec.binary_path == "/sbin/init");
    assert(exec.comm == "init");

    auto node = kargus::assess::ProtoDecoder::to_dag_node(exec);
    assert(node.is_critical_service); // host_pid 1 is critical!
    assert(node.id == "proc:v1:123e4567-e89b-12d3-a456-426614174000:12345:5000000:1:4026531840");
    assert(node.mnt_ns_id == 4026531840ULL);
    assert(node.risk_state == kargus::assess::StateRisk::Unassessed);

    std::cout << "  ✔ PASS: test_parse_observation_event_payload passed.\n";
}

void test_reject_corrupted_and_oversized() {
    std::cout << "[TEST] Running test_reject_corrupted_and_oversized...\n";

    // 1. Null / zero-length
    kargus::assess::ProtoDecoder::TrustedEvidenceKeys no_trusted_keys;
    assert(!kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(nullptr, 10, no_trusted_keys).has_value());
    const uint8_t dummy = 0;
    assert(!kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(&dummy, 0, no_trusted_keys).has_value());
    (void)dummy;

    // 2. Oversized > 64 KB
    std::vector<uint8_t> huge_buf(65537, 0x01);
    assert(!kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(huge_buf.data(), huge_buf.size(), no_trusted_keys).has_value());

    // 3. Truncated length-delimited field
    std::vector<uint8_t> truncated;
    encode_tag(1, 2, truncated);
    encode_varint(100, truncated); // says 100 bytes, but buffer ends immediately
    assert(!kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(truncated.data(), truncated.size(), no_trusted_keys).has_value());

    // 4. Corrupted incomplete varint
    std::vector<uint8_t> bad_varint = {0x80, 0x80, 0x80}; // MSB set but EOF
    assert(!kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(bad_varint.data(), bad_varint.size(), no_trusted_keys).has_value());

    std::cout << "  ✔ PASS: test_reject_corrupted_and_oversized passed.\n";
}

void test_parse_observation_event_traversal_uncertainty() {
    std::cout << "[TEST] Running test_parse_observation_event_traversal_uncertainty...\n";

    // Build ProcessAnchor bytes
    std::vector<uint8_t> anchor_bytes;
    encode_string_field(1, "123e4567-e89b-12d3-a456-426614174000", anchor_bytes);
    encode_string_field(2, "99999", anchor_bytes);
    encode_varint_field(3, 5000000ULL, anchor_bytes);
    encode_varint_field(4, 4567, anchor_bytes);
    encode_varint_field(5, 4026531840ULL, anchor_bytes);

    // Build ProcessExecutionEvent bytes with exec_flags = 8 and traversal_uncertainty = 1
    std::vector<uint8_t> exec_event_bytes;
    encode_tag(1, 2, exec_event_bytes);
    encode_varint(anchor_bytes.size(), exec_event_bytes);
    exec_event_bytes.insert(exec_event_bytes.end(), anchor_bytes.begin(), anchor_bytes.end());
    encode_string_field(2, "/usr/bin/python3", exec_event_bytes);
    encode_varint_field(7, 8ULL, exec_event_bytes); // tag 7: exec_flags (bit 3)
    encode_varint_field(8, 1ULL, exec_event_bytes); // tag 8: traversal_uncertainty

    // Build ObservationEvent bytes
    std::vector<uint8_t> obs_bytes;
    encode_string_field(1, "evt-uncertain-001", obs_bytes);
    encode_tag(2, 2, obs_bytes);
    std::vector<uint8_t> temporal_bytes;
    encode_varint_field(1, 1000000ULL, temporal_bytes);
    encode_varint_field(2, 1000000ULL, temporal_bytes);
    encode_varint_field(3, 1100000ULL, temporal_bytes);
    encode_varint_field(4, 1200000ULL, temporal_bytes);
    encode_varint_field(5, 12000000ULL, temporal_bytes);
    encode_varint(temporal_bytes.size(), obs_bytes);
    obs_bytes.insert(obs_bytes.end(), temporal_bytes.begin(), temporal_bytes.end());
    encode_varint_field(3, 1, obs_bytes); // SYSCALL_TYPE_BPRM_EXEC
    encode_varint_field(4, 2, obs_bytes); // kernel_sequence
    encode_tag(5, 2, obs_bytes); // exec
    encode_varint(exec_event_bytes.size(), obs_bytes);
    obs_bytes.insert(obs_bytes.end(), exec_event_bytes.begin(), exec_event_bytes.end());

    kargus::assess::ProtoDecoder::TrustedEvidenceKeys trusted_keys;
    const auto evidence_bytes = sign_observation_envelope(obs_bytes, trusted_keys);
    auto result = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        evidence_bytes.data(), evidence_bytes.size(), trusted_keys);
    assert(result.has_value());
    assert(result->get().exec_payload.has_value());
    const auto& exec = result->get().exec_payload.value();
    assert(exec.exec_flags == 8);
    assert(exec.traversal_uncertainty == true);

    auto node = kargus::assess::ProtoDecoder::to_dag_node(exec);
    assert(node.traversal_uncertainty == true);

    std::cout << "  ✔ PASS: test_parse_observation_event_traversal_uncertainty passed.\n";
}

void test_parse_observation_event_parent_lineage() {
    std::cout << "[TEST] Running test_parse_observation_event_parent_lineage...\n";

    // Build ProcessAnchor bytes for child (PID 2000)
    std::vector<uint8_t> child_anchor_bytes;
    encode_string_field(1, "123e4567-e89b-12d3-a456-426614174000", child_anchor_bytes);
    encode_string_field(2, "12345", child_anchor_bytes);
    encode_varint_field(3, 8000000ULL, child_anchor_bytes);
    encode_varint_field(4, 2000, child_anchor_bytes);
    encode_varint_field(5, 4026531840ULL, child_anchor_bytes);

    // Build ProcessAnchor bytes for parent (PID 1000)
    std::vector<uint8_t> parent_anchor_bytes;
    encode_string_field(1, "123e4567-e89b-12d3-a456-426614174000", parent_anchor_bytes);
    encode_string_field(2, "12345", parent_anchor_bytes);
    encode_varint_field(3, 5000000ULL, parent_anchor_bytes);
    encode_varint_field(4, 1000, parent_anchor_bytes);
    encode_varint_field(5, 4026531840ULL, parent_anchor_bytes);

    // Build ProcessExecutionEvent bytes with parent_pid = 1000 (tag 9) and parent_anchor (tag 10)
    std::vector<uint8_t> exec_event_bytes;
    encode_tag(1, 2, exec_event_bytes);
    encode_varint(child_anchor_bytes.size(), exec_event_bytes);
    exec_event_bytes.insert(exec_event_bytes.end(), child_anchor_bytes.begin(), child_anchor_bytes.end());
    encode_string_field(2, "/bin/sh", exec_event_bytes);
    encode_varint_field(9, 1000ULL, exec_event_bytes); // tag 9: parent_pid
    encode_tag(10, 2, exec_event_bytes); // tag 10: parent_anchor
    encode_varint(parent_anchor_bytes.size(), exec_event_bytes);
    exec_event_bytes.insert(exec_event_bytes.end(), parent_anchor_bytes.begin(), parent_anchor_bytes.end());

    // Build ObservationEvent bytes
    std::vector<uint8_t> obs_bytes;
    encode_string_field(1, "evt-lineage-001", obs_bytes);
    encode_tag(2, 2, obs_bytes);
    std::vector<uint8_t> temporal_bytes;
    encode_varint_field(1, 1000000ULL, temporal_bytes);
    encode_varint_field(2, 1000000ULL, temporal_bytes);
    encode_varint_field(3, 1100000ULL, temporal_bytes);
    encode_varint_field(4, 1200000ULL, temporal_bytes);
    encode_varint_field(5, 12000000ULL, temporal_bytes);
    encode_varint(temporal_bytes.size(), obs_bytes);
    obs_bytes.insert(obs_bytes.end(), temporal_bytes.begin(), temporal_bytes.end());
    encode_varint_field(3, 1, obs_bytes); // SYSCALL_TYPE_BPRM_EXEC
    encode_varint_field(4, 5, obs_bytes); // kernel_sequence
    encode_tag(5, 2, obs_bytes); // exec
    encode_varint(exec_event_bytes.size(), obs_bytes);
    obs_bytes.insert(obs_bytes.end(), exec_event_bytes.begin(), exec_event_bytes.end());

    kargus::assess::ProtoDecoder::TrustedEvidenceKeys trusted_keys;
    const auto evidence_bytes = sign_observation_envelope(obs_bytes, trusted_keys);
    auto result = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        evidence_bytes.data(), evidence_bytes.size(), trusted_keys);
    assert(result.has_value());
    assert(result->get().exec_payload.has_value());
    const auto& exec = result->get().exec_payload.value();
    assert(exec.host_pid == 2000);
    assert(exec.parent_pid == 1000);
    assert(exec.has_parent_anchor == true);
    assert(exec.parent_host_pid == 1000);
    assert(exec.parent_cgroup_uuid == "12345");

    auto node = kargus::assess::ProtoDecoder::to_dag_node(exec);
    assert(node.host_pid == 2000);
    assert(node.parent_pid == 1000);

    std::cout << "  ✔ PASS: test_parse_observation_event_parent_lineage passed.\n";
}

void test_reject_temporal_and_anchor_ceiling_overflow() {
    std::cout << "[TEST] Running test_reject_temporal_and_anchor_ceiling_overflow...\n";

    // 1. Observation with underflowed temporal coordinate (2^64 - 1)
    std::vector<uint8_t> child_anchor_bytes;
    encode_string_field(1, "550e8400-e29b-41d4-a716-446655440000", child_anchor_bytes);
    encode_string_field(2, "12345", child_anchor_bytes);
    encode_varint_field(3, 1000000ULL, child_anchor_bytes);
    encode_varint_field(4, 2000ULL, child_anchor_bytes);
    encode_varint_field(5, 4026531840ULL, child_anchor_bytes);

    std::vector<uint8_t> exec_event_bytes;
    encode_tag(1, 2, exec_event_bytes);
    encode_varint(child_anchor_bytes.size(), exec_event_bytes);
    exec_event_bytes.insert(exec_event_bytes.end(), child_anchor_bytes.begin(), child_anchor_bytes.end());
    encode_string_field(2, "/bin/sh", exec_event_bytes);

    std::vector<uint8_t> obs_overflow_temporal;
    encode_string_field(1, "evt-overflow-temp", obs_overflow_temporal);
    encode_tag(2, 2, obs_overflow_temporal);
    std::vector<uint8_t> temporal_bytes;
    // Underflowed event_time_ns (2^64 - 1)
    encode_varint_field(1, 18446744073709551615ULL, temporal_bytes);
    encode_varint_field(2, 18446744073709551615ULL, temporal_bytes);
    encode_varint_field(3, 18446744073709551615ULL, temporal_bytes);
    encode_varint_field(4, 18446744073709551615ULL, temporal_bytes);
    encode_varint_field(5, 18446744073709551615ULL, temporal_bytes);
    encode_varint(temporal_bytes.size(), obs_overflow_temporal);
    obs_overflow_temporal.insert(obs_overflow_temporal.end(), temporal_bytes.begin(), temporal_bytes.end());
    encode_varint_field(3, 1, obs_overflow_temporal);
    encode_varint_field(4, 1, obs_overflow_temporal);
    encode_tag(5, 2, obs_overflow_temporal);
    encode_varint(exec_event_bytes.size(), obs_overflow_temporal);
    obs_overflow_temporal.insert(obs_overflow_temporal.end(), exec_event_bytes.begin(), exec_event_bytes.end());

    kargus::assess::ProtoDecoder::TrustedEvidenceKeys trusted_keys;
    const auto evidence_overflow = sign_observation_envelope(obs_overflow_temporal, trusted_keys);
    auto res_overflow = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        evidence_overflow.data(), evidence_overflow.size(), trusted_keys);
    assert(!res_overflow.has_value());
    (void)res_overflow;

    // 2. Observation with underflowed anchor birth time (2^64 - 1)
    std::vector<uint8_t> child_anchor_overflow;
    encode_string_field(1, "550e8400-e29b-41d4-a716-446655440000", child_anchor_overflow);
    encode_string_field(2, "12345", child_anchor_overflow);
    encode_varint_field(3, 18446744073709551615ULL, child_anchor_overflow); // overflow birth
    encode_varint_field(4, 2000ULL, child_anchor_overflow);
    encode_varint_field(5, 4026531840ULL, child_anchor_overflow);

    std::vector<uint8_t> exec_overflow_anchor;
    encode_tag(1, 2, exec_overflow_anchor);
    encode_varint(child_anchor_overflow.size(), exec_overflow_anchor);
    exec_overflow_anchor.insert(exec_overflow_anchor.end(), child_anchor_overflow.begin(), child_anchor_overflow.end());
    encode_string_field(2, "/bin/sh", exec_overflow_anchor);

    std::vector<uint8_t> obs_overflow_anchor;
    encode_string_field(1, "evt-overflow-anchor", obs_overflow_anchor);
    encode_tag(2, 2, obs_overflow_anchor);
    std::vector<uint8_t> temporal_valid;
    encode_varint_field(1, 1000000ULL, temporal_valid);
    encode_varint_field(2, 1000000ULL, temporal_valid);
    encode_varint_field(3, 1100000ULL, temporal_valid);
    encode_varint_field(4, 1200000ULL, temporal_valid);
    encode_varint_field(5, 12000000ULL, temporal_valid);
    encode_varint(temporal_valid.size(), obs_overflow_anchor);
    obs_overflow_anchor.insert(obs_overflow_anchor.end(), temporal_valid.begin(), temporal_valid.end());
    encode_varint_field(3, 1, obs_overflow_anchor);
    encode_varint_field(4, 1, obs_overflow_anchor);
    encode_tag(5, 2, obs_overflow_anchor);
    encode_varint(exec_overflow_anchor.size(), obs_overflow_anchor);
    obs_overflow_anchor.insert(obs_overflow_anchor.end(), exec_overflow_anchor.begin(), exec_overflow_anchor.end());

    const auto evidence_anchor_overflow = sign_observation_envelope(obs_overflow_anchor, trusted_keys);
    auto res_anchor_overflow = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
        evidence_anchor_overflow.data(), evidence_anchor_overflow.size(), trusted_keys);
    assert(!res_anchor_overflow.has_value());
    (void)res_anchor_overflow;

    std::cout << "  ✔ PASS: test_reject_temporal_and_anchor_ceiling_overflow passed.\n";
}

} // namespace

int main() {
    std::cout << "=== K-ARGUS ProtoDecoder Unit Test Suite ===\n";
    test_reject_legacy_process_exec_payload();
    test_parse_observation_event_payload();
    test_reject_corrupted_and_oversized();
    test_parse_observation_event_traversal_uncertainty();
    test_parse_observation_event_parent_lineage();
    test_reject_temporal_and_anchor_ceiling_overflow();
    std::cout << "✔ All ProtoDecoder tests passed successfully.\n";
    return 0;
}
