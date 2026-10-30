// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#include "kargus/assess/crdt.hpp"
#include "blake3.h"
#include <cassert>
#include <bit>
#include <cstdlib>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <new>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {
thread_local bool g_track_allocations = false;
thread_local size_t g_allocation_count = 0;
thread_local size_t g_fail_allocation_index = std::numeric_limits<size_t>::max();
}

[[gnu::noinline]] void* operator new(std::size_t size) {
    if (g_track_allocations) {
        const size_t index = g_allocation_count++;
        if (index == g_fail_allocation_index) throw std::bad_alloc();
    }
    if (void* pointer = std::malloc(size == 0 ? 1 : size)) return pointer;
    throw std::bad_alloc();
}

[[gnu::noinline]] void* operator new[](std::size_t size) {
    if (g_track_allocations) {
        const size_t index = g_allocation_count++;
        if (index == g_fail_allocation_index) throw std::bad_alloc();
    }
    if (void* pointer = std::malloc(size == 0 ? 1 : size)) return pointer;
    throw std::bad_alloc();
}

// Preserve the replacement allocator boundary for GCC's mismatch analysis.
[[gnu::noinline]] void operator delete(void* pointer) noexcept { std::free(pointer); }
[[gnu::noinline]] void operator delete[](void* pointer) noexcept { std::free(pointer); }
[[gnu::noinline]] void operator delete(void* pointer, std::size_t) noexcept { std::free(pointer); }
[[gnu::noinline]] void operator delete[](void* pointer, std::size_t) noexcept { std::free(pointer); }
[[gnu::noinline]] void operator delete(void* pointer, const std::nothrow_t&) noexcept { std::free(pointer); }
[[gnu::noinline]] void operator delete[](void* pointer, const std::nothrow_t&) noexcept { std::free(pointer); }

[[gnu::noinline]] void* operator new(std::size_t size, const std::nothrow_t&) noexcept {
    try { return ::operator new(size); } catch (...) { return nullptr; }
}

[[gnu::noinline]] void* operator new[](std::size_t size, const std::nothrow_t&) noexcept {
    try { return ::operator new[](size); } catch (...) { return nullptr; }
}

namespace {

using Register = kargus::assess::EpistemicMultiValueRegister;
using CheckpointStatus = Register::CheckpointStatus;

struct CheckpointBuffer {
    std::vector<uint8_t> bytes;
    size_t position{0};
    size_t fail_after{static_cast<size_t>(-1)};
    bool throw_on_callback{false};
};

bool checkpoint_write(void* context, std::span<const uint8_t> bytes) {
    auto& buffer = *static_cast<CheckpointBuffer*>(context);
    if (buffer.throw_on_callback) throw std::runtime_error("checkpoint write callback");
    if (buffer.position > buffer.fail_after || bytes.size() > buffer.fail_after - buffer.position) {
        return false;
    }
    buffer.bytes.insert(buffer.bytes.end(), bytes.begin(), bytes.end());
    buffer.position += bytes.size();
    return true;
}

bool checkpoint_read(void* context, std::span<uint8_t> bytes) {
    auto& buffer = *static_cast<CheckpointBuffer*>(context);
    if (buffer.throw_on_callback) throw std::runtime_error("checkpoint read callback");
    if (buffer.position > buffer.bytes.size() || bytes.size() > buffer.bytes.size() - buffer.position ||
        buffer.position > buffer.fail_after || bytes.size() > buffer.fail_after - buffer.position) {
        return false;
    }
    std::memcpy(bytes.data(), buffer.bytes.data() + buffer.position, bytes.size());
    buffer.position += bytes.size();
    return true;
}

CheckpointBuffer write_checkpoint(const Register& reg, uint64_t limit = 1U << 20) {
    CheckpointBuffer buffer;
    const auto status = reg.write_checkpoint(checkpoint_write, &buffer, limit);
    assert(status == CheckpointStatus::kOk);
    uint64_t exact_bytes = 0;
    assert(reg.checkpoint_bytes(limit, exact_bytes) == CheckpointStatus::kOk);
    assert(exact_bytes == buffer.bytes.size());
    return buffer;
}

bool same_register_state(const Register& a, const Register& b) {
    if (a.status() != b.status() || a.conflict_mass() != b.conflict_mass() ||
        a.is_shield_triggered() != b.is_shield_triggered() || a.siblings().size() != b.siblings().size() ||
        a.causal_context().vector_clock() != b.causal_context().vector_clock() ||
        a.causal_context().detached_dots() != b.causal_context().detached_dots()) {
        return false;
    }
    for (size_t i = 0; i < a.siblings().size(); ++i) {
        const auto& left = a.siblings()[i];
        const auto& right = b.siblings()[i];
        if (left.target_entity != right.target_entity || left.assertion != right.assertion ||
            left.confidence != right.confidence || left.timestamp_ns != right.timestamp_ns ||
            left.dot != right.dot) {
            return false;
        }
    }
    return true;
}

void restore_checkpoint(Register& target, CheckpointBuffer& buffer, uint64_t now, const char* case_name) {
    buffer.position = 0;
    const auto status = target.restore_checkpoint(checkpoint_read, &buffer, buffer.bytes.size(), now);
    if (status != CheckpointStatus::kOk) {
        std::fprintf(stderr, "checkpoint restore failed: case=%s status=%u bytes=%zu now=%llu\n",
                     case_name, static_cast<unsigned>(status), buffer.bytes.size(),
                     static_cast<unsigned long long>(now));
    }
    assert(status == CheckpointStatus::kOk);
}

uint64_t read_u64_le(const std::vector<uint8_t>& bytes, size_t offset) {
    assert(offset <= bytes.size() && bytes.size() - offset >= 8);
    uint64_t value = 0;
    for (size_t i = 0; i < 8; ++i) value |= static_cast<uint64_t>(bytes[offset + i]) << (i * 8);
    return value;
}

void write_u64_le(std::vector<uint8_t>& bytes, size_t offset, uint64_t value) {
    assert(offset <= bytes.size() && bytes.size() - offset >= 8);
    for (size_t i = 0; i < 8; ++i) bytes[offset + i] = static_cast<uint8_t>(value >> (i * 8));
}

size_t skip_string(const std::vector<uint8_t>& bytes, size_t offset) {
    const uint64_t size = read_u64_le(bytes, offset);
    assert(size <= bytes.size() - offset - 8);
    return offset + 8 + static_cast<size_t>(size);
}

size_t claim_replica_offset(const std::vector<uint8_t>& bytes, size_t offset) {
    offset = skip_string(bytes, offset);
    offset = skip_string(bytes, offset);
    assert(offset <= bytes.size() && bytes.size() - offset >= 16);
    return offset + 16; // confidence and event timestamp
}

size_t skip_claim(const std::vector<uint8_t>& bytes, size_t offset) {
    offset = claim_replica_offset(bytes, offset);
    offset = skip_string(bytes, offset);
    assert(offset <= bytes.size() && bytes.size() - offset >= 8);
    return offset + 8; // causal sequence
}

void reseal_checkpoint(CheckpointBuffer& buffer) {
    assert(buffer.bytes.size() >= 32);
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher, buffer.bytes.data(), buffer.bytes.size() - 32);
    blake3_hasher_finalize(&hasher, buffer.bytes.data() + buffer.bytes.size() - 32, 32);
}

CheckpointStatus restore_status(Register& target, CheckpointBuffer& buffer, uint64_t length, uint64_t now) {
    buffer.position = 0;
    return target.restore_checkpoint(checkpoint_read, &buffer, length, now);
}

bool pristine(const Register& reg) {
    return reg.siblings().empty() && reg.causal_context().vector_clock().empty() &&
           reg.causal_context().detached_dots().empty() && reg.status() == kargus::assess::EpistemicStatus::RESOLVED &&
           reg.conflict_mass() == 0.0 && !reg.is_shield_triggered();
}

void test_private_checkpoint_exact_degraded_roundtrip() {
    std::cout << "[TEST] Running test_private_checkpoint_exact_degraded_roundtrip...\n";

    Register degraded;
    for (uint64_t i = 0; i < 9; ++i) {
        Register witness;
        witness.update("target-degraded", "SAME_ASSERTION", 0.75, 100 + i,
                       "witness-" + std::to_string(i), 1);
        degraded = degraded.join(witness);
    }
    assert(degraded.siblings().size() == Register::K_MAX_SIBLINGS);
    assert(degraded.status() == kargus::assess::EpistemicStatus::DEGRADED_UNRESOLVED);
    assert(degraded.conflict_mass() == 1.0 && degraded.is_shield_triggered());

    auto encoded = write_checkpoint(degraded);
    Register restored;
    restore_checkpoint(restored, encoded, 1000, "degraded-roundtrip");
    assert(same_register_state(degraded, restored));

    // The mesh protobuf intentionally recomputes from its bounded sibling list;
    // the private checkpoint must retain the conservative degraded marker.
    auto proto = degraded.to_proto_bytes();
    auto wire_restored = Register::from_proto_bytes(proto.data(), proto.size());
    assert(wire_restored.has_value());
    assert(wire_restored->status() != degraded.status());

    std::cout << "  ✔ PASS: test_private_checkpoint_exact_degraded_roundtrip passed.\n";
}

void test_private_checkpoint_contested_and_dvv_roundtrip() {
    std::cout << "[TEST] Running test_private_checkpoint_contested_and_dvv_roundtrip...\n";

    Register contested;
    contested.update("target-contested", "MALICIOUS", 0.91, 900, "replica-a", 3);
    contested.update("target-contested", "BENIGN", 0.82, 901, "replica-b", 1);
    contested.update("target-contested", "SUSPICIOUS", 0.73, 902, "replica-a", 1);
    assert(contested.status() == kargus::assess::EpistemicStatus::CONTESTED);
    assert(contested.causal_context().vector_clock().at("replica-a") == 1);
    assert(contested.causal_context().detached_dots().contains({"replica-a", 3}));

    // Preserve a full-width uint64 sequence in a detached causal dot.
    auto maximum_dot = Register{};
    maximum_dot.update("target-max", "OBSERVED", 1.0, 1000, "replica-max", UINT64_MAX);
    assert(maximum_dot.causal_context().detached_dots().contains({"replica-max", UINT64_MAX}));

    auto encoded = write_checkpoint(contested);
    Register restored;
    restore_checkpoint(restored, encoded, 1000, "contested-dvv-roundtrip");
    assert(same_register_state(contested, restored));
    assert(restored.causal_context().vector_clock().at("replica-a") == 1);
    assert(restored.causal_context().detached_dots().contains({"replica-a", 3}));

    auto max_encoded = write_checkpoint(maximum_dot);
    Register max_restored;
    restore_checkpoint(max_restored, max_encoded, 1000, "uint64-max-dot-roundtrip");
    assert(same_register_state(maximum_dot, max_restored));
    assert(max_restored.causal_context().detached_dots().contains({"replica-max", UINT64_MAX}));

    std::cout << "  ✔ PASS: test_private_checkpoint_contested_and_dvv_roundtrip passed.\n";
}

void test_private_checkpoint_failure_is_pristine() {
    std::cout << "[TEST] Running test_private_checkpoint_failure_is_pristine...\n";

    Register source;
    source.update("target-failure", "OBSERVED", 0.8, 100, "replica-a", 1);
    auto encoded = write_checkpoint(source);

    auto expect_pristine_refusal = [&](CheckpointBuffer buffer, uint64_t length, uint64_t now,
                                       CheckpointStatus expected) {
        Register target;
        buffer.position = 0;
        const auto status = target.restore_checkpoint(checkpoint_read, &buffer, length, now);
        assert(status == expected);
        assert(pristine(target));
        Register control;
        control.update("fresh", "CONTROL", 1.0, 1, "control", 1);
        assert(control.siblings().size() == 1);
    };

    auto corrupt = encoded;
    corrupt.bytes[corrupt.bytes.size() / 2] ^= 0x40;
    expect_pristine_refusal(corrupt, corrupt.bytes.size(), 1000, CheckpointStatus::kCorrupt);
    expect_pristine_refusal(encoded, encoded.bytes.size() - 1, 1000, CheckpointStatus::kCorrupt);

    auto callback_failure = encoded;
    callback_failure.fail_after = 16;
    expect_pristine_refusal(callback_failure, callback_failure.bytes.size(), 1000,
                            CheckpointStatus::kCorrupt);

    auto callback_throw = encoded;
    callback_throw.throw_on_callback = true;
    expect_pristine_refusal(callback_throw, callback_throw.bytes.size(), 1000,
                            CheckpointStatus::kCorrupt);

    expect_pristine_refusal(encoded, encoded.bytes.size(), 99, CheckpointStatus::kCorrupt);
    uint64_t ignored = 0;
    assert(source.checkpoint_bytes(1, ignored) == CheckpointStatus::kResourceLimit);

    Register live;
    live.update("live-target", "CONTESTED", 0.67, 101, "live-replica", 1);
    const Register live_before = live;
    auto nonpristine_input = encoded;
    const auto nonpristine_status = restore_status(
        live, nonpristine_input, nonpristine_input.bytes.size(), 1000);
    assert(nonpristine_status == CheckpointStatus::kInvalid);
    assert(same_register_state(live, live_before));

    auto valid_for_allocation_failure = encoded;
    Register allocation_target;
    g_allocation_count = 0;
    g_fail_allocation_index = 0;
    g_track_allocations = true;
    const auto allocation_status = restore_status(
        allocation_target, valid_for_allocation_failure,
        valid_for_allocation_failure.bytes.size(), 1000);
    g_track_allocations = false;
    g_fail_allocation_index = std::numeric_limits<size_t>::max();
    assert(allocation_status == CheckpointStatus::kAllocationFailure);
    assert(g_allocation_count == 1);
    assert(pristine(allocation_target));

    auto write_failure = encoded;
    write_failure.fail_after = 16;
    write_failure.position = 0;
    assert(source.write_checkpoint(checkpoint_write, &write_failure, 1U << 20) == CheckpointStatus::kCorrupt);
    auto write_throw = encoded;
    write_throw.throw_on_callback = true;
    assert(source.write_checkpoint(checkpoint_write, &write_throw, 1U << 20) == CheckpointStatus::kCorrupt);

    std::cout << "  ✔ PASS: test_private_checkpoint_failure_is_pristine passed.\n";
}

void test_private_checkpoint_checks_semantics_before_allocation() {
    std::cout << "[TEST] Running test_private_checkpoint_checks_semantics_before_allocation...\n";

    auto expect_semantic_corrupt = [](CheckpointBuffer buffer) {
        Register target;
        const auto status = restore_status(target, buffer, buffer.bytes.size(), 10000);
        assert(status == CheckpointStatus::kCorrupt);
        assert(pristine(target));
    };

    Register overflow;
    for (uint64_t i = 0; i < 9; ++i) {
        Register witness;
        witness.update("same-target", "SAME", 0.8, 100 + i,
                       "witness-" + std::to_string(i), 1);
        overflow = overflow.join(witness);
    }
    auto too_many_claims = write_checkpoint(overflow);
    assert(read_u64_le(too_many_claims.bytes, 24) == Register::K_MAX_SIBLINGS);
    write_u64_le(too_many_claims.bytes, 24, Register::K_MAX_SIBLINGS + 1);
    reseal_checkpoint(too_many_claims);
    Register overflow_target;
    g_allocation_count = 0;
    g_fail_allocation_index = std::numeric_limits<size_t>::max();
    g_track_allocations = true;
    const auto over_count_status = restore_status(
        overflow_target, too_many_claims, too_many_claims.bytes.size(), 10000);
    g_track_allocations = false;
    assert(over_count_status == CheckpointStatus::kCorrupt);
    assert(g_allocation_count == 0);
    assert(pristine(overflow_target));

    Register first;
    first.update("semantic-target", "MALICIOUS", 0.91, 100, "replica-a", 1);
    Register second;
    second.update("semantic-target", "BENIGN", 0.82, 101, "replica-b", 1);
    const Register contested = first.join(second);
    auto nan_confidence = write_checkpoint(contested);
    size_t claim_offset = 57;
    claim_offset = skip_string(nan_confidence.bytes, claim_offset);
    claim_offset = skip_string(nan_confidence.bytes, claim_offset);
    write_u64_le(nan_confidence.bytes, claim_offset, UINT64_C(0x7ff8000000000000));
    reseal_checkpoint(nan_confidence);
    expect_semantic_corrupt(nan_confidence);

    auto duplicate_dots = write_checkpoint(contested);
    size_t first_claim = 57;
    size_t first_replica = claim_replica_offset(duplicate_dots.bytes, first_claim);
    const uint64_t first_replica_length = read_u64_le(duplicate_dots.bytes, first_replica);
    const size_t second_claim = skip_claim(duplicate_dots.bytes, first_claim);
    const size_t second_replica = claim_replica_offset(duplicate_dots.bytes, second_claim);
    assert(first_replica_length == read_u64_le(duplicate_dots.bytes, second_replica));
    const size_t replica_data = 8;
    std::memcpy(duplicate_dots.bytes.data() + second_replica + replica_data,
                duplicate_dots.bytes.data() + first_replica + replica_data,
                static_cast<size_t>(first_replica_length));
    reseal_checkpoint(duplicate_dots);
    expect_semantic_corrupt(duplicate_dots);

    auto duplicate_clocks = write_checkpoint(contested);
    size_t clock_offset = 57;
    for (uint64_t i = 0; i < read_u64_le(duplicate_clocks.bytes, 24); ++i) {
        clock_offset = skip_claim(duplicate_clocks.bytes, clock_offset);
    }
    const size_t first_clock = clock_offset;
    clock_offset = skip_string(duplicate_clocks.bytes, clock_offset) + 8;
    const size_t second_clock = clock_offset;
    assert(read_u64_le(duplicate_clocks.bytes, first_clock) ==
           read_u64_le(duplicate_clocks.bytes, second_clock));
    const size_t clock_name_length = static_cast<size_t>(read_u64_le(duplicate_clocks.bytes, first_clock));
    std::memcpy(duplicate_clocks.bytes.data() + second_clock + 8,
                duplicate_clocks.bytes.data() + first_clock + 8, clock_name_length);
    reseal_checkpoint(duplicate_clocks);
    expect_semantic_corrupt(duplicate_clocks);

    auto inconsistent_mass = write_checkpoint(contested);
    write_u64_le(inconsistent_mass.bytes, 49, std::bit_cast<uint64_t>(0.25));
    reseal_checkpoint(inconsistent_mass);
    expect_semantic_corrupt(inconsistent_mass);

    std::cout << "  ✔ PASS: test_private_checkpoint_checks_semantics_before_allocation passed.\n";
}

void test_causal_domination() {
    std::cout << "[TEST] Running test_causal_domination...\n";

    kargus::assess::EpistemicMultiValueRegister reg_a;
    reg_a.update("entity-1", "SUSPICIOUS", 0.8, 100, "node-a", 1);
    assert(reg_a.siblings().size() == 1);
    assert(reg_a.siblings()[0].assertion == "SUSPICIOUS");

    // Sequential update by node-a causally dominates dot 1
    reg_a.update("entity-1", "MALICIOUS", 0.95, 200, "node-a", 2);
    assert(reg_a.siblings().size() == 1);
    assert(reg_a.siblings()[0].assertion == "MALICIOUS");
    assert(reg_a.siblings()[0].dot.sequence == 2);
    assert(reg_a.conflict_mass() == 0.0);

    std::cout << "  ✔ PASS: test_causal_domination passed.\n";
}

void test_concurrent_siblings_and_lww_ban() {
    std::cout << "[TEST] Running test_concurrent_siblings_and_lww_ban (ADR-0019)...\n";

    kargus::assess::EpistemicMultiValueRegister reg_a;
    reg_a.update("target-42", "MALICIOUS", 0.99, 1000, "node-a", 1);

    kargus::assess::EpistemicMultiValueRegister reg_b;
    // Node B has a later timestamp (2000), but concurrent dot (node-b, 1)
    reg_b.update("target-42", "BENIGN", 0.90, 2000, "node-b", 1);

    // Merge A and B
    auto merged_ab = reg_a.join(reg_b);
    auto merged_ba = reg_b.join(reg_a);

    // Join must be commutative
    assert(merged_ab.siblings().size() == merged_ba.siblings().size());
    assert(merged_ab.conflict_mass() == merged_ba.conflict_mass());
    assert(merged_ab.status() == merged_ba.status());

    // Invariant: LWW is BANNED! The earlier timestamp (1000) was NOT discarded.
    assert(merged_ab.siblings().size() == 2);
    bool found_malicious = false;
    bool found_benign = false;
    for (const auto& s : merged_ab.siblings()) {
        if (s.assertion == "MALICIOUS") found_malicious = true;
        if (s.assertion == "BENIGN") found_benign = true;
    }
    assert(found_malicious && found_benign);
    (void)found_malicious;
    (void)found_benign;

    // Acute contradiction creates conflict mass > 0.50 and triggers fail-closed shield!
    assert(merged_ab.conflict_mass() > 0.50);
    assert(merged_ab.status() == kargus::assess::EpistemicStatus::CONTESTED);
    assert(merged_ab.is_shield_triggered());

    std::cout << "  ✔ PASS: test_concurrent_siblings_and_lww_ban passed.\n";
}

void test_unanimous_agreement() {
    std::cout << "[TEST] Running test_unanimous_agreement...\n";

    kargus::assess::EpistemicMultiValueRegister reg_a;
    reg_a.update("target-10", "MALICIOUS", 0.9, 100, "node-a", 1);

    kargus::assess::EpistemicMultiValueRegister reg_b;
    // Node B also observes MALICIOUS concurrently
    reg_b.update("target-10", "MALICIOUS", 0.95, 105, "node-b", 1);

    auto merged = reg_a.join(reg_b);
    assert(merged.siblings().size() == 2);
    // Unanimous agreement: conflict_mass is 0.0, shield is not triggered
    assert(merged.conflict_mass() == 0.0);
    assert(merged.status() == kargus::assess::EpistemicStatus::RESOLVED);
    assert(!merged.is_shield_triggered());

    std::cout << "  ✔ PASS: test_unanimous_agreement passed.\n";
}

void test_sibling_explosion_defense() {
    std::cout << "[TEST] Running test_sibling_explosion_defense (Problem 6 §7.4.4 Case C)...\n";

    kargus::assess::EpistemicMultiValueRegister reg;
    // Inject 12 concurrent conflicting assertions from distinct nodes
    for (size_t i = 0; i < 12; ++i) {
        kargus::assess::EpistemicMultiValueRegister node_reg;
        std::string node_name = "node-" + std::to_string(i);
        std::string claim = (i % 2 == 0) ? "MALICIOUS" : "BENIGN";
        node_reg.update("target-flood", claim, 0.8, 100 + i, node_name, 1);
        reg = reg.join(node_reg);
    }

    // Must be bounded to K_MAX_SIBLINGS = 8
    assert(reg.siblings().size() <= kargus::assess::EpistemicMultiValueRegister::K_MAX_SIBLINGS);
    assert(reg.status() == kargus::assess::EpistemicStatus::DEGRADED_UNRESOLVED);
    assert(reg.conflict_mass() == 1.0);
    assert(reg.is_shield_triggered());

    std::cout << "  ✔ PASS: test_sibling_explosion_defense passed.\n";
}

void test_crdt_proto_roundtrip() {
    std::cout << "[TEST] Running test_crdt_proto_roundtrip (MOD-06 wire protocol)...\n";

    kargus::assess::EpistemicMultiValueRegister reg;
    reg.update("proc:v1:target-01", "SUSPICIOUS", 0.85, 1000000, "node-a", 1);
    reg.update("proc:v1:target-01", "MALICIOUS", 0.95, 2000000, "node-b", 1);

    assert(reg.siblings().size() == 2);
    assert(reg.conflict_mass() > 0.0);

    // Encode to wire format
    auto proto_bytes = reg.to_proto_bytes("msg-sync-1", "spiffe://kargus.mesh/node/node-a", "spiffe://kargus.mesh/node/node-b", 1, 5000);
    assert(!proto_bytes.empty());

    // Decode from wire format
    auto decoded_opt = kargus::assess::EpistemicMultiValueRegister::from_proto_bytes(proto_bytes.data(), proto_bytes.size());
    assert(decoded_opt.has_value());
    const auto& decoded = *decoded_opt;

    assert(decoded.siblings().size() == reg.siblings().size());
    assert(std::abs(decoded.conflict_mass() - reg.conflict_mass()) < 1e-6);
    assert(decoded.status() == reg.status());
    assert(decoded.causal_context().vector_clock().size() == reg.causal_context().vector_clock().size());

    std::cout << "  ✔ PASS: test_crdt_proto_roundtrip passed.\n";
}

void test_crdt_typed_status_capacity_exhaustion() {
    std::cout << "[TEST] Running test_crdt_typed_status_capacity_exhaustion (F6)...\n";

    kargus::assess::DottedVersionVector dvv;
    // 1. Fill up to MAX_VECTOR_CLOCK_ENTRIES = 256
    for (size_t i = 0; i < kargus::assess::DottedVersionVector::MAX_VECTOR_CLOCK_ENTRIES; ++i) {
        std::string rep = "rep-" + std::to_string(i);
        assert(dvv.add_dot({rep, 1}) == kargus::assess::CRDTStatus::Success);
    }
    // 257th entry must return CapacityExhausted
    assert(dvv.add_dot({"rep-overflow", 1}) == kargus::assess::CRDTStatus::CapacityExhausted);

    // Existing replica can still advance sequence
    assert(dvv.add_dot({"rep-0", 2}) == kargus::assess::CRDTStatus::Success);

    // Test detached dots capacity
    kargus::assess::DottedVersionVector dvv_detached;
    // Add gap dots for same replica: rep has seq 0, dots seq 2 to 1025 (1024 dots)
    for (size_t s = 2; s <= 1025; ++s) {
        assert(dvv_detached.add_dot({"rep-gap", s}) == kargus::assess::CRDTStatus::Success);
    }
    assert(dvv_detached.detached_dots().size() == kargus::assess::DottedVersionVector::MAX_DETACHED_DOTS);
    // 1025th detached dot must return CapacityExhausted
    assert(dvv_detached.add_dot({"rep-gap", 1026}) == kargus::assess::CRDTStatus::CapacityExhausted);

    // Test invalid replica ID
    assert(dvv.add_dot({"", 1}) == kargus::assess::CRDTStatus::InvalidReplicaId);
    std::string oversized_rep(kargus::assess::EpistemicMultiValueRegister::MAX_REPLICA_ID_BYTES + 1, 'x');
    assert(dvv.add_dot({oversized_rep, 1}) == kargus::assess::CRDTStatus::InvalidReplicaId);

    // Test malformed sequence 0
    assert(dvv.add_dot({"rep-valid", 0}) == kargus::assess::CRDTStatus::MalformedDot);

    // Test register update capacity exhaustion transitions to DEGRADED_UNRESOLVED
    kargus::assess::EpistemicMultiValueRegister reg;
    // Fill register's context up to 256
    for (size_t i = 0; i < kargus::assess::EpistemicMultiValueRegister::MAX_VECTOR_CLOCK_ENTRIES; ++i) {
        std::string rep = "replica-" + std::to_string(i);
        assert(reg.update("target", "BENIGN", 0.9, 1000 + i, rep, 1) == kargus::assess::CRDTStatus::Success);
    }
    // 257th update on new replica must refuse with CapacityExhausted and transition to DEGRADED_UNRESOLVED
    assert(reg.update("target", "BENIGN", 0.9, 2000, "replica-overflow", 1) == kargus::assess::CRDTStatus::CapacityExhausted);
    assert(reg.status() == kargus::assess::EpistemicStatus::DEGRADED_UNRESOLVED);
    assert(reg.conflict_mass() == 1.0);
    assert(reg.is_shield_triggered());

    // Test join capacity exhaustion
    kargus::assess::EpistemicMultiValueRegister reg_a;
    for (size_t i = 0; i < 200; ++i) {
        reg_a.update("t", "BENIGN", 0.9, 100 + i, "node-a-" + std::to_string(i), 1);
    }
    kargus::assess::EpistemicMultiValueRegister reg_b;
    for (size_t i = 0; i < 100; ++i) {
        reg_b.update("t", "BENIGN", 0.9, 500 + i, "node-b-" + std::to_string(i), 1);
    }
    kargus::assess::CRDTStatus join_status = kargus::assess::CRDTStatus::Success;
    auto joined = reg_a.join(reg_b, &join_status);
    assert(join_status == kargus::assess::CRDTStatus::CapacityExhausted);
    assert(joined.status() == kargus::assess::EpistemicStatus::DEGRADED_UNRESOLVED);
    assert(joined.conflict_mass() == 1.0);
    assert(joined.is_shield_triggered());

    std::cout << "  ✔ PASS: test_crdt_typed_status_capacity_exhaustion passed.\n";
}

} // namespace

int main(int argc, char** argv) {
    std::cout << "=== K-ARGUS Epistemic delta-CRDT Unit Test Suite ===\n";
    if (argc == 2 && std::string_view(argv[1]) == "test_private_checkpoint_checks_semantics_before_allocation") {
        test_private_checkpoint_checks_semantics_before_allocation();
        return 0;
    }
    test_causal_domination();
    test_concurrent_siblings_and_lww_ban();
    test_unanimous_agreement();
    test_sibling_explosion_defense();
    test_crdt_proto_roundtrip();
    test_crdt_typed_status_capacity_exhaustion();
    test_private_checkpoint_exact_degraded_roundtrip();
    test_private_checkpoint_contested_and_dvv_roundtrip();
    test_private_checkpoint_failure_is_pristine();
    test_private_checkpoint_checks_semantics_before_allocation();
    std::cout << "✔ All Epistemic delta-CRDT tests passed successfully.\n";
    return 0;
}
