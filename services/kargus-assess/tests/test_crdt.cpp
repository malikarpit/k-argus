// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#include "kargus/assess/crdt.hpp"
#include <cassert>
#include <iostream>
#include <string>

namespace {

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

} // namespace

int main() {
    std::cout << "=== K-ARGUS Epistemic delta-CRDT Unit Test Suite ===\n";
    test_causal_domination();
    test_concurrent_siblings_and_lww_ban();
    test_unanimous_agreement();
    test_sibling_explosion_defense();
    test_crdt_proto_roundtrip();
    std::cout << "✔ All Epistemic delta-CRDT tests passed successfully.\n";
    return 0;
}
