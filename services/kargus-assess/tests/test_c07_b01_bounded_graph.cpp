// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#include "kargus/assess/evidence_graph.hpp"
#include "kargus/assess/query_window.hpp"
#include "kargus/assess/reference_graph_oracle.hpp"
#include "kargus/assess/crdt.hpp"
#include <cassert>
#include <iostream>
#include <vector>

using namespace kargus::assess;

void test_permutation_invariance_and_reordering() {
    std::cout << "[TEST 1] Permutation Invariance & Reordering (C07-B01 / ADR-0018 / ADR-0019)...\n";

    ProcessAnchor anchor{};
    anchor.host_pid = 4001;
    anchor.pidfd_birth_nsec = 1000000ULL;

    TemporalCoordinate t1{100, 110, 120, 130, 20000, 5};
    TemporalCoordinate t2{150, 160, 170, 180, 20000, 5};
    TemporalCoordinate t3{200, 210, 220, 230, 20000, 5};
    TemporalCoordinate t4{250, 260, 270, 280, 20000, 5};

    std::vector<AdmissibleEvidenceRecord> records = {
        {
            .message_id = "ev-alpha-001",
            .target_entity_id = "cgroup:/system.slice/kargus-test.service",
            .causal_root_id = "ev-alpha-001",
            .issuer_node_id = "node-alpha",
            .source_origin_id = "key-alpha",
            .forwarded_by_node_id = "",
            .claim_type = "PROCESS_EXEC",
            .claim_value = "SUSPICIOUS",
            .confidence = 0.90,
            .temporal = t1,
            .process_anchor = anchor,
            .payload_digest = {0x01, 0x02, 0x03},
            .is_peer = false
        },
        {
            .message_id = "ev-beta-002",
            .target_entity_id = "cgroup:/system.slice/kargus-test.service",
            .causal_root_id = "ev-alpha-001",
            .issuer_node_id = "node-beta",
            .source_origin_id = "key-beta",
            .forwarded_by_node_id = "",
            .claim_type = "SOCKET_CONNECT",
            .claim_value = "SUSPICIOUS",
            .confidence = 0.85,
            .temporal = t2,
            .process_anchor = anchor,
            .payload_digest = {0x04, 0x05, 0x06},
            .is_peer = true
        },
        {
            .message_id = "ev-gamma-003",
            .target_entity_id = "cgroup:/system.slice/kargus-test.service",
            .causal_root_id = "ev-alpha-001",
            .issuer_node_id = "node-gamma",
            .source_origin_id = "key-gamma",
            .forwarded_by_node_id = "",
            .claim_type = "FILE_ACCESS",
            .claim_value = "SUSPICIOUS",
            .confidence = 0.95,
            .temporal = t3,
            .process_anchor = anchor,
            .payload_digest = {0x07, 0x08, 0x09},
            .is_peer = true
        },
        {
            .message_id = "ev-delta-contradict",
            .target_entity_id = "cgroup:/system.slice/kargus-test.service",
            .causal_root_id = "ev-alpha-001",
            .issuer_node_id = "node-delta",
            .source_origin_id = "key-delta",
            .forwarded_by_node_id = "",
            .claim_type = "POLICY_STATUS",
            .claim_value = "BENIGN", // Contradicts SUSPICIOUS!
            .confidence = 1.0,
            .temporal = t4,
            .process_anchor = anchor,
            .payload_digest = {0x0A, 0x0B, 0x0C},
            .is_peer = true
        }
    };

    const std::string target = "cgroup:/system.slice/kargus-test.service";
    const std::string hypothesis = "SUSPICIOUS";
    const uint64_t now_ns = 500;

    // Verify reference oracle permutation invariance across all orderings
    bool inv_pass = ReferenceGraphOracle::verify_permutation_invariance(records, target, hypothesis, now_ns);
    assert(inv_pass);

    std::cout << "  [PASS] All permutations yield identical valid support set, source count (3), and retained conflict pairs.\n";
}

void test_forwarded_copies_and_duplicates_deduplication() {
    std::cout << "[TEST 2] Forwarded Copies & Duplicates Deduplication (Zero Support Inflation)...\n";

    ProcessAnchor anchor{};
    anchor.host_pid = 4002;
    anchor.pidfd_birth_nsec = 2000000ULL;

    TemporalCoordinate t1{100, 110, 120, 130, 20000, 5};
    TemporalCoordinate t2{150, 160, 170, 180, 20000, 5};

    // Base records: Node A and Node B
    std::vector<AdmissibleEvidenceRecord> base_records = {
        {
            .message_id = "ev-node-a-original",
            .target_entity_id = "cgroup:/test-workload",
            .causal_root_id = "ev-node-a-original",
            .issuer_node_id = "node-a",
            .source_origin_id = "key-node-a", // Original author
            .forwarded_by_node_id = "",
            .claim_type = "PROCESS_EXEC",
            .claim_value = "MALICIOUS",
            .confidence = 0.90,
            .temporal = t1,
            .process_anchor = anchor,
            .payload_digest = {0xAA, 0xBB, 0xCC, 0xDD},
            .is_peer = false
        },
        {
            .message_id = "ev-node-b-original",
            .target_entity_id = "cgroup:/test-workload",
            .causal_root_id = "ev-node-b-original",
            .issuer_node_id = "node-b",
            .source_origin_id = "key-node-b", // Original author
            .forwarded_by_node_id = "",
            .claim_type = "PROCESS_EXEC",
            .claim_value = "MALICIOUS",
            .confidence = 0.95,
            .temporal = t2,
            .process_anchor = anchor,
            .payload_digest = {0x11, 0x22, 0x33, 0x44},
            .is_peer = true
        }
    };

    // Forwarded copies and duplicates: Node C and Node D forward Node A's observation
    std::vector<AdmissibleEvidenceRecord> forwarded_records = {
        {
            .message_id = "ev-node-a-forwarded-by-c",
            .target_entity_id = "cgroup:/test-workload",
            .causal_root_id = "ev-node-a-original",
            .issuer_node_id = "node-c",        // Forwarded by C
            .source_origin_id = "key-node-a",   // Original author is still A!
            .forwarded_by_node_id = "node-c",
            .claim_type = "PROCESS_EXEC",
            .claim_value = "MALICIOUS",
            .confidence = 0.90,
            .temporal = t1,
            .process_anchor = anchor,
            .payload_digest = {0xAA, 0xBB, 0xCC, 0xDD}, // Identical payload
            .is_peer = true
        },
        {
            .message_id = "ev-node-a-forwarded-by-d",
            .target_entity_id = "cgroup:/test-workload",
            .causal_root_id = "ev-node-a-original",
            .issuer_node_id = "node-d",        // Forwarded by D
            .source_origin_id = "key-node-a",   // Original author is still A!
            .forwarded_by_node_id = "node-d",
            .claim_type = "PROCESS_EXEC",
            .claim_value = "MALICIOUS",
            .confidence = 0.90,
            .temporal = t1,
            .process_anchor = anchor,
            .payload_digest = {0xAA, 0xBB, 0xCC, 0xDD}, // Identical payload
            .is_peer = true
        }
    };

    const std::string target = "cgroup:/test-workload";
    const std::string hypothesis = "MALICIOUS";
    const uint64_t now_ns = 300;

    bool dedup_pass = ReferenceGraphOracle::verify_forwarding_deduplication(
        base_records, forwarded_records, target, hypothesis, now_ns);
    assert(dedup_pass);

    std::cout << "  [PASS] Forwarded copies verified: Exactly 2 independent sources (Node A and Node B); Node C & D added zero authority.\n";
}

void test_anti_lww_contradiction_retention() {
    std::cout << "[TEST 3] Anti-LWW Contradiction Retention & Shield Veto (ADR-0019 / ADR-0020)...\n";

    IncrementalEvidenceGraph graph(100, 500);
    BoundedQueryWindow window(graph, 100, 60'000'000'000ULL);
    std::unordered_map<std::string, EpistemicMultiValueRegister> registers;

    ProcessAnchor anchor{};
    anchor.host_pid = 4003;

    // Earlier observation: Node A claims BENIGN at t=100
    TemporalCoordinate t1{100, 110, 120, 130, 20000, 5};
    AdmissibleEvidenceRecord rec_a{
        .message_id = "ev-001-benign",
        .target_entity_id = "cgroup:/workload-anti-lww",
        .causal_root_id = "ev-001-benign",
        .issuer_node_id = "node-a",
        .source_origin_id = "key-node-a",
        .forwarded_by_node_id = "",
        .claim_type = "INTEGRITY",
        .claim_value = "BENIGN",
        .confidence = 1.0,
        .temporal = t1,
        .process_anchor = anchor,
        .payload_digest = {0x01},
        .is_peer = false
    };

    // Later observation: Node B claims MALICIOUS at t=500 (> 100!)
    TemporalCoordinate t2{500, 510, 520, 530, 20000, 5};
    AdmissibleEvidenceRecord rec_b{
        .message_id = "ev-002-malicious",
        .target_entity_id = "cgroup:/workload-anti-lww",
        .causal_root_id = "ev-002-malicious",
        .issuer_node_id = "node-b",
        .source_origin_id = "key-node-b",
        .forwarded_by_node_id = "",
        .claim_type = "INTEGRITY",
        .claim_value = "MALICIOUS", // Contradiction!
        .confidence = 1.0,
        .temporal = t2,
        .process_anchor = anchor,
        .payload_digest = {0x02},
        .is_peer = true
    };

    ReferenceGraphOracle::feed_graph(graph, window, registers, {rec_a, rec_b});

    // In K-ARGUS, Node B with later timestamp MUST NOT overwrite Node A!
    assert(graph.active_node_count() == 2);
    const auto* slot_a = graph.get_node(*graph.lookup_by_message_id("ev-001-benign"));
    const auto* slot_b = graph.get_node(*graph.lookup_by_message_id("ev-002-malicious"));
    assert(slot_a != nullptr && slot_a->claim_value == "BENIGN");
    assert(slot_b != nullptr && slot_b->claim_value == "MALICIOUS");

    // Both nodes are linked by CONTRADICTS edges
    auto conflicts = graph.get_retained_conflicts("cgroup:/workload-anti-lww");
    assert(conflicts.size() == 1);

    // CRDT register retains both concurrent siblings and triggers shield veto
    const auto& reg = registers["cgroup:/workload-anti-lww"];
    assert(reg.siblings().size() == 2);
    assert(reg.conflict_mass() > 0.50);
    assert(reg.is_shield_triggered());

    std::cout << "  [PASS] Anti-LWW verified: Contradiction retained, conflict_mass > 0.50, shield triggered fail-closed.\n";
}

void test_eviction_and_dependency_preservation() {
    std::cout << "[TEST 4] Eviction & Dependency Preservation (Bounded Horizon / No Revived Authority)...\n";

    IncrementalEvidenceGraph graph(100, 500);
    BoundedQueryWindow window(graph, 100, 5'000'000'000ULL); // 5s retention
    std::unordered_map<std::string, EpistemicMultiValueRegister> registers;

    ProcessAnchor anchor{};
    anchor.host_pid = 4004;

    // Root observation: expires at t_v = 3000
    TemporalCoordinate t_root{100, 110, 120, 130, 3000, 5};
    AdmissibleEvidenceRecord rec_root{
        .message_id = "ev-root-origin",
        .target_entity_id = "cgroup:/parent-proc",
        .causal_root_id = "ev-root-origin",
        .issuer_node_id = "local-node",
        .source_origin_id = "local-key",
        .forwarded_by_node_id = "",
        .claim_type = "PROCESS_SPAWN",
        .claim_value = "RUNNING",
        .confidence = 1.0,
        .temporal = t_root,
        .process_anchor = anchor,
        .payload_digest = {0xDE, 0xAD, 0xBE, 0xEF},
        .is_peer = false
    };

    // Derived downstream observation: expires at t_v = 50000 (long horizon)
    TemporalCoordinate t_down{200, 210, 220, 230, 50000, 5};
    AdmissibleEvidenceRecord rec_down{
        .message_id = "ev-downstream-child",
        .target_entity_id = "cgroup:/child-proc",
        .causal_root_id = "ev-root-origin", // Derived from root
        .issuer_node_id = "local-node",
        .source_origin_id = "local-key",
        .forwarded_by_node_id = "",
        .claim_type = "PROCESS_FORK",
        .claim_value = "CHILD_ACTIVE",
        .confidence = 1.0,
        .temporal = t_down,
        .process_anchor = anchor,
        .payload_digest = {0xCA, 0xFE, 0xBA, 0xBE},
        .is_peer = false
    };

    ReferenceGraphOracle::feed_graph(graph, window, registers, {rec_root, rec_down});
    assert(graph.active_node_count() == 2);

    // Advance time to t = 5000 (root is expired, child is not)
    bool pres_pass = ReferenceGraphOracle::verify_eviction_and_dependency_preservation(
        graph, window, 5000, "ev-downstream-child", "ev-root-origin");
    assert(pres_pass);

    // Context integrity check: querying with the evicted root handle returns INCOMPLETE_PRUNED_CONTEXT
    assert(!graph.get_active_handle(0).has_value());
    // Handle at slot 0 was tombstoned
    assert(!graph.get_node(NodeHandle{0, 1}));
    assert(window.evaluate_integrity({NodeHandle{0, 1}}, 5000) == ContextIntegrity::INCOMPLETE_PRUNED_CONTEXT);

    // Expired evidence can never be revived
    auto readd = graph.add_node(
        "ev-root-origin", anchor, t_root, "local-node", "PROCESS_SPAWN", "RUNNING", 1.0);
    assert(!readd.has_value()); // Rejected

    std::cout << "  [PASS] Eviction & dependency preservation verified: Surviving child retains derivation root; expired root cannot be revived.\n";
}

int main() {
    std::cout << "======================================================================\n";
    std::cout << "  K-ARGUS Phase C07 Batch C07-B01: Bounded Evidence Graph Views Test  \n";
    std::cout << "======================================================================\n";

    test_permutation_invariance_and_reordering();
    test_forwarded_copies_and_duplicates_deduplication();
    test_anti_lww_contradiction_retention();
    test_eviction_and_dependency_preservation();

    std::cout << "\n[SUCCESS] ALL C07-B01 BOUNDED GRAPH VIEW VERIFICATION TESTS PASSED (100%)\n";
    return 0;
}
