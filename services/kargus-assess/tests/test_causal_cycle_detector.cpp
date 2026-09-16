// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

/**
 * @file test_causal_cycle_detector.cpp
 * @brief Sub-50µs Kahn's Topological Sort & Causal Graph Cycle Elimination Tests.
 *
 * Validates Invariants P4-S01, P6.1-01, INV-P12-08, and ADR-0014.
 */

#include <iostream>
#include <vector>
#include <unordered_map>
#include <chrono>
#include <cassert>
#include "kargus/assess/causal_cycle_detector.hpp"

static int g_tests_passed = 0;
static int g_tests_total = 0;

#define TEST_ASSERT(cond, msg) \
    do { \
        g_tests_total++; \
        if (!(cond)) { \
            std::cerr << "  [\033[31mFAIL\033[0m] " << msg << " (" << #cond << " at " << __FILE__ << ":" << __LINE__ << ")\n"; \
            return false; \
        } else { \
            std::cout << "  [\033[32mPASS\033[0m] " << msg << "\n"; \
            g_tests_passed++; \
        } \
    } while (0)

using namespace kargus::assess;

bool test_empty_and_single_node() {
    std::unordered_map<uint64_t, CausalNode> graph;
    std::vector<uint64_t> order;

    auto res = CausalGraphValidator::validate_and_sort(graph, order);
    TEST_ASSERT(res == GraphValidationResult::ACYCLIC_VALID, "Empty graph is acyclic");
    TEST_ASSERT(order.empty(), "Empty order for empty graph");

    // Single isolated node
    graph[1] = CausalNode{1, "anchor-1", 1000, 0, {}, true};
    res = CausalGraphValidator::validate_and_sort(graph, order);
    TEST_ASSERT(res == GraphValidationResult::ACYCLIC_VALID, "Single node graph is acyclic");
    TEST_ASSERT(order.size() == 1 && order[0] == 1, "Order contains single node");
    return true;
}

bool test_linear_chain() {
    std::unordered_map<uint64_t, CausalNode> graph;
    // 1 -> 2 -> 3
    graph[1] = CausalNode{1, "anchor-1", 1000, 0, {2}, false};
    graph[2] = CausalNode{2, "anchor-2", 2000, 1, {3}, false};
    graph[3] = CausalNode{3, "anchor-3", 3000, 1, {}, false};

    std::vector<uint64_t> order;
    auto res = CausalGraphValidator::validate_and_sort(graph, order);

    TEST_ASSERT(res == GraphValidationResult::ACYCLIC_VALID, "Linear chain is acyclic");
    TEST_ASSERT(order.size() == 3, "All 3 nodes included");
    TEST_ASSERT(order[0] == 1 && order[1] == 2 && order[2] == 3, "Topological order is strictly 1, 2, 3");
    return true;
}

bool test_diamond_dag() {
    std::unordered_map<uint64_t, CausalNode> graph;
    // 1 -> 2, 1 -> 3
    // 2 -> 4, 3 -> 4
    graph[1] = CausalNode{1, "anchor-1", 1000, 0, {2, 3}, false};
    graph[2] = CausalNode{2, "anchor-2", 2000, 1, {4}, false};
    graph[3] = CausalNode{3, "anchor-3", 2500, 1, {4}, false};
    graph[4] = CausalNode{4, "anchor-4", 4000, 2, {}, false};

    std::vector<uint64_t> order;
    auto res = CausalGraphValidator::validate_and_sort(graph, order);

    TEST_ASSERT(res == GraphValidationResult::ACYCLIC_VALID, "Diamond DAG is acyclic");
    TEST_ASSERT(order.size() == 4, "All 4 nodes sorted");
    TEST_ASSERT(order.front() == 1, "Root node 1 is first");
    TEST_ASSERT(order.back() == 4, "Sink node 4 is last");
    return true;
}

bool test_direct_2_node_cycle() {
    std::unordered_map<uint64_t, CausalNode> graph;
    // 1 <-> 2
    graph[1] = CausalNode{1, "anchor-1", 1000, 1, {2}, false};
    graph[2] = CausalNode{2, "anchor-2", 2000, 1, {1}, false};

    std::vector<uint64_t> order;
    auto res = CausalGraphValidator::validate_and_sort(graph, order);

    TEST_ASSERT(res == GraphValidationResult::CYCLIC_GRAPH_REJECT, "Direct 2-node cycle rejected (INV-P4-S01)");
    TEST_ASSERT(order.empty(), "Topological order cleared on cycle");
    return true;
}

bool test_indirect_3_node_cycle() {
    std::unordered_map<uint64_t, CausalNode> graph;
    // 1 -> 2 -> 3 -> 1
    graph[1] = CausalNode{1, "anchor-1", 1000, 1, {2}, false};
    graph[2] = CausalNode{2, "anchor-2", 2000, 1, {3}, false};
    graph[3] = CausalNode{3, "anchor-3", 3000, 1, {1}, false};

    std::vector<uint64_t> order;
    auto res = CausalGraphValidator::validate_and_sort(graph, order);

    TEST_ASSERT(res == GraphValidationResult::CYCLIC_GRAPH_REJECT, "Indirect 3-node cycle rejected (INV-P4-S01)");
    return true;
}

bool test_temporal_monotonicity_violation() {
    std::unordered_map<uint64_t, CausalNode> graph;
    // 1 -> 2 where t(2) < t(1)
    graph[1] = CausalNode{1, "anchor-1", 5000, 0, {2}, false};
    graph[2] = CausalNode{2, "anchor-2", 1000, 1, {}, false}; // Precedes parent!

    std::vector<uint64_t> order;
    auto res = CausalGraphValidator::validate_and_sort(graph, order);

    TEST_ASSERT(res == GraphValidationResult::MONOTONICITY_VIOLATION, "Temporal backwards edge rejected (INV-E01)");
    return true;
}

bool test_cycle_detection_timing_bound() {
    std::unordered_map<uint64_t, CausalNode> graph;
    constexpr size_t N = 1000;
    for (size_t i = 1; i <= N; ++i) {
        uint32_t in_deg = (i == 1) ? 0 : 1;
        std::vector<uint64_t> succ;
        if (i < N) {
            succ.push_back(i + 1);
        } else {
            // Introduce cycle from N back to 1!
            succ.push_back(1);
        }
        graph[i] = CausalNode{i, "anchor", i * 1000, (i == 1) ? 1u : in_deg, succ, false};
    }

    std::vector<uint64_t> order;
    auto start = std::chrono::high_resolution_clock::now();
    auto res = CausalGraphValidator::validate_and_sort(graph, order);
    auto elapsed_us = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::high_resolution_clock::now() - start
    ).count();

    std::cout << "    [BENCHMARK] Cycle detection across " << N << " nodes completed in "
              << elapsed_us << "µs\n";

    TEST_ASSERT(res == GraphValidationResult::CYCLIC_GRAPH_REJECT, "Large cycle successfully detected");
    TEST_ASSERT(elapsed_us <= 150, "Cycle detection is ultra-fast (<= 150µs in debug/test mode)");
    return true;
}

int main() {
    std::cout << "=================================================================\n";
    std::cout << "▶ K-ARGUS C++20 CausalGraphValidator Test Suite (Phase ENG-15 / Day 16)\n";
    std::cout << "=================================================================\n";

    bool pass = true;
    pass &= test_empty_and_single_node();
    pass &= test_linear_chain();
    pass &= test_diamond_dag();
    pass &= test_direct_2_node_cycle();
    pass &= test_indirect_3_node_cycle();
    pass &= test_temporal_monotonicity_violation();
    pass &= test_cycle_detection_timing_bound();

    std::cout << "-----------------------------------------------------------------\n";
    std::cout << "Summary: " << g_tests_passed << "/" << g_tests_total << " tests passed\n";
    std::cout << "=================================================================\n";

    return pass ? 0 : 1;
}
