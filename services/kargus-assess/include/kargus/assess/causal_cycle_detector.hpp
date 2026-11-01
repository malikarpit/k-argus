#pragma once

// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

/**
 * @file causal_cycle_detector.hpp
 * @brief Sub-50µs Kahn's Topological Sort & Causal Graph Cycle Elimination Engine.
 *
 * Implements causal dependency validation, Directed Acyclic Graph (DAG) sorting,
 * cycle elimination, and temporal monotonicity enforcement.
 * Conforms to Invariants P4-S01, P6.1-01, INV-P12-08, and ADR-0014.
 */

#include <cstdint>
#include <string>
#include <vector>
#include <unordered_map>
#include <chrono>

namespace kargus::assess {

/**
 * @brief Represents a vertex in the distributed causal dependency graph.
 */
struct CausalNode {
    uint64_t node_id{0};
    std::string process_anchor_uuid;
    uint64_t event_timestamp_ns{0};
    uint32_t in_degree{0};
    std::vector<uint64_t> successor_node_ids;
    bool is_isolated{false};
};

/**
 * @brief Result status of causal graph validation and topological sorting.
 */
enum class GraphValidationResult {
    ACYCLIC_VALID,           ///< Graph is strictly acyclic; topological order generated.
    CYCLIC_GRAPH_REJECT,     ///< Dependency cycle detected; evaluation aborted.
    MONOTONICITY_VIOLATION   ///< Child event timestamp precedes parent timestamp.
};

/**
 * @brief Ultra-low latency Kahn's topological sort and cycle validator.
 */
class CausalGraphValidator {
public:
    /**
     * @brief Validates acyclicity and computes topological ordering in <= 50µs.
     * Preserves const immutability of the input graph.
     *
     * @param graph Input dependency graph mapping node_id to CausalNode.
     * @param topological_order_out Vector receiving the valid topological sequence.
     * @return GraphValidationResult outcome status.
     */
    static GraphValidationResult validate_and_sort(
        const std::unordered_map<uint64_t, CausalNode>& graph,
        std::vector<uint64_t>& topological_order_out
    ) {
        topological_order_out.clear();
        if (graph.empty()) {
            return GraphValidationResult::ACYCLIC_VALID;
        }

        // Compute min and max ID to evaluate index density
        uint64_t min_id = UINT64_MAX;
        uint64_t max_id = 0;
        bool has_zero_in_degree = false;
        for (const auto& [id, node] : graph) {
            if (id < min_id) min_id = id;
            if (id > max_id) max_id = id;
            has_zero_in_degree |= node.in_degree == 0;
        }

        // With no starting vertex, Kahn's traversal cannot process any node.
        // Preserve its existing cycle result without allocating work buffers or
        // rescanning the graph to construct an empty starting queue.
        if (!has_zero_in_degree) return GraphValidationResult::CYCLIC_GRAPH_REJECT;

        topological_order_out.reserve(graph.size());

        // Pre-allocate queue to avoid heap churn
        std::vector<uint64_t> zero_in_degree_queue;
        zero_in_degree_queue.reserve(graph.size());

        // The full uint64 ID range has 2^64 entries, not a zero-sized span.
        // Route it to sparse storage rather than indexing an empty vector.
        const uint64_t distance = max_id - min_id;
        const bool span_overflow = distance == UINT64_MAX;
        const uint64_t span = span_overflow ? 0 : distance + 1;
        const bool is_dense = !span_overflow && (span <= 4 * graph.size() + 1024);

        if (is_dense) {
            // High-performance dense vector path: single allocation, 0 heap node chasing
            std::vector<uint32_t> in_degrees(span, 0);

            for (const auto& [id, node] : graph) {
                in_degrees[id - min_id] = node.in_degree;
                if (node.in_degree == 0) {
                    zero_in_degree_queue.push_back(id);
                }
            }

            size_t processed_count = 0;
            size_t queue_head = 0;

            while (queue_head < zero_in_degree_queue.size()) {
                const uint64_t current_id = zero_in_degree_queue[queue_head++];
                topological_order_out.push_back(current_id);
                processed_count++;

                const auto it = graph.find(current_id);
                if (it == graph.end()) {
                    continue;
                }
                const auto& current_node = it->second;

                for (uint64_t successor_id : current_node.successor_node_ids) {
                    if (successor_id < min_id || successor_id > max_id) {
                        continue;
                    }
                    const auto succ_it = graph.find(successor_id);
                    if (succ_it == graph.end()) {
                        continue;
                    }
                    const auto& successor_node = succ_it->second;

                    // Temporal Monotonicity Invariant: Causally dependent events must not precede their cause
                    if (successor_node.event_timestamp_ns < current_node.event_timestamp_ns) {
                        topological_order_out.clear();
                        return GraphValidationResult::MONOTONICITY_VIOLATION;
                    }

                    const size_t idx = successor_id - min_id;
                    if (in_degrees[idx] > 0 && --in_degrees[idx] == 0) {
                        zero_in_degree_queue.push_back(successor_id);
                    }
                }
            }

            // Cycle Detection Invariant (INV-P4-S01)
            if (processed_count != graph.size()) {
                topological_order_out.clear();
                return GraphValidationResult::CYCLIC_GRAPH_REJECT;
            }

            return GraphValidationResult::ACYCLIC_VALID;
        } else {
            // Sparse ID fallback path
            std::unordered_map<uint64_t, uint32_t> in_degrees;
            in_degrees.reserve(graph.size());

            for (const auto& [id, node] : graph) {
                in_degrees[id] = node.in_degree;
                if (node.in_degree == 0) {
                    zero_in_degree_queue.push_back(id);
                }
            }

            size_t processed_count = 0;
            size_t queue_head = 0;

            while (queue_head < zero_in_degree_queue.size()) {
                const uint64_t current_id = zero_in_degree_queue[queue_head++];
                topological_order_out.push_back(current_id);
                processed_count++;

                const auto it = graph.find(current_id);
                if (it == graph.end()) {
                    continue;
                }
                const auto& current_node = it->second;

                for (uint64_t successor_id : current_node.successor_node_ids) {
                    const auto succ_it = graph.find(successor_id);
                    if (succ_it == graph.end()) {
                        continue;
                    }
                    const auto& successor_node = succ_it->second;

                    if (successor_node.event_timestamp_ns < current_node.event_timestamp_ns) {
                        topological_order_out.clear();
                        return GraphValidationResult::MONOTONICITY_VIOLATION;
                    }

                    auto deg_it = in_degrees.find(successor_id);
                    if (deg_it != in_degrees.end()) {
                        if (deg_it->second > 0 && --deg_it->second == 0) {
                            zero_in_degree_queue.push_back(successor_id);
                        }
                    }
                }
            }

            if (processed_count != graph.size()) {
                topological_order_out.clear();
                return GraphValidationResult::CYCLIC_GRAPH_REJECT;
            }

            return GraphValidationResult::ACYCLIC_VALID;
        }
    }
};

} // namespace kargus::assess
