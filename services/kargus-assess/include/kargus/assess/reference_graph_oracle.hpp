// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#pragma once

#include "kargus/assess/evidence_graph.hpp"
#include "kargus/assess/query_window.hpp"
#include "kargus/assess/crdt.hpp"
#include <cstdint>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace kargus::assess {

/**
 * Admissible Evidence Record for bounded graph views (C07-B01).
 * Encapsulates full attribution: origin source, optional forwarder,
 * derivation root, process anchor, and BLAKE3 payload digest.
 */
struct AdmissibleEvidenceRecord {
    std::string message_id;
    std::string target_entity_id;
    std::string causal_root_id;
    std::string issuer_node_id;       // Ingress peer or local issuer identity
    std::string source_origin_id;     // Original signing sensor/key
    std::string forwarded_by_node_id; // Peer forwarder (if forwarded)
    std::string claim_type;
    std::string claim_value;
    double confidence{1.0};
    TemporalCoordinate temporal;
    ProcessAnchor process_anchor;
    std::vector<uint8_t> payload_digest;
    bool is_peer{false};
};

/**
 * Expected outcome from independent reference calculation.
 */
struct OracleExpectedOutcome {
    std::vector<std::string> valid_supporting_message_ids;
    size_t unique_independent_sources{0};
    std::vector<std::pair<std::string, std::string>> retained_conflict_pairs;
    bool has_shield_veto{false};
};

/**
 * Simple Reference Graph Oracle (C07-B01, ADR-0018, ADR-0019, ADR-0021).
 * Proves that:
 * 1. Permutations, duplicates, and reordering yield the exact same valid support set
 *    and retained conflicts.
 * 2. Forwarded copies are not counted as distinct sources (no support inflation).
 * 3. Contradictions are preserved without Last-Write-Wins (LWW) overwriting.
 * 4. Eviction does not erase dependencies or revive expired evidence.
 */
class ReferenceGraphOracle {
public:
    ReferenceGraphOracle() = default;

    /// Evaluates a collection of evidence records independently from graph arrival order.
    /// Deduplicates duplicate deliveries and multiple forwarded copies of the same source_origin_id.
    /// Preserves contradiction pairs without Last-Write-Wins overwriting.
    [[nodiscard]] static OracleExpectedOutcome compute_expected(
        const std::vector<AdmissibleEvidenceRecord>& records,
        const std::string& target_entity_id,
        const std::string& hypothesis_claim,
        uint64_t current_time_ns);

    /// Feeds records into an IncrementalEvidenceGraph & BoundedQueryWindow
    /// maintaining exact derivation roots, duplicate edges, contradiction edges,
    /// and state registers without LWW.
    static void feed_graph(
        IncrementalEvidenceGraph& graph,
        BoundedQueryWindow& window,
        std::unordered_map<std::string, EpistemicMultiValueRegister>& registers,
        const std::vector<AdmissibleEvidenceRecord>& records);

    /// Verifies that feeding records under any permutation yields the exact same
    /// valid support set, the same unique source count, and the same retained conflicts.
    [[nodiscard]] static bool verify_permutation_invariance(
        const std::vector<AdmissibleEvidenceRecord>& records,
        const std::string& target_entity_id,
        const std::string& hypothesis_claim,
        uint64_t current_time_ns);

    /// Verifies that duplicates and forwarded copies do NOT inflate unique source count.
    [[nodiscard]] static bool verify_forwarding_deduplication(
        const std::vector<AdmissibleEvidenceRecord>& base_records,
        const std::vector<AdmissibleEvidenceRecord>& forwarded_or_duplicate_records,
        const std::string& target_entity_id,
        const std::string& hypothesis_claim,
        uint64_t current_time_ns);

    /// Verifies that eviction does not erase dependencies or revive expired evidence.
    [[nodiscard]] static bool verify_eviction_and_dependency_preservation(
        IncrementalEvidenceGraph& graph,
        BoundedQueryWindow& window,
        uint64_t advance_time_ns,
        const std::string& downstream_message_id,
        const std::string& expected_root_id);
};

} // namespace kargus::assess
