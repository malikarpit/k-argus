#pragma once

#include "kargus/assess/evidence_graph.hpp"
#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>
#include <unordered_map>
#include <optional>

namespace kargus::assess {

/// Context Query Validity Flag (P6.8-04)
enum class ContextIntegrity : uint8_t {
    COMPLETE_UNPRUNED_CONTEXT   = 0,
    INCOMPLETE_PRUNED_CONTEXT   = 1,
    EXPIRED_HORIZON_CONTAMINATED = 2
};

/// Pruned Node Tombstone Record
struct AuditTombstone {
    std::string message_id;
    uint32_t slot_index{0};
    uint32_t evicted_generation{0};
    std::vector<uint8_t> payload_digest;
    uint64_t prune_timestamp_ns{0};
    std::string reason;
};

/// Sliding Query Window with Generational Arena Pruning
class BoundedQueryWindow {
public:
    explicit BoundedQueryWindow(
        IncrementalEvidenceGraph& graph,
        size_t max_window_nodes = 10'000,
        uint64_t max_retention_window_ns = 60'000'000'000ULL); // 60 seconds default

    /// Evaluates sliding window invariants and prunes expired/excess nodes.
    /// Also executes graph.compact_edges() to reclaim orphaned edge slots (FM-07-02).
    /// Returns number of nodes pruned.
    size_t evict_expired(uint64_t current_time_ns);

    /// Checks context integrity for an analytical query scope.
    [[nodiscard]] ContextIntegrity evaluate_integrity(
        const std::vector<NodeHandle>& query_nodes,
        uint64_t current_time_ns) const;

    /// Queries the tombstone audit registry for pruned items by message ID.
    [[nodiscard]] std::optional<AuditTombstone> lookup_tombstone(const std::string& message_id) const;

    /// Tombstone lookup by NodeHandle. Validates slot_index and evicted_generation.
    [[nodiscard]] std::optional<AuditTombstone> lookup_tombstone_by_handle(NodeHandle handle) const;

    /// Number of active tombstones in the ring buffer.
    [[nodiscard]] size_t tombstone_count() const noexcept { return tombstone_size_; }

    /// Reference to the underlying evidence graph.
    [[nodiscard]] IncrementalEvidenceGraph& graph() noexcept { return graph_; }
    [[nodiscard]] const IncrementalEvidenceGraph& graph() const noexcept { return graph_; }

    /// Maximum retention window in nanoseconds.
    [[nodiscard]] uint64_t max_retention_window_ns() const noexcept { return max_retention_window_ns_; }

    /// Maximum active nodes in sliding window.
    [[nodiscard]] size_t max_window_nodes() const noexcept { return max_window_nodes_; }

private:
    IncrementalEvidenceGraph& graph_;
    size_t max_window_nodes_;
    uint64_t max_retention_window_ns_;

    // Ring buffer of audit tombstones (capped at 1,024 entries)
    static constexpr size_t TOMBSTONE_CAPACITY = 1024;
    std::vector<AuditTombstone> tombstones_;
    size_t tombstone_head_{0};
    size_t tombstone_size_{0};
    std::unordered_map<std::string, size_t> message_id_to_tombstone_;

    void record_tombstone(
        const std::string& message_id,
        uint32_t slot_index,
        uint32_t evicted_generation,
        const std::string& claim_value,
        uint64_t prune_timestamp_ns,
        const std::string& reason);
};

} // namespace kargus::assess
