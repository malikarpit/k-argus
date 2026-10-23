#pragma once

#include <cstdint>
#include <cstddef>
#include <array>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <optional>
#include <algorithm>
#include <span>

namespace kargus::assess {

/// Strongly-typed 64-bit Generational Arena Handle (P6.8-01, ADR-0014)
struct NodeHandle {
    uint32_t slot_index{0};
    uint32_t generation{0};

    constexpr bool operator==(const NodeHandle& other) const noexcept = default;
    constexpr bool operator!=(const NodeHandle& other) const noexcept = default;
};

/// 5 Invariant-Governed Evidence Graph Edge Relations (P6.8-03)
enum class EdgeRelation : uint8_t {
    SUPPORTS        = 0,
    CONTRADICTS     = 1,
    DUPLICATES      = 2,
    DERIVES_FROM    = 3,
    CAUSAL_TEMPORAL = 4
};

/// 5-Tuple Process Anchor (ADR-0017)
struct ProcessAnchor {
    std::array<uint8_t, 16> host_boot_uuid{};
    std::array<uint8_t, 16> cgroup_uuid{};
    uint64_t pidfd_birth_nsec{0};
    uint32_t host_pid{0};
    uint64_t mnt_ns_id{0};

    bool operator==(const ProcessAnchor& other) const noexcept = default;
};

/// 5-Point Temporal Coordinate (Section 0.3)
struct TemporalCoordinate {
    uint64_t t_e{0};                 // Syscall entry (event_time_ns)
    uint64_t t_o{0};                 // Kernel observation (observe_time_ns)
    uint64_t t_r{0};                 // Ingress broker receive (receive_time_ns)
    uint64_t t_p{0};                 // Processing completion (process_time_ns)
    uint64_t t_v{0};                 // Validity expiration (validity_time_ns)
    uint32_t clock_dispersion_ns{0}; // Epsilon clock dispersion bound
};

/// Pre-allocated Evidence Node Slot in Flat Arena
struct EvidenceNodeSlot {
    NodeHandle handle;
    std::string message_id; // RFC 4122 UUIDv4
    ProcessAnchor process_anchor;
    TemporalCoordinate temporal;
    std::string issuer_node_id;
    std::string claim_type;
    std::string claim_value;
    double confidence{1.0};
    bool is_tombstone{false};

    // Attribution & Origin Tracking (C07-B01, ADR-0018, ADR-0019)
    std::string target_entity_id;
    std::string causal_root_id;
    std::string source_origin_id;     // Original signing sensor/key (prevents counting forwarded copies)
    std::string forwarded_by_node_id; // Intermediary peer forwarder (if forwarded)
    std::vector<uint8_t> payload_digest; // 32-byte BLAKE3 payload hash
    bool is_peer{false};

    // Forward-Star index pointers into contiguous EdgeEntry arena
    uint32_t head_outgoing_edge{UINT32_MAX};
    uint32_t head_incoming_edge{UINT32_MAX};
    uint32_t outgoing_edge_count{0};
    uint32_t incoming_edge_count{0};
};

/// Compact Edge Entry in Contiguous Arena with Bidirectional Chaining
struct EdgeEntry {
    NodeHandle source;
    NodeHandle target;
    EdgeRelation relation{EdgeRelation::SUPPORTS};
    double confidence{1.0};
    uint64_t established_timestamp_ns{0};
    uint32_t next_edge_idx{UINT32_MAX};     // Forward-Star link for outgoing edges
    uint32_t next_rev_edge_idx{UINT32_MAX}; // Reverse link for incoming edges
};

/// High-Performance Forward-Star Evidence Graph with Dynamic Streaming & Compaction
class IncrementalEvidenceGraph {
public:
    explicit IncrementalEvidenceGraph(size_t max_nodes = 10'000, size_t max_edges = 50'000);

    /// Appends a new evidence observation in O(1).
    /// Rejects duplicate message IDs.
    std::optional<NodeHandle> add_node(
        const std::string& message_id,
        const ProcessAnchor& anchor,
        const TemporalCoordinate& temporal,
        const std::string& issuer_node_id,
        const std::string& claim_type,
        const std::string& claim_value,
        double confidence = 1.0,
        const std::string& target_entity_id = "",
        const std::string& causal_root_id = "",
        const std::string& source_origin_id = "",
        const std::string& forwarded_by_node_id = "",
        const std::vector<uint8_t>& payload_digest = {},
        bool is_peer = false);

    /// Connects two nodes with an explicit typed relationship in O(1).
    /// Updates both forward and reverse index links in the contiguous edge arena.
    /// Rejects inverted physical causality if relation is CAUSAL_TEMPORAL (INV-E03, FM-07-05).
    bool add_edge(NodeHandle source, NodeHandle target, EdgeRelation relation, double confidence = 1.0);

    /// Retrieves a node slot by generational handle. Returns nullptr if expired/tombstoned.
    [[nodiscard]] const EvidenceNodeSlot* get_node(NodeHandle handle) const;

    /// Mutable node slot access (internal/engine use).
    [[nodiscard]] EvidenceNodeSlot* get_node_mut(NodeHandle handle);

    /// Iterates outgoing edges via Forward-Star links, filtering out tombstoned/expired endpoints.
    template <typename Callback>
    void for_each_outgoing_edge(NodeHandle handle, Callback&& cb) const {
        const auto* node = get_node(handle);
        if (!node || node->is_tombstone) return;
        uint32_t curr = node->head_outgoing_edge;
        while (curr != UINT32_MAX && curr < edges_.size()) {
            const auto& edge = edges_[curr];
            const auto* tgt = get_node(edge.target);
            if (tgt && !tgt->is_tombstone) {
                cb(edge);
            }
            curr = edge.next_edge_idx;
        }
    }

    /// Iterates incoming (reverse) edges via reverse links, filtering out tombstoned/expired endpoints.
    template <typename Callback>
    void for_each_incoming_edge(NodeHandle handle, Callback&& cb) const {
        const auto* node = get_node(handle);
        if (!node || node->is_tombstone) return;
        uint32_t curr = node->head_incoming_edge;
        while (curr != UINT32_MAX && curr < edges_.size()) {
            const auto& edge = edges_[curr];
            const auto* src = get_node(edge.source);
            if (src && !src->is_tombstone) {
                cb(edge);
            }
            curr = edge.next_rev_edge_idx;
        }
    }

    /// Reclaims orphaned edge arena slots and compacts active edges during epoch eviction (FM-07-02).
    size_t compact_edges();

    /// Marks a node as tombstoned, increments generation, and decrements active count.
    bool tombstone_node(NodeHandle handle);

    /// Looks up handle by RFC 4122 UUIDv4 message identifier.
    [[nodiscard]] std::optional<NodeHandle> lookup_by_message_id(const std::string& message_id) const;

    /// Looks up active handle by BLAKE3 payload digest (O(1)).
    [[nodiscard]] std::optional<NodeHandle> lookup_by_payload_digest(const std::vector<uint8_t>& digest) const;

    /// Follows incoming DERIVES_FROM edges upward to locate root derivation node.
    [[nodiscard]] NodeHandle get_derivation_root(NodeHandle handle) const;

    /// Returns deduplicated valid active support set for entity and hypothesis.
    /// Multiple copies or forwarded frames from identical source_origin_id count only ONCE.
    [[nodiscard]] std::vector<NodeHandle> get_valid_support_set(
        const std::string& target_entity_id,
        const std::string& hypothesis_claim,
        uint64_t current_time_ns) const;

    /// Returns retained conflict pairs (node_a, node_b) where contradictory claims exist.
    [[nodiscard]] std::vector<std::pair<NodeHandle, NodeHandle>> get_retained_conflicts(
        const std::string& target_entity_id = "") const;

    /// Total active (non-tombstoned) nodes in the graph.
    [[nodiscard]] size_t active_node_count() const noexcept { return active_nodes_; }

    /// Total slots allocated in the graph arena.
    [[nodiscard]] size_t total_node_count() const noexcept { return nodes_.size(); }

    /// Total edges in the graph arena.
    [[nodiscard]] size_t edge_count() const noexcept { return edges_.size(); }

    /// Read-only access to edge entry by arena index.
    [[nodiscard]] const EdgeEntry* get_edge(uint32_t edge_idx) const noexcept {
        if (edge_idx < edges_.size()) return &edges_[edge_idx];
        return nullptr;
    }

    /// Efficient iteration over active nodes without generation guessing
    template <typename Callback>
    void for_each_active_node(Callback&& cb) const {
        for (const auto& slot : nodes_) {
            if (!slot.is_tombstone) {
                cb(slot);
            }
        }
    }

    /// O(1) active handle retrieval by slot index
    [[nodiscard]] std::optional<NodeHandle> get_active_handle(uint32_t slot_idx) const noexcept {
        if (slot_idx < nodes_.size() && !nodes_[slot_idx].is_tombstone) {
            return nodes_[slot_idx].handle;
        }
        return std::nullopt;
    }

    /// Clears the graph arena completely.
    void clear() noexcept;

private:
    size_t max_nodes_;
    size_t max_edges_;
    size_t active_nodes_{0};

    std::vector<EvidenceNodeSlot> nodes_;
    std::vector<EdgeEntry> edges_;
    std::vector<uint32_t> free_slots_; // Free-list for generational slot recycling (P6.9, FM-07-02)
    std::unordered_map<std::string, NodeHandle> message_id_to_handle_;
    std::unordered_map<std::string, NodeHandle> digest_to_handle_;
    std::unordered_set<std::string> tombstoned_message_ids_;
    std::unordered_set<std::string> tombstoned_digests_;
};

} // namespace kargus::assess
