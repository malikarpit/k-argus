#include "kargus/assess/query_window.hpp"
#include "blake3.h"
#include <algorithm>

namespace kargus::assess {

BoundedQueryWindow::BoundedQueryWindow(
    IncrementalEvidenceGraph& graph,
    size_t max_window_nodes,
    uint64_t max_retention_window_ns)
    : graph_(graph),
      max_window_nodes_(max_window_nodes),
      max_retention_window_ns_(max_retention_window_ns),
      tombstones_(TOMBSTONE_CAPACITY) {}

void BoundedQueryWindow::record_tombstone(
    const std::string& message_id,
    uint32_t slot_index,
    uint32_t evicted_generation,
    const std::string& claim_value,
    uint64_t prune_timestamp_ns,
    const std::string& reason) {
    if (tombstone_size_ == TOMBSTONE_CAPACITY) {
        const auto& old_tombstone = tombstones_[tombstone_head_];
        if (!old_tombstone.message_id.empty()) {
            message_id_to_tombstone_.erase(old_tombstone.message_id);
        }
    }

    AuditTombstone tombstone;
    tombstone.message_id = message_id;
    tombstone.slot_index = slot_index;
    tombstone.evicted_generation = evicted_generation;
    tombstone.prune_timestamp_ns = prune_timestamp_ns;
    tombstone.reason = reason;

    // Cryptographic 32-byte BLAKE3 digest replaces XOR simulation (ADR-0005)
    tombstone.payload_digest.resize(BLAKE3_OUT_LEN, 0);
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher, claim_value.data(), claim_value.size());
    blake3_hasher_finalize(&hasher, tombstone.payload_digest.data(), BLAKE3_OUT_LEN);

    tombstones_[tombstone_head_] = std::move(tombstone);
    message_id_to_tombstone_[message_id] = tombstone_head_;

    tombstone_head_ = (tombstone_head_ + 1) % TOMBSTONE_CAPACITY;
    if (tombstone_size_ < TOMBSTONE_CAPACITY) {
        tombstone_size_++;
    }
}

size_t BoundedQueryWindow::evict_expired(uint64_t current_time_ns) {
    size_t pruned_count = 0;
    std::vector<NodeHandle> to_prune;

    const size_t total_slots = graph_.total_node_count();

    // Pass 1: Prune time-expired nodes
    for (uint32_t i = 0; i < total_slots; ++i) {
        auto h_opt = graph_.get_active_handle(i);
        if (!h_opt) continue;
        NodeHandle h = *h_opt;
        const auto* slot = graph_.get_node(h);
        if (!slot || slot->is_tombstone) continue;

        bool is_expired = false;
        std::string reason;

        if (slot->temporal.t_v > 0 && current_time_ns > slot->temporal.t_v) {
            is_expired = true;
            reason = "VALIDITY_HORIZON_EXPIRED";
        } else if (current_time_ns > slot->temporal.t_o &&
                   (current_time_ns - slot->temporal.t_o > max_retention_window_ns_)) {
            is_expired = true;
            reason = "RETENTION_WINDOW_EXPIRED";
        }

        if (is_expired) {
            record_tombstone(
                slot->message_id,
                slot->handle.slot_index,
                slot->handle.generation,
                slot->claim_value,
                current_time_ns,
                reason);
            to_prune.push_back(h);
        }
    }

    for (const auto& h : to_prune) {
        if (graph_.tombstone_node(h)) {
            pruned_count++;
        }
    }
    to_prune.clear();

    // Pass 2: Capacity enforcement (Drop oldest non-critical nodes if active > max_window_nodes_)
    if (graph_.active_node_count() > max_window_nodes_) {
        const size_t excess = graph_.active_node_count() - max_window_nodes_;
        struct CandidateNode {
            NodeHandle handle;
            uint64_t timestamp{0};
        };
        std::vector<CandidateNode> active_candidates;
        for (uint32_t i = 0; i < total_slots; ++i) {
            auto h_opt = graph_.get_active_handle(i);
            if (!h_opt) continue;
            const auto* slot = graph_.get_node(*h_opt);
            if (slot && !slot->is_tombstone) {
                active_candidates.push_back({*h_opt, slot->temporal.t_o});
            }
        }
        std::stable_sort(active_candidates.begin(), active_candidates.end(),
            [](const CandidateNode& a, const CandidateNode& b) {
                return a.timestamp < b.timestamp;
            });

        for (size_t i = 0; i < excess && i < active_candidates.size(); ++i) {
            NodeHandle h = active_candidates[i].handle;
            const auto* slot = graph_.get_node(h);
            if (slot && !slot->is_tombstone) {
                record_tombstone(
                    slot->message_id,
                    slot->handle.slot_index,
                    slot->handle.generation,
                    slot->claim_value,
                    current_time_ns,
                    "CAPACITY_LIMIT_EXCEEDED");
                to_prune.push_back(h);
            }
        }
        for (const auto& h : to_prune) {
            if (graph_.tombstone_node(h)) {
                pruned_count++;
            }
        }
    }


    // Edge reclamation upon eviction (FM-07-02)
    if (pruned_count > 0) {
        graph_.compact_edges();
    }

    return pruned_count;
}

ContextIntegrity BoundedQueryWindow::evaluate_integrity(
    const std::vector<NodeHandle>& query_nodes,
    uint64_t current_time_ns) const {
    for (const auto& h : query_nodes) {
        const auto* slot = graph_.get_node(h);
        if (!slot || slot->is_tombstone) {
            return ContextIntegrity::INCOMPLETE_PRUNED_CONTEXT;
        }

        if (slot->temporal.t_v > 0 && current_time_ns > slot->temporal.t_v) {
            return ContextIntegrity::EXPIRED_HORIZON_CONTAMINATED;
        }

        if (current_time_ns > slot->temporal.t_o &&
            (current_time_ns - slot->temporal.t_o > max_retention_window_ns_)) {
            return ContextIntegrity::EXPIRED_HORIZON_CONTAMINATED;
        }
    }

    return ContextIntegrity::COMPLETE_UNPRUNED_CONTEXT;
}

std::optional<AuditTombstone> BoundedQueryWindow::lookup_tombstone(const std::string& message_id) const {
    auto it = message_id_to_tombstone_.find(message_id);
    if (it == message_id_to_tombstone_.end()) {
        return std::nullopt;
    }
    const auto& tomb = tombstones_[it->second];
    if (tomb.message_id != message_id) {
        return std::nullopt;
    }
    return tomb;
}

std::optional<AuditTombstone> BoundedQueryWindow::lookup_tombstone_by_handle(NodeHandle handle) const {
    for (size_t i = 0; i < tombstone_size_; ++i) {
        const auto& t = tombstones_[i];
        if (t.slot_index == handle.slot_index && t.evicted_generation == handle.generation) {
            return t;
        }
    }
    return std::nullopt;
}

} // namespace kargus::assess
