#include "kargus/assess/evidence_graph.hpp"
#include <unordered_set>
#include <utility>

namespace kargus::assess {

namespace {
std::string digest_to_hex_str(const std::vector<uint8_t>& digest) {
    if (digest.empty()) return "";
    static constexpr char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(digest.size() * 2);
    for (uint8_t b : digest) {
        out.push_back(hex[(b >> 4) & 0x0F]);
        out.push_back(hex[b & 0x0F]);
    }
    return out;
}
} // namespace

IncrementalEvidenceGraph::IncrementalEvidenceGraph(size_t max_nodes, size_t max_edges)
    : max_nodes_(max_nodes), max_edges_(max_edges), active_nodes_(0) {
    nodes_.reserve(max_nodes_);
    edges_.reserve(max_edges_);
}

std::optional<NodeHandle> IncrementalEvidenceGraph::add_node(
    const std::string& message_id,
    const ProcessAnchor& anchor,
    const TemporalCoordinate& temporal,
    const std::string& issuer_node_id,
    const std::string& claim_type,
    const std::string& claim_value,
    double confidence,
    const std::string& target_entity_id,
    const std::string& causal_root_id,
    const std::string& source_origin_id,
    const std::string& forwarded_by_node_id,
    const std::vector<uint8_t>& payload_digest,
    bool is_peer) {
    if (message_id_to_handle_.find(message_id) != message_id_to_handle_.end() ||
        tombstoned_message_ids_.find(message_id) != tombstoned_message_ids_.end()) {
        return std::nullopt; // Duplicate or tombstoned/expired message ID rejected
    }

    uint32_t slot = 0;
    uint32_t gen = 1;

    if (!free_slots_.empty()) {
        slot = free_slots_.back();
        free_slots_.pop_back();
        gen = nodes_[slot].handle.generation; // Already incremented by tombstone_node
    } else {
        if (nodes_.size() >= max_nodes_) {
            return std::nullopt; // Arena capacity reached and no reclaimed slots available
        }
        slot = static_cast<uint32_t>(nodes_.size());
        gen = 1;
        nodes_.push_back(EvidenceNodeSlot{});
    }

    NodeHandle handle{slot, gen};

    EvidenceNodeSlot& slot_data = nodes_[slot];
    slot_data.handle = handle;
    slot_data.message_id = message_id;
    slot_data.process_anchor = anchor;
    slot_data.temporal = temporal;
    slot_data.issuer_node_id = issuer_node_id;
    slot_data.claim_type = claim_type;
    slot_data.claim_value = claim_value;
    slot_data.confidence = confidence;
    slot_data.is_tombstone = false;

    // Attribution & Origin Tracking
    slot_data.target_entity_id = target_entity_id.empty() ? claim_value : target_entity_id;
    slot_data.causal_root_id = causal_root_id.empty() ? message_id : causal_root_id;
    slot_data.source_origin_id = source_origin_id.empty() ? issuer_node_id : source_origin_id;
    slot_data.forwarded_by_node_id = forwarded_by_node_id;
    slot_data.payload_digest = payload_digest;
    slot_data.is_peer = is_peer;

    slot_data.head_outgoing_edge = UINT32_MAX;
    slot_data.head_incoming_edge = UINT32_MAX;
    slot_data.outgoing_edge_count = 0;
    slot_data.incoming_edge_count = 0;

    message_id_to_handle_[message_id] = handle;
    if (!payload_digest.empty()) {
        digest_to_handle_.try_emplace(digest_to_hex_str(payload_digest), handle);
    }
    active_nodes_++;

    return handle;
}

bool IncrementalEvidenceGraph::add_edge(
    NodeHandle source,
    NodeHandle target,
    EdgeRelation relation,
    double confidence) {
    if (edges_.size() >= max_edges_) {
        return false;
    }

    const auto* src = get_node(source);
    const auto* tgt = get_node(target);
    if (!src || src->is_tombstone || !tgt || tgt->is_tombstone) {
        return false;
    }

    // Duplicate edge prevention
    uint32_t curr = src->head_outgoing_edge;
    while (curr != UINT32_MAX && curr < edges_.size()) {
        const auto& e = edges_[curr];
        if (e.target == target && e.relation == relation) {
            return false; // Duplicate edge rejected
        }
        curr = e.next_edge_idx;
    }

    // Relativistic causality non-inversion check (INV-E03, FM-07-05)
    if (relation == EdgeRelation::CAUSAL_TEMPORAL) {
        const uint64_t te_src = src->temporal.t_e;
        const uint64_t te_tgt = tgt->temporal.t_e;
        const uint64_t dispersion_budget = static_cast<uint64_t>(src->temporal.clock_dispersion_ns) +
                                           static_cast<uint64_t>(tgt->temporal.clock_dispersion_ns);
        if (te_src > te_tgt && (te_src - te_tgt) > dispersion_budget) {
            return false; // Inverted relativistic causality rejected
        }
    }

    const uint32_t edge_idx = static_cast<uint32_t>(edges_.size());
    auto* mut_src = &nodes_[source.slot_index];
    auto* mut_tgt = &nodes_[target.slot_index];

    EdgeEntry entry;
    entry.source = source;
    entry.target = target;
    entry.relation = relation;
    entry.confidence = confidence;
    entry.established_timestamp_ns = src->temporal.t_r;
    entry.next_edge_idx = mut_src->head_outgoing_edge;
    entry.next_rev_edge_idx = mut_tgt->head_incoming_edge;

    edges_.push_back(entry);

    mut_src->head_outgoing_edge = edge_idx;
    mut_src->outgoing_edge_count++;
    mut_tgt->head_incoming_edge = edge_idx;
    mut_tgt->incoming_edge_count++;

    return true;
}

const EvidenceNodeSlot* IncrementalEvidenceGraph::get_node(NodeHandle handle) const {
    if (handle.slot_index >= nodes_.size()) {
        return nullptr;
    }
    const auto& slot = nodes_[handle.slot_index];
    if (slot.handle.generation != handle.generation || slot.is_tombstone) {
        return nullptr;
    }
    return &slot;
}

EvidenceNodeSlot* IncrementalEvidenceGraph::get_node_mut(NodeHandle handle) {
    if (handle.slot_index >= nodes_.size()) {
        return nullptr;
    }
    auto& slot = nodes_[handle.slot_index];
    if (slot.handle.generation != handle.generation || slot.is_tombstone) {
        return nullptr;
    }
    return &slot;
}

bool IncrementalEvidenceGraph::tombstone_node(NodeHandle handle) {
    if (handle.slot_index >= nodes_.size()) {
        return false;
    }
    auto& slot = nodes_[handle.slot_index];
    if (slot.handle.generation != handle.generation || slot.is_tombstone) {
        return false;
    }

    slot.is_tombstone = true;
    slot.handle.generation++; // Invalidate existing NodeHandles
    constexpr size_t MAX_TOMBSTONES = 4096;
    if (tombstoned_message_ids_.size() >= MAX_TOMBSTONES) {
        tombstoned_message_ids_.erase(tombstoned_message_ids_.begin());
    }
    tombstoned_message_ids_.insert(slot.message_id); // Prevent re-addition/resurrection of tombstoned evidence
    message_id_to_handle_.erase(slot.message_id); // Clean up lookup map
    if (!slot.payload_digest.empty()) {
        const std::string d_hex = digest_to_hex_str(slot.payload_digest);
        if (tombstoned_digests_.size() >= MAX_TOMBSTONES) {
            tombstoned_digests_.erase(tombstoned_digests_.begin());
        }
        tombstoned_digests_.insert(d_hex);
        digest_to_handle_.erase(d_hex);
    }
    free_slots_.push_back(handle.slot_index); // Reclaim slot for future insertions (FM-07-02)

    if (active_nodes_ > 0) {
        active_nodes_--;
    }
    return true;
}

size_t IncrementalEvidenceGraph::compact_edges() {
    std::vector<EdgeEntry> preserved_edges;
    preserved_edges.reserve(edges_.size());

    for (const auto& edge : edges_) {
        const auto* src = get_node(edge.source);
        const auto* tgt = get_node(edge.target);
        if (src && !src->is_tombstone && tgt && !tgt->is_tombstone) {
            preserved_edges.push_back(edge);
        }
    }

    if (preserved_edges.size() == edges_.size()) {
        return 0; // No dead edges to reclaim
    }

    const size_t reclaimed = edges_.size() - preserved_edges.size();

    // Reset Forward-Star pointers on all active slots
    for (auto& slot : nodes_) {
        slot.head_outgoing_edge = UINT32_MAX;
        slot.head_incoming_edge = UINT32_MAX;
        slot.outgoing_edge_count = 0;
        slot.incoming_edge_count = 0;
    }

    edges_.clear();
    edges_.reserve(max_edges_);

    // Rebuild Forward-Star links with compacted indices
    for (auto& edge : preserved_edges) {
        const uint32_t edge_idx = static_cast<uint32_t>(edges_.size());
        auto* src = &nodes_[edge.source.slot_index];
        auto* tgt = &nodes_[edge.target.slot_index];

        edge.next_edge_idx = src->head_outgoing_edge;
        edge.next_rev_edge_idx = tgt->head_incoming_edge;

        edges_.push_back(edge);

        src->head_outgoing_edge = edge_idx;
        src->outgoing_edge_count++;
        tgt->head_incoming_edge = edge_idx;
        tgt->incoming_edge_count++;
    }

    return reclaimed;
}

std::optional<NodeHandle> IncrementalEvidenceGraph::lookup_by_message_id(const std::string& message_id) const {
    auto it = message_id_to_handle_.find(message_id);
    if (it == message_id_to_handle_.end()) {
        return std::nullopt;
    }
    const auto* node = get_node(it->second);
    if (!node || node->is_tombstone) {
        return std::nullopt;
    }
    return it->second;
}

std::optional<NodeHandle> IncrementalEvidenceGraph::lookup_by_payload_digest(const std::vector<uint8_t>& digest) const {
    if (digest.empty()) return std::nullopt;
    std::string key = digest_to_hex_str(digest);
    auto it = digest_to_handle_.find(key);
    if (it == digest_to_handle_.end()) {
        return std::nullopt;
    }
    const auto* node = get_node(it->second);
    if (!node || node->is_tombstone) {
        return std::nullopt;
    }
    return it->second;
}

NodeHandle IncrementalEvidenceGraph::get_derivation_root(NodeHandle handle) const {
    const auto* start = get_node(handle);
    if (!start) return handle;
    NodeHandle curr = handle;
    size_t depth = 0;
    while (depth < 64) {
        NodeHandle next_parent = curr;
        bool found = false;
        for_each_incoming_edge(curr, [&](const EdgeEntry& edge) {
            if (!found && edge.relation == EdgeRelation::DERIVES_FROM) {
                next_parent = edge.source;
                found = true;
            }
        });
        if (!found || next_parent == curr) break;
        const auto* parent_slot = get_node(next_parent);
        if (!parent_slot || parent_slot->is_tombstone) break;
        curr = next_parent;
        depth++;
    }
    return curr;
}

std::vector<NodeHandle> IncrementalEvidenceGraph::get_valid_support_set(
    const std::string& target_entity_id,
    const std::string& hypothesis_claim,
    uint64_t current_time_ns) const {
    std::vector<NodeHandle> result;
    std::unordered_set<std::string> seen_sources;

    for (const auto& slot : nodes_) {
        if (slot.is_tombstone) continue;
        if (slot.temporal.t_v > 0 && current_time_ns > slot.temporal.t_v) continue;
        if (slot.target_entity_id != target_entity_id || slot.claim_value != hypothesis_claim) continue;

        // Origin source deduplication: multiple copies from same source_origin_id only count once (ADR-0018 / C07-B01)
        const std::string& origin = !slot.source_origin_id.empty() ? slot.source_origin_id : slot.issuer_node_id;
        if (seen_sources.insert(origin).second) {
            result.push_back(slot.handle);
        }
    }
    return result;
}

std::vector<std::pair<NodeHandle, NodeHandle>> IncrementalEvidenceGraph::get_retained_conflicts(
    const std::string& target_entity_id) const {
    std::vector<std::pair<NodeHandle, NodeHandle>> conflicts;
    std::unordered_set<std::string> seen_pairs;

    for (const auto& edge : edges_) {
        if (edge.relation != EdgeRelation::CONTRADICTS) continue;
        const auto* src = get_node(edge.source);
        const auto* tgt = get_node(edge.target);
        if (!src || src->is_tombstone || !tgt || tgt->is_tombstone) continue;

        if (!target_entity_id.empty() &&
            src->target_entity_id != target_entity_id &&
            tgt->target_entity_id != target_entity_id) {
            continue;
        }

        // Canonical pair ordering by slot index to avoid duplicate pairs
        NodeHandle first = edge.source;
        NodeHandle second = edge.target;
        if (first.slot_index > second.slot_index ||
            (first.slot_index == second.slot_index && first.generation > second.generation)) {
            std::swap(first, second);
        }
        std::string pair_key = std::to_string(first.slot_index) + ":" + std::to_string(first.generation) +
                               "->" + std::to_string(second.slot_index) + ":" + std::to_string(second.generation);
        if (seen_pairs.insert(pair_key).second) {
            conflicts.emplace_back(first, second);
        }
    }
    return conflicts;
}

void IncrementalEvidenceGraph::clear() noexcept {
    nodes_.clear();
    edges_.clear();
    free_slots_.clear();
    message_id_to_handle_.clear();
    digest_to_handle_.clear();
    tombstoned_message_ids_.clear();
    tombstoned_digests_.clear();
    active_nodes_ = 0;
}

} // namespace kargus::assess
