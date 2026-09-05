#include "kargus/assess/evidence_graph.hpp"

namespace kargus::assess {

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
    double confidence) {
    if (message_id_to_handle_.find(message_id) != message_id_to_handle_.end()) {
        return std::nullopt; // Duplicate message ID rejected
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
    slot_data.head_outgoing_edge = UINT32_MAX;
    slot_data.head_incoming_edge = UINT32_MAX;
    slot_data.outgoing_edge_count = 0;
    slot_data.incoming_edge_count = 0;

    message_id_to_handle_[message_id] = handle;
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
    message_id_to_handle_.erase(slot.message_id); // Clean up lookup map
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

void IncrementalEvidenceGraph::clear() noexcept {
    nodes_.clear();
    edges_.clear();
    free_slots_.clear();
    message_id_to_handle_.clear();
    active_nodes_ = 0;
}

} // namespace kargus::assess
