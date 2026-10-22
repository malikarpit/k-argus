#include "kargus/assess/dag_engine.hpp"
#include <unordered_set>
#include <algorithm>
#include <ctime>
#include <thread>
#include <mutex>

namespace kargus::assess {

bool CausalDagEngine::add_node(const DagNode& node) {
    if (nodes_.find(node.id) != nodes_.end()) {
        return false;
    }

    // Emergency bounded capacity check (Fork-bomb / DoS defense):
    if (nodes_.size() >= MAX_NODE_CAPACITY) {
        uint64_t now_estimate = node.birth_boottime_ns;
        if (now_estimate == 0) {
            struct timespec ts;
            #if defined(CLOCK_BOOTTIME)
            if (::clock_gettime(CLOCK_BOOTTIME, &ts) == 0) {
                now_estimate = static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
            }
            #elif defined(CLOCK_MONOTONIC)
            if (::clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
                now_estimate = static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
            }
            #endif
        }
        prune_expired_nodes(now_estimate, RETENTION_WINDOW_NS);
        if (nodes_.size() >= MAX_NODE_CAPACITY) {
            return false; // Hard capacity ceiling reached, reject to protect memory SLA
        }
    }

    nodes_[node.id] = node;
    in_degree_[node.id] = 0;
    adj_[node.id] = {};
    rev_adj_[node.id] = {};
    return true;
}

bool CausalDagEngine::is_ancestor(const NodeId& ancestor, const NodeId& descendant) const {
    if (ancestor == descendant) return true;
    std::unordered_set<NodeId> visited;
    std::queue<NodeId> q;
    q.push(descendant);
    visited.insert(descendant);

    while (!q.empty()) {
        NodeId curr = q.front();
        q.pop();

        auto it = rev_adj_.find(curr);
        if (it != rev_adj_.end()) {
            for (const auto& parent : it->second) {
                if (parent == ancestor) return true;
                if (visited.find(parent) == visited.end()) {
                    visited.insert(parent);
                    q.push(parent);
                }
            }
        }
    }
    return false;
}

bool CausalDagEngine::add_edge(const NodeId& from, const NodeId& to, double weight, EdgeType edge_type) {
    if (from == to) return false; // Self-cycles rejected (P4.2)
    if (nodes_.find(from) == nodes_.end() || nodes_.find(to) == nodes_.end()) return false;

    const auto& outgoing = adj_[from];
    if (std::find(outgoing.begin(), outgoing.end(), to) != outgoing.end()) {
        return false; // Duplicate edge
    }

    // Fast-path O(D) ancestor check: adding from -> to causes cycle if 'to' is already ancestor of 'from'
    if (is_ancestor(to, from)) {
        return false; // Cycle prevented!
    }

    edges_.push_back(DagEdge{from, to, weight, edge_type});
    adj_[from].push_back(to);
    rev_adj_[to].push_back(from);
    in_degree_[to]++;
    return true;
}

bool CausalDagEngine::has_node(const NodeId& id) const {
    return nodes_.find(id) != nodes_.end();
}

bool CausalDagEngine::has_cycle() const {
    if (nodes_.empty()) return false;
    const auto sorted = topological_sort();
    return sorted.size() != nodes_.size();
}

std::vector<NodeId> CausalDagEngine::topological_sort() const {
    if (nodes_.empty()) return {};

    std::unordered_map<NodeId, size_t> temp_in_degree = in_degree_;
    std::queue<NodeId> zero_deg_queue;

    for (const auto& [id, deg] : temp_in_degree) {
        if (deg == 0) zero_deg_queue.push(id);
    }

    std::vector<NodeId> result;
    result.reserve(nodes_.size());

    while (!zero_deg_queue.empty()) {
        NodeId curr = zero_deg_queue.front();
        zero_deg_queue.pop();
        result.push_back(curr);

        auto it = adj_.find(curr);
        if (it != adj_.end()) {
            for (const auto& neighbor : it->second) {
                if (--temp_in_degree[neighbor] == 0) {
                    zero_deg_queue.push(neighbor);
                }
            }
        }
    }

    if (result.size() != nodes_.size()) return {};
    return result;
}

std::vector<NodeId> CausalDagEngine::simulate_consequence_containment(const NodeId& target_node) const {
    if (nodes_.find(target_node) == nodes_.end()) return {};

    std::vector<NodeId> blast_radius;
    std::unordered_set<NodeId> visited;
    std::queue<NodeId> q;

    q.push(target_node);
    visited.insert(target_node);
    blast_radius.push_back(target_node);

    while (!q.empty()) {
        NodeId curr = q.front();
        q.pop();

        auto it = adj_.find(curr);
        if (it != adj_.end()) {
            for (const auto& neighbor : it->second) {
                if (visited.find(neighbor) == visited.end()) {
                    visited.insert(neighbor);
                    blast_radius.push_back(neighbor);
                    q.push(neighbor);
                }
            }
        }
    }

    return blast_radius;
}

bool CausalDagEngine::contains_critical_service(const std::vector<NodeId>& blast_radius) const {
    for (const auto& id : blast_radius) {
        auto it = nodes_.find(id);
        if (it != nodes_.end() && it->second.is_critical_service) {
            return true;
        }
    }
    return false;
}

size_t CausalDagEngine::prune_expired_nodes(uint64_t now_ns, uint64_t retention_ns) {
    std::vector<NodeId> to_prune;
    for (const auto& [id, node] : nodes_) {
        if (node.exit_time_ns > 0 && now_ns > node.exit_time_ns + retention_ns) {
            // Only prune leaf nodes with no active children
            if (adj_[id].empty()) {
                to_prune.push_back(id);
            }
        }
    }

    for (const auto& id : to_prune) {
        for (const auto& parent : rev_adj_[id]) {
            auto& out = adj_[parent];
            out.erase(std::remove(out.begin(), out.end(), id), out.end());
        }
        nodes_.erase(id);
        adj_.erase(id);
        rev_adj_.erase(id);
        in_degree_.erase(id);
    }

    if (!to_prune.empty()) {
        std::unordered_set<NodeId> pruned_set(to_prune.begin(), to_prune.end());
        edges_.erase(
            std::remove_if(edges_.begin(), edges_.end(), [&](const DagEdge& e) {
                return pruned_set.count(e.source) > 0 || pruned_set.count(e.target) > 0;
            }),
            edges_.end()
        );
    }

    return to_prune.size();
}

std::vector<NodeId> CausalDagEngine::get_parents(const NodeId& id) const {
    auto it = rev_adj_.find(id);
    if (it != rev_adj_.end()) return it->second;
    return {};
}

std::vector<NodeId> CausalDagEngine::get_children(const NodeId& id) const {
    auto it = adj_.find(id);
    if (it != adj_.end()) return it->second;
    return {};
}

std::vector<DagEdge> CausalDagEngine::get_incoming_edges(const NodeId& id) const {
    std::vector<DagEdge> incoming;
    for (const auto& edge : edges_) {
        if (edge.target == id) {
            incoming.push_back(edge);
        }
    }
    return incoming;
}

std::optional<NodeId> CausalDagEngine::get_lineage_parent(const NodeId& id) const {
    for (const auto& edge : edges_) {
        if (edge.target == id && edge.edge_type == EdgeType::Lineage) {
            return edge.source;
        }
    }
    return std::nullopt;
}

std::vector<NodeId> CausalDagEngine::get_lineage_children(const NodeId& id) const {
    std::vector<NodeId> children;
    for (const auto& edge : edges_) {
        if (edge.source == id && edge.edge_type == EdgeType::Lineage) {
            children.push_back(edge.target);
        }
    }
    return children;
}

bool CausalDagEngine::add_service_dependency(const NodeId& client, const NodeId& service, double weight) {
    // Service dependency represents logical client -> service call
    // Architectural invariant (C04-B03): Must be explicitly established; NEVER inferred from PPID!
    return add_edge(client, service, weight, EdgeType::ServiceDependence);
}

bool CausalDagEngine::has_service_dependency(const NodeId& client, const NodeId& service) const {
    for (const auto& edge : edges_) {
        if (edge.source == client && edge.target == service && edge.edge_type == EdgeType::ServiceDependence) {
            return true;
        }
    }
    return false;
}

std::vector<NodeId> CausalDagEngine::get_service_dependencies(const NodeId& id) const {
    std::vector<NodeId> services;
    for (const auto& edge : edges_) {
        if (edge.source == id && edge.edge_type == EdgeType::ServiceDependence) {
            services.push_back(edge.target);
        }
    }
    return services;
}

std::vector<DagEdge> CausalDagEngine::get_edges_by_type(EdgeType type) const {
    std::vector<DagEdge> filtered;
    for (const auto& edge : edges_) {
        if (edge.edge_type == type) {
            filtered.push_back(edge);
        }
    }
    return filtered;
}

std::optional<DagNode> CausalDagEngine::get_node(const NodeId& id) const {
    auto it = nodes_.find(id);
    if (it != nodes_.end()) return it->second;
    return std::nullopt;
}

void CausalDagEngine::clear() noexcept {
    nodes_.clear();
    edges_.clear();
    adj_.clear();
    rev_adj_.clear();
    in_degree_.clear();
}

// ============================================================================
