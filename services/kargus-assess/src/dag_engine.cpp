#include "kargus/assess/dag_engine.hpp"
#include <unordered_set>
#include <algorithm>

namespace kargus::assess {

bool CausalDagEngine::add_node(const DagNode& node) {
    if (nodes_.find(node.id) != nodes_.end()) {
        return false;
    }
    nodes_[node.id] = node;
    in_degree_[node.id] = 0;
    adj_[node.id] = {};
    return true;
}

bool CausalDagEngine::add_edge(const NodeId& from, const NodeId& to, double weight) {
    if (from == to) {
        // Self-cycles immediately rejected
        return false;
    }
    if (nodes_.find(from) == nodes_.end() || nodes_.find(to) == nodes_.end()) {
        return false;
    }

    const auto& outgoing = adj_[from];
    if (std::find(outgoing.begin(), outgoing.end(), to) != outgoing.end()) {
        return false; // Duplicate edge
    }

    edges_.push_back(DagEdge{from, to, weight});
    adj_[from].push_back(to);
    in_degree_[to]++;
    return true;
}

bool CausalDagEngine::has_cycle() const {
    if (nodes_.empty()) {
        return false;
    }
    const auto sorted = topological_sort();
    return sorted.size() != nodes_.size();
}

std::vector<NodeId> CausalDagEngine::topological_sort() const {
    if (nodes_.empty()) {
        return {};
    }

    // Copy in-degrees for Kahn's algorithm
    std::unordered_map<NodeId, size_t> temp_in_degree = in_degree_;
    std::queue<NodeId> zero_deg_queue;

    for (const auto& [id, deg] : temp_in_degree) {
        if (deg == 0) {
            zero_deg_queue.push(id);
        }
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

    // If topological sort count does not equal node count, a cycle exists
    if (result.size() != nodes_.size()) {
        return {};
    }

    return result;
}

std::vector<NodeId> CausalDagEngine::simulate_consequence_containment(const NodeId& target_node) const {
    if (nodes_.find(target_node) == nodes_.end()) {
        return {};
    }

    std::vector<NodeId> impacted;
    std::unordered_set<NodeId> visited;
    std::queue<NodeId> q;

    q.push(target_node);
    visited.insert(target_node);

    while (!q.empty()) {
        NodeId curr = q.front();
        q.pop();

        auto it = adj_.find(curr);
        if (it != adj_.end()) {
            for (const auto& neighbor : it->second) {
                if (visited.find(neighbor) == visited.end()) {
                    visited.insert(neighbor);
                    impacted.push_back(neighbor);
                    q.push(neighbor);
                }
            }
        }
    }

    return impacted;
}

std::optional<DagNode> CausalDagEngine::get_node(const NodeId& id) const {
    auto it = nodes_.find(id);
    if (it != nodes_.end()) {
        return it->second;
    }
    return std::nullopt;
}

void CausalDagEngine::clear() noexcept {
    nodes_.clear();
    edges_.clear();
    adj_.clear();
    in_degree_.clear();
}

} // namespace kargus::assess
