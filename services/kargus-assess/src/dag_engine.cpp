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

bool CausalDagEngine::record_socket_connect(const ParsedSocketConnect& conn) {
    NodeId proc_id = "proc:v1:" + conn.host_boot_uuid + ":" + conn.cgroup_uuid + ":" +
                     std::to_string(conn.birth_time_ns) + ":" + std::to_string(conn.host_pid) + ":" +
                     std::to_string(conn.mnt_ns_id);

    // If the calling process node does not yet exist in the DAG, insert it as unassessed/clean
    if (!has_node(proc_id)) {
        DagNode proc_node;
        proc_node.id = proc_id;
        proc_node.label = conn.comm.empty() ? ("pid:" + std::to_string(conn.host_pid)) : conn.comm;
        proc_node.birth_boottime_ns = conn.birth_time_ns;
        proc_node.host_pid = conn.host_pid;
        proc_node.uid = conn.uid;
        proc_node.host_boot_uuid = conn.host_boot_uuid;
        proc_node.cgroup_uuid = conn.cgroup_uuid;
        proc_node.mnt_ns_id = conn.mnt_ns_id;
        add_node(proc_node);
    }

    // Do NOT invent zero endpoints as actual destinations (C05-B02 requirement)
    if (!conn.is_zero_endpoint) {
        NodeId endpoint_id;
        std::string endpoint_label;
        if (!conn.unix_path.empty()) {
            endpoint_id = "endpoint:unix:" + conn.unix_path;
            endpoint_label = conn.unix_path;
        } else if (!conn.remote_ip.empty()) {
            endpoint_id = "endpoint:net:" + conn.remote_ip + ":" + std::to_string(conn.remote_port);
            endpoint_label = conn.remote_ip + ":" + std::to_string(conn.remote_port);
        } else {
            endpoint_id = "endpoint:family:" + std::to_string(conn.family);
            endpoint_label = "family_" + std::to_string(conn.family);
        }

        if (!has_node(endpoint_id)) {
            DagNode endpoint_node;
            endpoint_node.id = endpoint_id;
            endpoint_node.label = endpoint_label;
            endpoint_node.risk_state = StateRisk::Clean;
            add_node(endpoint_node);
        }

        // Add explicit ServiceDependence edge (G_svc view, client -> endpoint)
        add_edge(proc_id, endpoint_id, 1.0, EdgeType::ServiceDependence);
    }

    // Record the verified observation
    socket_connects_[proc_id].push_back(conn);
    return true;
}

std::vector<ParsedSocketConnect> CausalDagEngine::get_socket_connects(const NodeId& id) const {
    auto it = socket_connects_.find(id);
    if (it != socket_connects_.end()) {
        return it->second;
    }
    return {};
}

std::vector<ParsedSocketConnect> CausalDagEngine::query_socket_connects(
    const std::optional<std::string>& remote_ip,
    const std::optional<uint32_t>& remote_port,
    bool include_zero_endpoints) const {
    std::vector<ParsedSocketConnect> results;
    for (const auto& [_, list] : socket_connects_) {
        for (const auto& conn : list) {
            if (!include_zero_endpoints && conn.is_zero_endpoint) {
                continue;
            }
            if (remote_ip.has_value() && conn.remote_ip != *remote_ip) {
                continue;
            }
            if (remote_port.has_value() && conn.remote_port != *remote_port) {
                continue;
            }
            results.push_back(conn);
        }
    }
    return results;
}

bool CausalDagEngine::record_file_open(const ParsedFileOpen& file) {
    NodeId proc_id = "proc:v1:" + file.host_boot_uuid + ":" + file.cgroup_uuid + ":" +
                     std::to_string(file.birth_time_ns) + ":" + std::to_string(file.host_pid) + ":" +
                     std::to_string(file.mnt_ns_id);

    // If the calling process node does not yet exist in the DAG, insert it as unassessed/clean
    if (!has_node(proc_id)) {
        DagNode proc_node;
        proc_node.id = proc_id;
        proc_node.label = file.comm.empty() ? ("pid:" + std::to_string(file.host_pid)) : file.comm;
        proc_node.birth_boottime_ns = file.birth_time_ns;
        proc_node.host_pid = file.host_pid;
        proc_node.uid = file.uid;
        proc_node.host_boot_uuid = file.host_boot_uuid;
        proc_node.cgroup_uuid = file.cgroup_uuid;
        proc_node.mnt_ns_id = file.mnt_ns_id;
        add_node(proc_node);
    }

    // Canonical file resource node identifier: "file:v1:<dev>:<inode>" or "file:path:<path>"
    NodeId file_id;
    std::string file_label;
    if (file.inode != 0) {
        file_id = "file:v1:" + std::to_string(file.device_id) + ":" + std::to_string(file.inode);
        file_label = file.file_path.empty() ? ("inode:" + std::to_string(file.inode)) : file.file_path;
    } else if (!file.file_path.empty()) {
        file_id = "file:path:" + file.file_path;
        file_label = file.file_path;
    } else {
        file_id = "file:dev:" + std::to_string(file.device_id);
        file_label = "dev_" + std::to_string(file.device_id);
    }

    if (!has_node(file_id)) {
        DagNode file_node;
        file_node.id = file_id;
        file_node.label = file_label;
        file_node.risk_state = StateRisk::Clean;
        add_node(file_node);
    }

    // Add ServiceDependence / Resource edge from process to file resource (G_svc view)
    add_edge(proc_id, file_id, 1.0, EdgeType::ServiceDependence);

    // Record verified file open observation
    file_opens_[proc_id].push_back(file);
    return true;
}

std::vector<ParsedFileOpen> CausalDagEngine::get_file_opens(const NodeId& id) const {
    auto it = file_opens_.find(id);
    if (it != file_opens_.end()) {
        return it->second;
    }
    return {};
}

std::vector<ParsedFileOpen> CausalDagEngine::query_file_opens(
    const std::optional<std::string>& file_path,
    bool write_intent_only) const {
    std::vector<ParsedFileOpen> results;
    for (const auto& [_, list] : file_opens_) {
        for (const auto& f : list) {
            if (write_intent_only && !f.is_write_intent) {
                continue;
            }
            if (file_path.has_value() && f.file_path != *file_path) {
                continue;
            }
            results.push_back(f);
        }
    }
    return results;
}

void CausalDagEngine::clear() noexcept {
    nodes_.clear();
    edges_.clear();
    adj_.clear();
    rev_adj_.clear();
    in_degree_.clear();
    socket_connects_.clear();
    file_opens_.clear();
}

// ============================================================================
