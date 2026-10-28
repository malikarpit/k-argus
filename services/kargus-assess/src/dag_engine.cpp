#include "kargus/assess/dag_engine.hpp"
#include <unordered_set>
#include <algorithm>
#include <ctime>
#include <thread>
#include <mutex>

namespace kargus::assess {

namespace {
template <typename Observation>
NodeId observation_process_key(const Observation& observation) {
    return "proc:v1:" + observation.host_boot_uuid + ":" + observation.cgroup_uuid + ":" +
        std::to_string(observation.birth_time_ns) + ":" + std::to_string(observation.host_pid) + ":" +
        std::to_string(observation.mnt_ns_id);
}

NodeId socket_endpoint_key(const ParsedSocketConnect& conn) {
    if (conn.is_zero_endpoint) return {};
    if (!conn.unix_path.empty()) return "endpoint:unix:" + conn.unix_path;
    if (!conn.remote_ip.empty()) return "endpoint:net:" + conn.remote_ip + ":" + std::to_string(conn.remote_port);
    return "endpoint:family:" + std::to_string(conn.family);
}

NodeId file_resource_key(const ParsedFileOpen& file) {
    if (file.inode != 0) return "file:v1:" + std::to_string(file.device_id) + ":" + std::to_string(file.inode);
    if (!file.file_path.empty()) return "file:path:" + file.file_path;
    return "file:dev:" + std::to_string(file.device_id);
}

NodeId lifecycle_child_key(const ParsedLifecycle& lifecycle) {
    if (!lifecycle.is_fork() || !lifecycle.has_child_anchor) return {};
    return "proc:v1:" + lifecycle.child_host_boot_uuid + ":" + lifecycle.child_cgroup_uuid + ":" +
        std::to_string(lifecycle.child_birth_time_ns) + ":" + std::to_string(lifecycle.child_host_pid) + ":" +
        std::to_string(lifecycle.child_mnt_ns_id);
}

NodeId process_key(const DagNode& node) {
    if (node.host_boot_uuid.empty() || node.cgroup_uuid.empty() || !node.host_pid ||
        !node.birth_boottime_ns || !node.mnt_ns_id) return {};
    return "proc:v1:" + node.host_boot_uuid + ":" + node.cgroup_uuid + ":" +
        std::to_string(node.birth_boottime_ns) + ":" + std::to_string(node.host_pid) + ":" + std::to_string(node.mnt_ns_id);
}
}

bool CausalDagEngine::has_capacity_for_entities(const NodeId& process, const NodeId& resource) const {
    const size_t required = static_cast<size_t>(!has_node(process)) +
        static_cast<size_t>(!resource.empty() && resource != process && !has_node(resource));
    return nodes_.size() <= MAX_NODE_CAPACITY && required <= MAX_NODE_CAPACITY - nodes_.size();
}

bool CausalDagEngine::has_node_capacity_for(const ParsedSocketConnect& conn) const {
    return has_capacity_for_entities(observation_process_key(conn), socket_endpoint_key(conn));
}

bool CausalDagEngine::has_node_capacity_for(const ParsedFileOpen& file) const {
    return has_capacity_for_entities(observation_process_key(file), file_resource_key(file));
}

bool CausalDagEngine::has_node_capacity_for(const ParsedLifecycle& lifecycle) const {
    return has_capacity_for_entities(observation_process_key(lifecycle), lifecycle_child_key(lifecycle));
}

bool CausalDagEngine::add_node(const DagNode& node) {
    if (nodes_.find(node.id) != nodes_.end()) {
        return false;
    }

    // Emergency bounded capacity check (Fork-bomb / DoS defense):
    if (nodes_.size() >= MAX_NODE_CAPACITY) {
        uint64_t now_estimate = 0;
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
    const auto key = process_key(node);
    if (!key.empty()) process_revision_ids_[key].push_back(node.id);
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
        if (node.exit_time_ns > 0 && now_ns > node.exit_time_ns && now_ns - node.exit_time_ns > retention_ns) {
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
        const auto node_it = nodes_.find(id);
        if (node_it != nodes_.end()) {
            const auto key = process_key(node_it->second);
            auto revisions = process_revision_ids_.find(key);
            if (revisions != process_revision_ids_.end()) {
                auto& ids = revisions->second;
                ids.erase(std::remove(ids.begin(), ids.end(), id), ids.end());
                if (ids.empty()) process_revision_ids_.erase(revisions);
            }
        }
        nodes_.erase(id);
        adj_.erase(id);
        rev_adj_.erase(id);
        in_degree_.erase(id);
        // Reclaim associated observations with the expired entity. Leaving these
        // indexes behind defeats bounded retention and exposes orphaned history.
        socket_connects_.erase(id);
        file_opens_.erase(id);
        lifecycles_.erase(id);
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
    last_observation_failure_ = ObservationAdmissionFailure::None;
    NodeId proc_id = observation_process_key(conn);

    const NodeId required_endpoint = socket_endpoint_key(conn);
    if (!has_capacity_for_entities(proc_id, required_endpoint)) {
        last_observation_failure_ = ObservationAdmissionFailure::ResourceLimit;
        return false;
    }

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
        if (!add_node(proc_node)) {
            last_observation_failure_ = ObservationAdmissionFailure::ResourceLimit;
            return false;
        }
    }

    // Do NOT invent zero endpoints as actual destinations (C05-B02 requirement)
    if (!conn.is_zero_endpoint) {
        const NodeId endpoint_id = required_endpoint;
        std::string endpoint_label;
        if (!conn.unix_path.empty()) {
            endpoint_label = conn.unix_path;
        } else if (!conn.remote_ip.empty()) {
            endpoint_label = conn.remote_ip + ":" + std::to_string(conn.remote_port);
        } else {
            endpoint_label = "family_" + std::to_string(conn.family);
        }

        if (!has_node(endpoint_id)) {
            DagNode endpoint_node;
            endpoint_node.id = endpoint_id;
            endpoint_node.label = endpoint_label;
            endpoint_node.risk_state = StateRisk::Clean;
            if (!add_node(endpoint_node)) {
            last_observation_failure_ = ObservationAdmissionFailure::ResourceLimit;
            return false;
        }
        }

        // Add explicit ServiceDependence edge (G_svc view, client -> endpoint)
        if (!has_service_dependency(proc_id, endpoint_id) &&
            !add_edge(proc_id, endpoint_id, 1.0, EdgeType::ServiceDependence)) {
            last_observation_failure_ = ObservationAdmissionFailure::InvalidCausality;
            return false;
        }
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
    last_observation_failure_ = ObservationAdmissionFailure::None;
    NodeId proc_id = observation_process_key(file);

    // Canonical file resource node identifier: "file:v1:<dev>:<inode>" or "file:path:<path>"
    const NodeId file_id = file_resource_key(file);
    std::string file_label;
    if (file.inode != 0) {
        file_label = file.file_path.empty() ? ("inode:" + std::to_string(file.inode)) : file.file_path;
    } else if (!file.file_path.empty()) {
        file_label = file.file_path;
    } else {
        file_label = "dev_" + std::to_string(file.device_id);
    }

    if (!has_capacity_for_entities(proc_id, file_id)) {
        last_observation_failure_ = ObservationAdmissionFailure::ResourceLimit;
        return false;
    }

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
        if (!add_node(proc_node)) {
            last_observation_failure_ = ObservationAdmissionFailure::ResourceLimit;
            return false;
        }
    }

    if (!has_node(file_id)) {
        DagNode file_node;
        file_node.id = file_id;
        file_node.label = file_label;
        file_node.risk_state = StateRisk::Clean;
        if (!add_node(file_node)) {
            last_observation_failure_ = ObservationAdmissionFailure::ResourceLimit;
            return false;
        }
    }

    // Add ServiceDependence / Resource edge from process to file resource (G_svc view)
    if (!has_service_dependency(proc_id, file_id) &&
        !add_edge(proc_id, file_id, 1.0, EdgeType::ServiceDependence)) {
            last_observation_failure_ = ObservationAdmissionFailure::InvalidCausality;
            return false;
        }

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

bool CausalDagEngine::record_lifecycle(const ParsedLifecycle& lifecycle) {
    last_observation_failure_ = ObservationAdmissionFailure::None;
    NodeId proc_id = observation_process_key(lifecycle);

    if (lifecycle.is_exit() && lifecycle.event_time_ns < lifecycle.birth_time_ns) {
        last_observation_failure_ = ObservationAdmissionFailure::InvalidCausality;
        return false;
    }
    const NodeId required_child = lifecycle_child_key(lifecycle);
    if (!required_child.empty()) {
        if (required_child == proc_id || is_ancestor(required_child, proc_id)) {
            last_observation_failure_ = ObservationAdmissionFailure::InvalidCausality;
            return false;
        }
    }
    if (!has_capacity_for_entities(proc_id, required_child)) {
        last_observation_failure_ = ObservationAdmissionFailure::ResourceLimit;
        return false;
    }

    // If the process node does not yet exist in the DAG, insert it
    if (!has_node(proc_id)) {
        DagNode proc_node;
        proc_node.id = proc_id;
        proc_node.label = lifecycle.comm.empty() ? ("pid:" + std::to_string(lifecycle.host_pid)) : lifecycle.comm;
        proc_node.birth_boottime_ns = lifecycle.birth_time_ns;
        proc_node.host_pid = lifecycle.host_pid;
        proc_node.uid = lifecycle.uid;
        proc_node.host_boot_uuid = lifecycle.host_boot_uuid;
        proc_node.cgroup_uuid = lifecycle.cgroup_uuid;
        proc_node.mnt_ns_id = lifecycle.mnt_ns_id;
        if (!add_node(proc_node)) {
            last_observation_failure_ = ObservationAdmissionFailure::ResourceLimit;
            return false;
        }
    }

    if (lifecycle.is_fork() && lifecycle.has_child_anchor) {
        const NodeId child_id = required_child;

        if (!has_node(child_id)) {
            DagNode child_node;
            child_node.id = child_id;
            child_node.label = "pid:" + std::to_string(lifecycle.child_host_pid);
            child_node.birth_boottime_ns = lifecycle.child_birth_time_ns;
            child_node.host_pid = lifecycle.child_host_pid;
            child_node.parent_pid = lifecycle.host_pid;
            child_node.parent_node_id = proc_id;
            child_node.uid = lifecycle.new_uid ? lifecycle.new_uid : lifecycle.uid;
            child_node.host_boot_uuid = lifecycle.child_host_boot_uuid;
            child_node.cgroup_uuid = lifecycle.child_cgroup_uuid;
            child_node.mnt_ns_id = lifecycle.child_mnt_ns_id;
            if (!add_node(child_node)) {
            last_observation_failure_ = ObservationAdmissionFailure::ResourceLimit;
            return false;
        }
        }

        // Add explicit Lineage edge (G_lin view, parent -> child)
        const auto children = get_lineage_children(proc_id);
        if (std::find(children.begin(), children.end(), child_id) == children.end() &&
            !add_edge(proc_id, child_id, 1.0, EdgeType::Lineage)) {
            last_observation_failure_ = ObservationAdmissionFailure::InvalidCausality;
            return false;
        }
    } else if (lifecycle.is_exit()) {
        // An execution revision and its process entity share the exact lifetime
        // anchor. Retire every revision of that lifetime, never a reused PID.
        const auto revisions = process_revision_ids_.find(proc_id);
        if (revisions != process_revision_ids_.end()) {
            for (const auto& id : revisions->second) {
                auto node = nodes_.find(id);
                if (node != nodes_.end() && node->second.exit_time_ns == 0)
                    node->second.exit_time_ns = lifecycle.event_time_ns;
            }
        }
    }

    lifecycles_[proc_id].push_back(lifecycle);
    return true;
}

std::vector<ParsedLifecycle> CausalDagEngine::get_lifecycles(const NodeId& id) const {
    auto it = lifecycles_.find(id);
    if (it != lifecycles_.end()) {
        return it->second;
    }
    return {};
}

std::vector<ParsedLifecycle> CausalDagEngine::query_lifecycles(std::optional<uint32_t> subtype) const {
    std::vector<ParsedLifecycle> results;
    for (const auto& [_, list] : lifecycles_) {
        for (const auto& l : list) {
            if (subtype.has_value() && l.lifecycle_subtype != *subtype) {
                continue;
            }
            results.push_back(l);
        }
    }
    return results;
}

void CausalDagEngine::clear() noexcept {
    process_revision_ids_.clear();
    last_observation_failure_=ObservationAdmissionFailure::None;
    nodes_.clear();
    edges_.clear();
    adj_.clear();
    rev_adj_.clear();
    in_degree_.clear();
    socket_connects_.clear();
    file_opens_.clear();
    lifecycles_.clear();
}

// ============================================================================
// Phase ENG-07: Declarative DAG Execution Engine & SCM Intervention
// ============================================================================

void ExecutionContext::initialize(
    const IncrementalEvidenceGraph& graph,
    const std::optional<InterventionOverlay>& overlay) {
    in_degrees.clear();
    execution_order.clear();
    cycles_isolated.clear();

    const size_t total_slots = graph.total_node_count();
    for (uint32_t i = 0; i < total_slots; ++i) {
        auto h_opt = graph.get_active_handle(i);
        if (!h_opt) continue;
        NodeHandle h = *h_opt;
        const auto* slot = graph.get_node(h);
        if (!slot || slot->is_tombstone) continue;

        uint32_t count = 0;
        uint32_t curr = slot->head_incoming_edge;
        while (curr != UINT32_MAX && curr < graph.edge_count()) {
            const auto* edge = graph.get_edge(curr);
            if (edge) {
                const auto* src = graph.get_node(edge->source);
                if (src && !src->is_tombstone) {
                    bool severed = false;
                    if (overlay.has_value() && h == overlay->intervened_node) {
                        if (overlay->severed_incoming_edges.count(curr) > 0) {
                            severed = true; // SCM do(A) discount (ADR-0023)
                        }
                    }
                    if (!severed) {
                        count++;
                    }
                }
                curr = edge->next_rev_edge_idx;
            } else {
                curr = UINT32_MAX;
            }
        }
        in_degrees[i].store(count, std::memory_order_relaxed);
    }
}

DeclarativeDAGEngine::DeclarativeDAGEngine(size_t worker_threads, size_t min_parallel_level_size)
    : worker_threads_(std::clamp(worker_threads, size_t{1}, MAX_WORKER_THREADS)),
      min_parallel_level_size_(min_parallel_level_size) {}

DAGExecutionResult DeclarativeDAGEngine::execute_graph(
    const IncrementalEvidenceGraph& graph,
    const std::vector<NodeHandle>& roots) {
    return execute_graph_internal(graph, roots, std::nullopt);
}

DAGExecutionResult DeclarativeDAGEngine::simulate_intervention(
    const IncrementalEvidenceGraph& graph,
    NodeHandle target_action,
    const std::string& intervened_state) {
    InterventionOverlay overlay;
    overlay.intervened_node = target_action;
    overlay.forced_state = intervened_state;

    // Collect all incoming edge indices to target_action for non-destructive severance
    const auto* target_slot = graph.get_node(target_action);
    if (target_slot) {
        uint32_t curr = target_slot->head_incoming_edge;
        while (curr != UINT32_MAX && curr < graph.edge_count()) {
            overlay.severed_incoming_edges.insert(curr);
            const auto* edge = graph.get_edge(curr);
            curr = edge ? edge->next_rev_edge_idx : UINT32_MAX;
        }
    }

    return execute_graph_internal(graph, {}, overlay);
}

DAGExecutionResult DeclarativeDAGEngine::execute_graph_internal(
    const IncrementalEvidenceGraph& graph,
    const std::vector<NodeHandle>& roots,
    const std::optional<InterventionOverlay>& overlay) {
    const auto start_time = std::chrono::steady_clock::now();

    ExecutionContext ctx;
    ctx.initialize(graph, overlay);

    std::vector<NodeHandle> current_level;

    if (!roots.empty()) {
        for (const auto& r : roots) {
            auto it = ctx.in_degrees.find(r.slot_index);
            if (it != ctx.in_degrees.end() && it->second.load(std::memory_order_relaxed) == 0) {
                current_level.push_back(r);
            }
        }
    } else {
        const size_t total_slots = graph.total_node_count();
        for (uint32_t i = 0; i < total_slots; ++i) {
            auto h_opt = graph.get_active_handle(i);
            if (!h_opt) continue;
            NodeHandle h = *h_opt;
            const auto* slot = graph.get_node(h);
            if (!slot || slot->is_tombstone) continue;

            auto it = ctx.in_degrees.find(i);
            if (it != ctx.in_degrees.end() && it->second.load(std::memory_order_relaxed) == 0) {
                current_level.push_back(h);
            }
        }
    }

    size_t max_parallel_workers_utilized = 0;

    // Parallel Level-Based Topological BFS (FIX-006, ADR-0014)
    while (!current_level.empty()) {
        const size_t level_size = current_level.size();
        // Avoid creating a short-lived thread set for narrow/deep attacker- or
        // input-controlled DAGs. The graph has a hard node ceiling and worker
        // count is independently clamped by the constructor.
        const size_t active_workers = level_size >= min_parallel_level_size_
            ? std::min(worker_threads_, level_size)
            : size_t{1};
        max_parallel_workers_utilized = std::max(max_parallel_workers_utilized, active_workers);

        for (const auto& h : current_level) {
            ctx.execution_order.push_back(h);
        }

        std::vector<NodeHandle> next_level;
        std::mutex next_level_mutex;

        auto process_node = [&](const NodeHandle& curr) {
            const auto* slot = graph.get_node(curr);
            if (!slot) return;

            uint32_t edge_idx = slot->head_outgoing_edge;
            while (edge_idx != UINT32_MAX && edge_idx < graph.edge_count()) {
                const auto* edge = graph.get_edge(edge_idx);
                if (edge) {
                    bool severed = false;
                    if (overlay.has_value() && edge->target == overlay->intervened_node) {
                        if (overlay->severed_incoming_edges.count(edge_idx) > 0) {
                            severed = true;
                        }
                    }

                    if (!severed) {
                        const auto* tgt = graph.get_node(edge->target);
                        if (tgt && !tgt->is_tombstone) {
                            auto it = ctx.in_degrees.find(edge->target.slot_index);
                            if (it != ctx.in_degrees.end()) {
                                uint32_t prev = it->second.fetch_sub(1, std::memory_order_acq_rel);
                                if (prev == 1) {
                                    std::lock_guard<std::mutex> lock(next_level_mutex);
                                    next_level.push_back(edge->target);
                                }
                            }
                        }
                    }
                    edge_idx = edge->next_edge_idx;
                } else {
                    edge_idx = UINT32_MAX;
                }
            }
        };

        if (active_workers > 1 && level_size > 1) {
            std::vector<std::thread> workers;
            workers.reserve(active_workers);
            const size_t chunk_size = (level_size + active_workers - 1) / active_workers;

            for (size_t w = 0; w < active_workers; ++w) {
                const size_t start_idx = w * chunk_size;
                if (start_idx >= level_size) break;
                const size_t end_idx = std::min(start_idx + chunk_size, level_size);

                workers.emplace_back([&, start_idx, end_idx]() {
                    for (size_t i = start_idx; i < end_idx; ++i) {
                        process_node(current_level[i]);
                    }
                });
            }

            for (auto& t : workers) {
                if (t.joinable()) {
                    t.join();
                }
            }
        } else {
            for (const auto& curr : current_level) {
                process_node(curr);
            }
        }

        current_level = std::move(next_level);
    }

    // Check P6.9-05: Strict Sibling Bound (max 16 conflicting hypotheses)
    bool saturated = false;
    graph.for_each_active_node([&](const EvidenceNodeSlot& slot) {
        if (saturated) return;
        size_t contradicts_count = 0;
        graph.for_each_outgoing_edge(slot.handle, [&](const EdgeEntry& e) {
            if (e.relation == EdgeRelation::CONTRADICTS) {
                contradicts_count++;
            }
        });
        graph.for_each_incoming_edge(slot.handle, [&](const EdgeEntry& e) {
            if (e.relation == EdgeRelation::CONTRADICTS) {
                contradicts_count++;
            }
        });
        if (contradicts_count > 16) {
            saturated = true;
        }
    });

    DAGExecutionResult result;
    if (saturated) {
        result.status = DAGStatus::SATURATED_SIBLINGS;
        const auto end_time = std::chrono::steady_clock::now();
        const auto count = std::chrono::duration_cast<std::chrono::nanoseconds>(end_time - start_time).count();
        result.duration_ns = static_cast<uint64_t>(std::max<int64_t>(0, count));
        return result;
    }

    size_t expected_nodes = 0;
    if (roots.empty()) {
        expected_nodes = graph.active_node_count();
    } else {
        std::unordered_set<uint32_t> reachable;
        std::queue<NodeHandle> rq;
        for (const auto& r : roots) {
            const auto* s = graph.get_node(r);
            if (s && !s->is_tombstone && reachable.insert(r.slot_index).second) {
                rq.push(r);
            }
        }
        while (!rq.empty()) {
            auto curr_h = rq.front();
            rq.pop();
            const auto* curr_slot = graph.get_node(curr_h);
            if (!curr_slot) continue;
            uint32_t edge_idx = curr_slot->head_outgoing_edge;
            while (edge_idx != UINT32_MAX && edge_idx < graph.edge_count()) {
                const auto* edge = graph.get_edge(edge_idx);
                if (edge) {
                    bool severed = false;
                    if (overlay.has_value() && edge->target == overlay->intervened_node) {
                        if (overlay->severed_incoming_edges.count(edge_idx) > 0) {
                            severed = true;
                        }
                    }
                    if (!severed) {
                        const auto* tgt = graph.get_node(edge->target);
                        if (tgt && !tgt->is_tombstone && reachable.insert(edge->target.slot_index).second) {
                            rq.push(edge->target);
                        }
                    }
                    edge_idx = edge->next_edge_idx;
                } else {
                    edge_idx = UINT32_MAX;
                }
            }
        }
        expected_nodes = reachable.size();
    }

    result.execution_order = std::move(ctx.execution_order);
    result.parallel_branches_executed = max_parallel_workers_utilized;

    if (result.execution_order.size() < expected_nodes) {
        result.status = DAGStatus::CYCLE_DETECTED;
        result.cycles_isolated = isolate_cycles(graph);
    } else {
        result.status = DAGStatus::SUCCESS;
    }

    const auto end_time = std::chrono::steady_clock::now();
    const auto count = std::chrono::duration_cast<std::chrono::nanoseconds>(end_time - start_time).count();
    result.duration_ns = static_cast<uint64_t>(std::max<int64_t>(0, count));

    return result;
}

std::vector<std::vector<NodeHandle>> DeclarativeDAGEngine::isolate_cycles(
    const IncrementalEvidenceGraph& graph) {
    const size_t total_slots = graph.total_node_count();
    std::vector<uint32_t> dfn(total_slots, 0);
    std::vector<uint32_t> low(total_slots, 0);
    std::vector<bool> in_stack(total_slots, false);
    std::vector<NodeHandle> scc_stack;
    std::vector<TarjanFrame> call_stack;
    std::vector<std::vector<NodeHandle>> cycles;
    uint32_t timer = 0;

    for (uint32_t i = 0; i < total_slots; ++i) {
        auto h_opt = graph.get_active_handle(i);
        if (!h_opt) continue;
        NodeHandle h = *h_opt;
        const auto* root_slot = graph.get_node(h);
        if (!root_slot || root_slot->is_tombstone || dfn[i] != 0) continue;

        call_stack.push_back(TarjanFrame{
            h,
            root_slot->head_outgoing_edge,
            UINT32_MAX,
            {},
            TarjanStep::START_NODE
        });

            while (!call_stack.empty()) {
                auto& top = call_stack.back();
                const uint32_t u = top.node.slot_index;

                if (top.step == TarjanStep::START_NODE) {
                    dfn[u] = low[u] = ++timer;
                    scc_stack.push_back(top.node);
                    in_stack[u] = true;
                    top.step = TarjanStep::PROCESS_EDGE;
                } else if (top.step == TarjanStep::CHILD_COMPLETED) {
                    const uint32_t child_u = top.child_node.slot_index;
                    low[u] = std::min(low[u], low[child_u]);
                    top.current_edge_idx = top.child_edge_idx;
                    top.step = TarjanStep::PROCESS_EDGE;
                }

                if (top.step == TarjanStep::PROCESS_EDGE) {
                    if (top.current_edge_idx == UINT32_MAX) {
                        // Check if u is root of an SCC
                        if (low[u] == dfn[u]) {
                            std::vector<NodeHandle> scc;
                            while (!scc_stack.empty()) {
                                auto v = scc_stack.back();
                                scc_stack.pop_back();
                                in_stack[v.slot_index] = false;
                                scc.push_back(v);
                                if (v == top.node) break;
                            }
                            if (scc.size() > 1) {
                                cycles.push_back(std::move(scc));
                            } else if (scc.size() == 1) {
                                // Self-loop check (FM-07-01)
                                const auto* slot_u = graph.get_node(top.node);
                                if (slot_u) {
                                    uint32_t p = slot_u->head_outgoing_edge;
                                    while (p != UINT32_MAX && p < graph.edge_count()) {
                                        const auto* pe = graph.get_edge(p);
                                        if (pe && pe->target == top.node) {
                                            cycles.push_back(std::move(scc));
                                            break;
                                        }
                                        p = pe ? pe->next_edge_idx : UINT32_MAX;
                                    }
                                }
                            }
                        }
                        call_stack.pop_back();
                        continue;
                    }

                    const auto* e = graph.get_edge(top.current_edge_idx);
                    if (!e) {
                        top.current_edge_idx = UINT32_MAX;
                        continue;
                    }

                    const uint32_t next_edge = e->next_edge_idx;
                    const NodeHandle target = e->target;
                    const auto* target_slot = graph.get_node(target);

                    if (!target_slot || target_slot->is_tombstone) {
                        top.current_edge_idx = next_edge;
                        continue;
                    }

                    // Self loop check
                    if (target == top.node) {
                        low[u] = std::min(low[u], dfn[u]);
                        top.current_edge_idx = next_edge;
                        continue;
                    }

                    const uint32_t v = target.slot_index;
                    if (dfn[v] == 0) {
                        top.child_node = target;
                        top.child_edge_idx = next_edge;
                        top.step = TarjanStep::CHILD_COMPLETED;

                        call_stack.push_back(TarjanFrame{
                            target,
                            target_slot->head_outgoing_edge,
                            UINT32_MAX,
                            {},
                            TarjanStep::START_NODE
                        });
                        continue;
                    } else if (in_stack[v]) {
                        low[u] = std::min(low[u], dfn[v]);
                        top.current_edge_idx = next_edge;
                    } else {
                        top.current_edge_idx = next_edge;
                    }
                }
            }
        }

        return cycles;
    }
} // namespace kargus::assess

