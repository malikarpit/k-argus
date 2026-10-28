#pragma once

#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <optional>
#include <queue>
#include <atomic>
#include <functional>
#include <chrono>
#include "kargus/assess/evidence_graph.hpp"
#include "kargus/assess/socket_connect.hpp"
#include "kargus/assess/file_open.hpp"
#include "kargus/assess/lifecycle.hpp"


namespace kargus::assess {

/**
 * Node identifier matching process anchor or entity ID.
 */
using NodeId = std::string;

/**
 * Assessed risk state for a graph node.
 */
enum class StateRisk : uint8_t {
    Clean = 0,
    Suspicious = 1,
    Compromised = 2,
    Unassessed = 3
};

/**
 * Node within the causal dependency or behavioral transition graph.
 */
struct DagNode {
    NodeId id;
    std::string label;
    StateRisk risk_state{StateRisk::Clean};
    uint64_t birth_boottime_ns{0};
    uint64_t exit_time_ns{0}; // 0 = active running process
    uint32_t host_pid{0};
    uint32_t uid{0};
    std::string binary_path;
    bool is_critical_service{false}; // systemd, kubelet, sshd (INV-ACT-10)
    bool traversal_uncertainty{false}; // Ancestor traversal uncertain (R-04)
    uint32_t parent_pid{0}; // OS Parent Process ID (R-09)
    std::string parent_node_id; // OS Parent DAG Node ID (R-09)
    std::string host_boot_uuid;
    std::string cgroup_uuid;
    uint64_t mnt_ns_id{0}; // Mount namespace inode ID (SEC-KERN-01)

    DagNode() = default;
    DagNode(NodeId id_, std::string label_, StateRisk risk_ = StateRisk::Clean,
            uint64_t birth_ns_ = 0, uint64_t exit_ns_ = 0,
            uint32_t host_pid_ = 0, uint32_t uid_ = 0,
            std::string binary_path_ = "", bool is_critical_ = false,
            bool traversal_uncertainty_ = false,
            uint32_t parent_pid_ = 0, std::string parent_node_id_ = "",
            std::string host_boot_uuid_ = "", std::string cgroup_uuid_ = "",
            uint64_t mnt_ns_id_ = 0)
        : id(std::move(id_)), label(std::move(label_)), risk_state(risk_),
          birth_boottime_ns(birth_ns_), exit_time_ns(exit_ns_),
          host_pid(host_pid_), uid(uid_),
          binary_path(std::move(binary_path_)), is_critical_service(is_critical_),
          traversal_uncertainty(traversal_uncertainty_),
          parent_pid(parent_pid_), parent_node_id(std::move(parent_node_id_)),
          host_boot_uuid(std::move(host_boot_uuid_)), cgroup_uuid(std::move(cgroup_uuid_)),
          mnt_ns_id(mnt_ns_id_) {}

    bool operator==(const DagNode& other) const noexcept {
        return id == other.id;
    }
};

/**
 * Typed classification of causal graph edges across separate architectural views (ADR-0014, C04-B03).
 */
enum class EdgeType : uint8_t {
    Lineage = 0,            // OS parent-to-child process spawning edge (fork/clone/exec, G_lin)
    Transition = 1,         // Same-process temporal state transition edge (intra-process history)
    EvidenceDerivation = 2, // Evidence derived from upstream observation or transform (G_evid)
    ServiceDependence = 3,  // Logical microservice / IPC dependence (G_svc, NEVER inferred from PPID)
    Influence = 4,          // Corroboration, contradiction, or fault propagation (G_inf)
    Assurance = 5           // Cryptographic signing, DSSE verification, and trust binding (G_ass)
};

/**
 * Directed edge representing causal or data dependency from source to target.
 */
struct DagEdge {
    NodeId source;
    NodeId target;
    double weight{1.0};
    EdgeType edge_type{EdgeType::Lineage};
};

/**
 * Causal DAG Engine implementing fast-path O(D) ancestor check,
 * Kahn's algorithm for batch cycle elimination, counterfactual consequence
 * simulation do(A), and bounded memory retention pruning.
 */
enum class ObservationAdmissionFailure { None, ResourceLimit, InvalidCausality };

class CausalDagEngine {
public:
    [[nodiscard]] ObservationAdmissionFailure last_observation_failure() const noexcept { return last_observation_failure_; }

    static constexpr size_t MAX_NODE_CAPACITY = 10000;
    static constexpr uint64_t RETENTION_WINDOW_NS = 60000000000ULL; // 60 seconds

    // Read-only node preflight shared with recording. The receiver is serial:
    // no other callback can consume these slots before recording. This is not
    // byte/edge/history/proof reservation; those have separate acceptance gates.
    [[nodiscard]] bool has_node_capacity_for(const ParsedSocketConnect& conn) const;
    [[nodiscard]] bool has_node_capacity_for(const ParsedFileOpen& file) const;
    [[nodiscard]] bool has_node_capacity_for(const ParsedLifecycle& lifecycle) const;

    CausalDagEngine() = default;
    ~CausalDagEngine() = default;

    CausalDagEngine(const CausalDagEngine&) = default;
    CausalDagEngine& operator=(const CausalDagEngine&) = default;
    CausalDagEngine(CausalDagEngine&&) noexcept = default;
    CausalDagEngine& operator=(CausalDagEngine&&) noexcept = default;

    /**
     * Add a process entity node to the DAG.
     * @return true if added, false if node already exists.
     */
    bool add_node(const DagNode& node);

    /**
     * Add a directed causal edge from source (parent) to target (child).
     * Performs fast-path O(D) ancestor cycle check before insertion.
     * Both source and target nodes must already exist in the graph.
     * @return true if added, false if nodes missing, duplicate edge, or cycle detected.
     */
    bool add_edge(const NodeId& from, const NodeId& to, double weight = 1.0, EdgeType edge_type = EdgeType::Lineage);

    /**
     * Checks if candidate target is an ancestor of candidate source in O(D).
     * Used for fast-path incremental cycle prevention before edge insertion.
     */
    [[nodiscard]] bool is_ancestor(const NodeId& ancestor, const NodeId& descendant) const;

    /**
     * Checks if a node exists in the DAG.
     */
    [[nodiscard]] bool has_node(const NodeId& id) const;

    /**
     * Retrieves node metadata by ID.
     */
    [[nodiscard]] std::optional<DagNode> get_node(const NodeId& id) const;

    /**
     * Returns true if the graph contains any directed cycle (Invariant P4.2).
     */
    [[nodiscard]] bool has_cycle() const;

    /**
     * Executes Kahn's algorithm for topological sorting.
     * @return Topologically sorted NodeIds. Returns empty vector if cycle exists.
     */
    [[nodiscard]] std::vector<NodeId> topological_sort() const;

    /**
     * Simulates counterfactual intervention do(A = Contain(target_node)).
     * Returns the full Blast Radius B(target_node) = {target_node} U Reach+(target_node).
     */
    [[nodiscard]] std::vector<NodeId> simulate_consequence_containment(const NodeId& target_node) const;

    /**
     * Evaluates if any node in the candidate blast radius is a protected critical service.
     * Enforces the Deterministic Shield Veto (INV-ACT-10).
     */
    [[nodiscard]] bool contains_critical_service(const std::vector<NodeId>& blast_radius) const;

    /**
     * Prunes dead leaf processes older than retention_ns to bound memory to <= 32 MB.
     * @return Number of nodes pruned.
     */
    size_t prune_expired_nodes(uint64_t now_ns, uint64_t retention_ns = RETENTION_WINDOW_NS);

    /**
     * Returns list of parent node IDs for the given node.
     */
    [[nodiscard]] std::vector<NodeId> get_parents(const NodeId& id) const;

    /**
     * Returns list of child node IDs for the given node.
     */
    [[nodiscard]] std::vector<NodeId> get_children(const NodeId& id) const;

    /**
     * Returns incoming edges for the given node (R-09).
     */
    [[nodiscard]] std::vector<DagEdge> get_incoming_edges(const NodeId& id) const;

    /**
     * Returns the OS parent node ID via Lineage edge, if present (R-09).
     */
    [[nodiscard]] std::optional<NodeId> get_lineage_parent(const NodeId& id) const;

    /**
     * Returns list of child process node IDs via Lineage edges (G_lin view).
     */
    [[nodiscard]] std::vector<NodeId> get_lineage_children(const NodeId& id) const;

    /**
     * Adds an explicit logical service dependency edge (G_svc view).
     * Enforces the architectural rule: Service dependencies CANNOT be inferred from PPID.
     */
    bool add_service_dependency(const NodeId& client, const NodeId& service, double weight = 1.0);

    /**
     * Returns true if client has a logical service dependency on service.
     */
    [[nodiscard]] bool has_service_dependency(const NodeId& client, const NodeId& service) const;

    /**
     * Returns list of logical service dependencies for the given client node (G_svc view).
     */
    [[nodiscard]] std::vector<NodeId> get_service_dependencies(const NodeId& id) const;

    /**
     * Returns all edges filtered by EdgeType (supporting view separation).
     */
    [[nodiscard]] std::vector<DagEdge> get_edges_by_type(EdgeType type) const;

    /**
     * Records a verified socket connect observation for a process node (C05-B02).
     * Inserts a service dependency / network edge (G_svc / ServiceDependence) and stores the connect event.
     * If conn.is_zero_endpoint is true, stores the observation without inventing a fake external destination node.
     */
    bool record_socket_connect(const ParsedSocketConnect& conn);

    /**
     * Queries socket connect observations for a specific process node ID.
     */
    [[nodiscard]] std::vector<ParsedSocketConnect> get_socket_connects(const NodeId& id) const;

    /**
     * Queries all recorded socket connect observations matching an IP, port, or zero-endpoint flag.
     */
    [[nodiscard]] std::vector<ParsedSocketConnect> query_socket_connects(
        const std::optional<std::string>& remote_ip = std::nullopt,
        const std::optional<uint32_t>& remote_port = std::nullopt,
        bool include_zero_endpoints = true) const;

    /**
     * Records a verified file open observation for a process node (C05-B03).
     * Inserts a service dependency / resource access edge (G_svc / ServiceDependence) and stores the file event.
     */
    bool record_file_open(const ParsedFileOpen& file);

    /**
     * Queries file open observations for a specific process node ID.
     */
    [[nodiscard]] std::vector<ParsedFileOpen> get_file_opens(const NodeId& id) const;

    /**
     * Queries all recorded file open observations matching a file path or write-intent filter.
     */
    [[nodiscard]] std::vector<ParsedFileOpen> query_file_opens(
        const std::optional<std::string>& file_path = std::nullopt,
        bool write_intent_only = false) const;

    /**
     * Records a verified process lifecycle observation (FORK, EXIT, CRED).
     * On FORK: creates child process node and Lineage edge (G_lin, parent -> child).
     * On EXIT: updates process node exit_time_ns = lifecycle.event_time_ns.
     */
    bool record_lifecycle(const ParsedLifecycle& lifecycle);

    /**
     * Queries lifecycle observations for a specific process node ID.
     */
    [[nodiscard]] std::vector<ParsedLifecycle> get_lifecycles(const NodeId& id) const;

    /**
     * Queries all recorded lifecycle observations matching a subtype filter.
     */
    [[nodiscard]] std::vector<ParsedLifecycle> query_lifecycles(
        std::optional<uint32_t> subtype = std::nullopt) const;

    [[nodiscard]] size_t node_count() const noexcept { return nodes_.size(); }
    [[nodiscard]] size_t edge_count() const noexcept { return edges_.size(); }
    [[nodiscard]] const std::vector<DagEdge>& get_edges() const noexcept { return edges_; }

    void clear() noexcept;

private:
    [[nodiscard]] bool has_capacity_for_entities(const NodeId& process, const NodeId& resource) const;
    ObservationAdmissionFailure last_observation_failure_{ObservationAdmissionFailure::None};
    // Bounded by MAX_NODE_CAPACITY. Exact anchors isolate PID reuse; historical
    // revisions remain distinct nodes and are never redirected to a newer exec.
    std::unordered_map<NodeId, std::vector<NodeId>> process_revision_ids_;
    std::unordered_map<NodeId, DagNode> nodes_;
    std::vector<DagEdge> edges_;
    std::unordered_map<NodeId, std::vector<NodeId>> adj_;     // from -> [to]
    std::unordered_map<NodeId, std::vector<NodeId>> rev_adj_; // to -> [from]
    std::unordered_map<NodeId, size_t> in_degree_;
    std::unordered_map<NodeId, std::vector<ParsedSocketConnect>> socket_connects_;
    std::unordered_map<NodeId, std::vector<ParsedFileOpen>> file_opens_;
    std::unordered_map<NodeId, std::vector<ParsedLifecycle>> lifecycles_;
};

// ============================================================================
// Phase ENG-07: Production-Grade Declarative DAG Engine & SCM Intervention
// ============================================================================

enum class DAGStatus : uint8_t {
    SUCCESS            = 0,
    CYCLE_DETECTED     = 1,
    TIMED_OUT          = 2,
    SATURATED_SIBLINGS = 3
};

struct ExecutionStep {
    NodeHandle node;
    std::string task_name;
    std::function<bool()> action;
};

/// Transition States for Explicit Iterative Tarjan State Machine (FM-07-04)
enum class TarjanStep : uint8_t {
    START_NODE      = 0,
    PROCESS_EDGE    = 1,
    CHILD_COMPLETED = 2
};

/// Stack-Safe Iterative Tarjan State Frame (eliminating call-stack recursion, FM-07-04)
struct TarjanFrame {
    NodeHandle node;
    uint32_t current_edge_idx{UINT32_MAX};
    uint32_t child_edge_idx{UINT32_MAX};
    NodeHandle child_node;
    TarjanStep step{TarjanStep::START_NODE};
};

/// Non-Destructive SCM Interventional Graph Surgery Overlay (P6.8-06, ADR-0023)
struct InterventionOverlay {
    NodeHandle intervened_node;
    std::string forced_state;
    std::unordered_set<uint32_t> severed_incoming_edges; // Masked edge arena indices
};

/// Query-Local Execution Scratchpad (eliminating thread contention and in-degree stalls)
struct ExecutionContext {
    std::unordered_map<uint32_t, std::atomic<uint32_t>> in_degrees;
    std::vector<NodeHandle> execution_order;
    std::vector<std::vector<NodeHandle>> cycles_isolated;

    /// Initializes in-degrees with SCM intervention discount
    void initialize(const IncrementalEvidenceGraph& graph, const std::optional<InterventionOverlay>& overlay);
};

struct DAGExecutionResult {
    DAGStatus status{DAGStatus::SUCCESS};
    std::vector<NodeHandle> execution_order;
    std::vector<std::vector<NodeHandle>> cycles_isolated; // Isolated Tarjan SCCs
    uint64_t duration_ns{0};
    size_t parallel_branches_executed{0};
};

/// Declarative DAG Execution Engine (ADR-0014, P6.8-06)
class DeclarativeDAGEngine {
public:
    static constexpr size_t MAX_WORKER_THREADS = 16;
    static constexpr size_t MIN_PARALLEL_LEVEL_SIZE = 128;

    explicit DeclarativeDAGEngine(size_t worker_threads = 4, size_t min_parallel_level_size = MIN_PARALLEL_LEVEL_SIZE);
    ~DeclarativeDAGEngine() = default;

    /// Executes topological sorting and parallel branch resolution over a candidate graph.
    DAGExecutionResult execute_graph(
        const IncrementalEvidenceGraph& graph,
        const std::vector<NodeHandle>& roots = {});

    /// Isolates strongly connected components via stack-safe iterative Tarjan SCC.
    std::vector<std::vector<NodeHandle>> isolate_cycles(const IncrementalEvidenceGraph& graph);

    /// Simulates counterfactual consequence via SCM graph surgery do(A) using an immutable graph & overlay (P6.8-06).
    DAGExecutionResult simulate_intervention(
        const IncrementalEvidenceGraph& graph,
        NodeHandle target_action,
        const std::string& intervened_state);

private:
    size_t worker_threads_;
    size_t min_parallel_level_size_;

    DAGExecutionResult execute_graph_internal(
        const IncrementalEvidenceGraph& graph,
        const std::vector<NodeHandle>& roots,
        const std::optional<InterventionOverlay>& overlay);
};

} // namespace kargus::assess

