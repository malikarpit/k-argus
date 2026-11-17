#pragma once

#include <cstdint>
#include <cstddef>
#include <array>
#include <string>
#include <string_view>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <optional>
#include <span>
#include <queue>
#include <atomic>
#include <functional>
#include <chrono>
#include "blake3.h"
#include "kargus/assess/evidence_graph.hpp"
#include "kargus/assess/socket_connect.hpp"
#include "kargus/assess/file_open.hpp"
#include "kargus/assess/lifecycle.hpp"
#include "kargus/assess/mmap.hpp"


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

// Exact ADR-0017 process identity used by the bounded current-exec projection.
struct ProcessIdentity {
    std::string host_boot_uuid;
    std::string cgroup_uuid;
    uint64_t birth_boottime_ns{0};
    uint32_t host_pid{0};
    uint64_t mount_namespace_id{0};
    friend bool operator==(const ProcessIdentity&, const ProcessIdentity&) = default;
};

enum class ExecProjectionStatus : uint8_t {
    kAdded,
    kUpdated,
    kDuplicate,
    kConflict,
    kResourceLimit,
    kInvalidCausality,
    kExited,
};

struct CurrentExecRef {
    NodeId process_entity_id;
    NodeId immutable_revision_id;
    uint64_t revision_time_ns{0};
};

struct ExecProjectionReservation {
    uint64_t token{0};
};

enum class ExecProjectionLookupStatus : uint8_t {
    kCurrent,
    kNotMaterialized,
    kNoCurrentExecution,
};

enum class ObservationHistoryStatus : uint8_t {
    kLegacyMaterialized,
    kIncomplete,
};

enum class ProjectionRetirementStatus : uint8_t {
    kRetired,
    kNotFound,
    kPinnedOrDependent,
    kIncomplete,
    kInvalidCausality,
    kBusy,
};

// The owner callback proves exact immutable history and that no archive/work
// ownership still pins the lifetime. It must be read-only with respect to DAG.
using CanonicalHistoryGuard = bool (*)(void*, const ProcessIdentity&, uint64_t);

// Logical capacity inventory. String capacities include one terminator byte;
// vector capacities count reserved element slots. These are exact logical
// values from the active standard library, not allocator-resident byte counts.
// Map value object bytes are exact sizeof(value_type) totals. Bucket/link bytes
// below are estimates; allocator metadata and alignment are implementation-defined.
// Category fields are intentionally separate and must not be summed as RSS:
// string SSO storage can overlap the containing map/vector value object.
struct StorageCategoryAccounting {
    uint64_t item_count{0}; // Primary entries: e.g. nodes, edges, events, or reservations.
    uint64_t string_payload_bytes{0};
    uint64_t string_reported_capacity_bytes{0};
    uint64_t vector_size_bytes{0};
    uint64_t vector_reported_capacity_bytes{0};
    uint64_t map_entries{0};
    uint64_t map_value_object_bytes{0};
    uint64_t map_bucket_count{0};
};

struct StorageAccounting {
    StorageCategoryAccounting process_state;
    StorageCategoryAccounting nodes;
    StorageCategoryAccounting edges;
    StorageCategoryAccounting adjacency;
    StorageCategoryAccounting legacy_history;
    StorageCategoryAccounting pending;
    uint64_t fixed_engine_bytes{0}; // Exact sizeof(CausalDagEngine); includes scratch.
    uint64_t fixed_metadata_scratch_bytes{0}; // Exact subset of fixed_engine_bytes.
    uint64_t estimated_bucket_pointer_bytes{0};
    uint64_t estimated_map_link_bytes{0};
    bool overflow{false};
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
    Assurance = 5,          // Cryptographic signing, DSSE verification, and trust binding (G_ass)
    SocketObservation = 6, // Observed connect attempt; not declared service causation.
    FileObservation = 7    // Observed file access; not declared service causation.
};

// Legacy aggregate dependency queries include attribution edges for compatibility.
// Service models must select ServiceDependence explicitly and supply provenance.
inline bool is_dependency_edge(EdgeType type) noexcept {
    return type == EdgeType::ServiceDependence || type == EdgeType::SocketObservation ||
           type == EdgeType::FileObservation;
}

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

/// Transparent hash for zero-allocation std::string_view lookup in std::unordered_map (F5).
struct TransparentStringHash {
    using is_transparent = void;
    [[nodiscard]] size_t operator()(std::string_view sv) const noexcept {
        return std::hash<std::string_view>{}(sv);
    }
};

/// Caller-owned pre-allocated scratch arena for zero-heap graph traversals (F5).
struct TraversalScratchArena {
    std::span<std::string_view> queue_scratch{};                         ///< Buffer for BFS/Kahn queue (capacity >= node count)
    std::span<std::pair<std::string_view, size_t>> in_degree_scratch{};   ///< Buffer for tracking in-degrees / visit flags (capacity >= node count)
    std::span<std::string_view> visited_scratch{};                       ///< Buffer for tracking visited nodes in containment

    // Backward-compatibility spans for callers providing NodeId buffers
    std::span<NodeId> node_queue_scratch{};
    std::span<std::pair<NodeId, size_t>> node_in_degree_scratch{};
    std::span<NodeId> node_visited_scratch{};

    constexpr TraversalScratchArena() = default;

    constexpr TraversalScratchArena(
        std::span<std::string_view> q,
        std::span<std::pair<std::string_view, size_t>> in_deg,
        std::span<std::string_view> v = {})
        : queue_scratch(q), in_degree_scratch(in_deg), visited_scratch(v) {}

    constexpr TraversalScratchArena(
        std::span<NodeId> q,
        std::span<std::pair<NodeId, size_t>> in_deg,
        std::span<NodeId> v = {})
        : node_queue_scratch(q), node_in_degree_scratch(in_deg), node_visited_scratch(v) {}
};

class CausalDagEngine {
public:
    [[nodiscard]] ObservationAdmissionFailure last_observation_failure() const noexcept { return last_observation_failure_; }

    static constexpr size_t MAX_NODE_CAPACITY = 10000;
    static constexpr size_t MAX_EDGE_CAPACITY = 20000;
    static constexpr size_t MAX_ADJACENCY_PER_NODE = 1000;
    static constexpr uint64_t RETENTION_WINDOW_NS = 60000000000ULL; // 60 seconds
    static constexpr size_t MAX_EXEC_EVENT_ID_BYTES = 512;
    static constexpr size_t MAX_EXEC_REVISION_ID_BYTES = 529;
    static constexpr size_t MAX_EXEC_LABEL_BYTES = 4096;
    static constexpr size_t MAX_EXEC_BINARY_PATH_BYTES = 4096;
    static constexpr size_t MAX_EXEC_PARENT_ID_BYTES = 512;
    // Finite local demo profile: a genuine three-recipe capture produced 1,357
    // mmap records. Retain a bounded 4,096-record allowance; saturation still
    // refuses admission and never fabricates a complete observation chain.
    static constexpr size_t MAX_MMAP_OBSERVATIONS = 4096;
    static constexpr std::string_view EXEC_REVISION_ID_PREFIX = "exec-revision:v2:";

    // Read-only node preflight shared with recording. The receiver is serial:
    // no other callback can consume these slots before recording. This is not
    // byte/edge/history/proof reservation; those have separate acceptance gates.
    [[nodiscard]] bool has_node_capacity_for(const ParsedSocketConnect& conn) const;
    [[nodiscard]] bool has_node_capacity_for(const ParsedFileOpen& file) const;
    [[nodiscard]] bool has_node_capacity_for(const ParsedLifecycle& lifecycle) const;
    [[nodiscard]] bool has_node_capacity_for(const ParsedMmap& mmap) const;
    [[nodiscard]] bool has_observation_projection(const ParsedSocketConnect& connect) const;
    [[nodiscard]] bool has_observation_projection(const ParsedFileOpen& file) const;
    [[nodiscard]] NodeId socket_observation_target(const ParsedSocketConnect& connect) const;
    [[nodiscard]] NodeId file_observation_target(const ParsedFileOpen& file) const;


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

    // Maintains one canonical process entity and its latest immutable history
    // reference. The reference ID is the local `exec-revision:v2:` namespace
    // followed by the signed event ID; event nodes are never inserted or aliased.
    [[nodiscard]] ExecProjectionStatus project_current_exec(
        const ProcessIdentity& identity, const DagNode& event_node,
        const NodeId& immutable_revision_id, uint64_t revision_time_ns,
        uint64_t trusted_now_boottime_ns);
    [[nodiscard]] ExecProjectionStatus prepare_current_exec(
        const ProcessIdentity& identity, const DagNode& event_node,
        const NodeId& immutable_revision_id, uint64_t revision_time_ns,
        uint64_t trusted_now_boottime_ns, ExecProjectionReservation& reservation);
    [[nodiscard]] ExecProjectionStatus commit_current_exec(
        ExecProjectionReservation reservation);
    void cancel_current_exec(ExecProjectionReservation reservation) noexcept;
    [[nodiscard]] ExecProjectionStatus prepare_observation(
        const ParsedSocketConnect& observation, uint64_t trusted_now_boottime_ns,
        ExecProjectionReservation& reservation);
    [[nodiscard]] ExecProjectionStatus prepare_observation(
        const ParsedFileOpen& observation, uint64_t trusted_now_boottime_ns,
        ExecProjectionReservation& reservation);
    [[nodiscard]] ExecProjectionStatus prepare_observation(
        const ParsedLifecycle& observation, uint64_t trusted_now_boottime_ns,
        bool actual_exit_verified, ExecProjectionReservation& reservation);
    [[nodiscard]] ExecProjectionStatus commit_observation(
        ExecProjectionReservation reservation);
    void cancel_observation(ExecProjectionReservation reservation) noexcept;
    [[nodiscard]] ObservationHistoryStatus observation_history_status() const noexcept {
        return projected_history_incomplete_ ? ObservationHistoryStatus::kIncomplete
                                             : ObservationHistoryStatus::kLegacyMaterialized;
    }
    [[nodiscard]] std::optional<CurrentExecRef> get_current_exec(
        const ProcessIdentity& identity) const;
    // A non-current archived revision is intentionally not materialized in
    // this bounded projection. This does not claim that an arbitrary ID exists.
    [[nodiscard]] ExecProjectionLookupStatus lookup_exec_revision(
        const ProcessIdentity& identity, const NodeId& immutable_revision_id,
        CurrentExecRef& out) const;
    // Removes only a verified exited working projection after an owner proves
    // immutable history and completed assessment ownership. Historical lookup
    // becomes explicitly incomplete; this API grants no execution authority.
    [[nodiscard]] ProjectionRetirementStatus retire_archived_exit(
        const ProcessIdentity& identity, uint64_t expected_verified_exit_ns,
        CanonicalHistoryGuard canonical_history_guard, void* guard_context);
    [[nodiscard]] ProjectionRetirementStatus retire_archived_exit_by_id(
        const NodeId& entity_id,
        CanonicalHistoryGuard canonical_history_guard,
        void* guard_context);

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

    /// Zero-allocation topological sort using caller-provided scratch buffers (F5).
    /// Returns true on success; returns false with explicit refusal if scratch or out_order is too small,
    /// or if a cycle is detected.
    bool query_topological_sort(
        std::span<std::string_view> out_order,
        size_t& out_count,
        const TraversalScratchArena& scratch,
        size_t* out_needed = nullptr) const;

    /// Compatibility overload accepting std::span<NodeId> for out_order.
    bool query_topological_sort(
        std::span<NodeId> out_order,
        size_t& out_count,
        const TraversalScratchArena& scratch,
        size_t* out_needed = nullptr) const;

    /// Caller-owned scratch overload for topological sorting without pre-allocated arena.
    bool query_topological_sort(
        std::span<NodeId> out_order,
        size_t& out_count,
        size_t* out_needed = nullptr) const;

    bool query_topological_sort(
        std::span<std::string_view> out_order,
        size_t& out_count,
        size_t* out_needed = nullptr) const;

    /**
     * Simulates counterfactual intervention do(A = Contain(target_node)).
     * Returns the full Blast Radius B(target_node) = {target_node} U Reach+(target_node).
     */
    [[nodiscard]] std::vector<NodeId> simulate_consequence_containment(const NodeId& target_node) const;

    /// Zero-allocation consequence containment traversal using caller-provided scratch buffers (F5).
    /// Returns true on success; returns false with explicit refusal if scratch or out_blast_radius is too small.
    bool query_consequence_containment(
        std::string_view target_node,
        std::span<std::string_view> out_blast_radius,
        size_t& out_count,
        const TraversalScratchArena& scratch,
        size_t* out_needed = nullptr) const;

    /// Compatibility overload accepting std::span<NodeId> for out_blast_radius.
    bool query_consequence_containment(
        std::string_view target_node,
        std::span<NodeId> out_blast_radius,
        size_t& out_count,
        const TraversalScratchArena& scratch,
        size_t* out_needed = nullptr) const;

    /// Caller-owned scratch overload for consequence blast radius containment traversal without pre-allocated arena.
    bool query_consequence_containment(
        std::string_view target_node,
        std::span<NodeId> out_blast_radius,
        size_t& out_count,
        size_t* out_needed = nullptr) const;

    bool query_consequence_containment(
        std::string_view target_node,
        std::span<std::string_view> out_blast_radius,
        size_t& out_count,
        size_t* out_needed = nullptr) const;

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

    // Resolve only previously retained complete parent IDs. PPID hints are not
    // candidates; validation/reservation precedes all edge publication.
    [[nodiscard]] ExecProjectionStatus resolve_pending_lineage(const NodeId& parent);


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
     * Legacy aggregate: returns true for declared, file or endpoint relationships.
     * Use get_edges_by_type(ServiceDependence) for the declared graph view.
     */
    [[nodiscard]] bool has_service_dependency(const NodeId& client, const NodeId& service) const;

    /**
     * Legacy aggregate of declared, file and endpoint relationships.
     * Service causation requires the separate declared view and provenance.
     */
    [[nodiscard]] std::vector<NodeId> get_service_dependencies(const NodeId& id) const;

    /**
     * Returns all edges filtered by EdgeType (supporting view separation).
     */
    [[nodiscard]] std::vector<DagEdge> get_edges_by_type(EdgeType type) const;

    /**
     * Records a verified socket connect observation for a process node (C05-B02).
     * Inserts an observed endpoint edge (SocketObservation) and stores the connect event.
     * If conn.is_zero_endpoint is true, stores the observation without inventing a fake external destination node.
     */
    bool record_socket_connect(const ParsedSocketConnect& conn);

    // All get/query_* event vectors below contain legacy record_* materialized
    // history only. V2 observations remain in the archive; check this status.
    /** Queries socket connect observations for a specific process node ID. */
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
     * Inserts an observed file resource edge (FileObservation) and stores the file event.
     */
    bool record_file_open(const ParsedFileOpen& file);

    // Legacy local MMAP observations retain exact attributes under the canonical
    // process identity. They imply neither a file access nor an assessed risk.
    bool record_mmap(const ParsedMmap& mmap);
    [[nodiscard]] std::vector<ParsedMmap> get_mmaps(const NodeId& id) const;
    [[nodiscard]] size_t mmap_observation_count() const noexcept { return mmap_count_; }

    /** Queries file open observations for a specific process node ID. */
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

    /** Queries lifecycle observations for a specific process node ID. */
    [[nodiscard]] std::vector<ParsedLifecycle> get_lifecycles(const NodeId& id) const;

    /**
     * Queries all recorded lifecycle observations matching a subtype filter.
     */
    [[nodiscard]] std::vector<ParsedLifecycle> query_lifecycles(
        std::optional<uint32_t> subtype = std::nullopt) const;

    [[nodiscard]] size_t node_count() const noexcept { return nodes_.size(); }
    [[nodiscard]] size_t edge_count() const noexcept { return edges_.size(); }
    [[nodiscard]] const std::vector<DagEdge>& get_edges() const noexcept { return edges_; }
    [[nodiscard]] StorageAccounting storage_accounting() const noexcept;

    using CheckpointWrite = bool (*)(void*, std::span<const uint8_t>);
    using CheckpointRead = bool (*)(void*, std::span<uint8_t>);
    enum class CheckpointStatus {
        kOk, kBusy, kUnsupportedHistory, kInvalid, kCorrupt,
        kResourceLimit, kAllocationFailure,
    };
    // Private local state, never evidence or authority. The byte ceiling bounds
    // encoded data/cold scratch, not allocator overhead or whole-node RSS.
    [[nodiscard]] CheckpointStatus checkpoint_bytes(uint64_t encoded_byte_limit,
        uint64_t& bytes) const noexcept;
    [[nodiscard]] CheckpointStatus write_checkpoint(CheckpointWrite, void*,
        uint64_t encoded_byte_limit) const;
    // Only a pristine unpublished target may import. Failure resets semantic
    // state; the coordinator discards it unless the complete restore succeeds.
    // The caller bounds the section by its frozen profile and supplies its
    // exact encoded length; a shorter/longer declared length is rejected.
    [[nodiscard]] CheckpointStatus restore_checkpoint(CheckpointRead, void*,
        uint64_t encoded_bytes, uint64_t trusted_now_boottime_ns);

    void clear() noexcept;

private:
    friend struct CausalDagEngineMetadataTestAccess;
    [[nodiscard]] bool has_capacity_for_entities(const NodeId& process, const NodeId& resource) const;
    static constexpr size_t PROJECTION_METADATA_MAX_BYTES =
        sizeof("kargus.current-exec-metadata.v1") + 6 * sizeof(uint64_t) +
        MAX_EXEC_EVENT_ID_BYTES + 36 + 20 + MAX_EXEC_LABEL_BYTES +
        MAX_EXEC_BINARY_PATH_BYTES + MAX_EXEC_PARENT_ID_BYTES + 8 * sizeof(uint64_t);
    [[nodiscard]] bool projection_metadata_digest(const ProcessIdentity& identity,
        const DagNode& node, std::array<uint8_t, 32>& digest);
    struct CurrentExecState {
        NodeId immutable_revision_id;
        uint64_t revision_time_ns{0};
        std::array<uint8_t, 32> source_metadata_digest{};
    };
    struct PendingProjection {
        // Keep construction explicit for optional trait checks on Clang/libstdc++.
        PendingProjection() {}
        ExecProjectionReservation reservation;
        ExecProjectionStatus result{ExecProjectionStatus::kResourceLimit};
        bool replace_existing_node{false};
        bool add_parent_edge{false};
        bool replace_parent_node_id{false};
        NodeId entity_id;
        DagNode replacement_node;
        std::string updated_label;
        std::string updated_binary_path;
        std::string updated_parent_node_id;
        StateRisk updated_risk_state{StateRisk::Clean};
        std::uint32_t updated_uid{};
        std::uint32_t updated_parent_pid{};
        bool updated_is_critical_service{};
        bool updated_traversal_uncertainty{};
        CurrentExecState current_state;
        // Node merges require the same cached-hash node representation on libstdc++.
        std::unordered_map<NodeId, DagNode, TransparentStringHash, std::equal_to<>> nodes;
        std::unordered_map<NodeId, CurrentExecState> current;
        std::unordered_map<NodeId, std::vector<NodeId>> revisions;
        std::unordered_map<NodeId, std::vector<NodeId>, TransparentStringHash, std::equal_to<>> adj;
        std::unordered_map<NodeId, std::vector<NodeId>, TransparentStringHash, std::equal_to<>> rev_adj;
        std::unordered_map<NodeId, size_t, TransparentStringHash, std::equal_to<>> in_degree;
        std::array<NodeId, 2> revision_append_keys;
        std::array<NodeId, 2> revision_append_ids;
        std::size_t revision_append_count{};
        DagEdge edge;
        NodeId adjacency_target;
        NodeId reverse_adjacency_source;
        bool update_lifecycle_fields{false};
        NodeId lifecycle_node_id;
        bool set_exit_time{false};
        bool set_uid{false};
        bool set_parent_node_id{false};
        uint64_t lifecycle_exit_time{};
        uint32_t lifecycle_uid{};
        std::string lifecycle_parent_node_id;
        bool mark_projected_history_incomplete{false};
    };
    struct ObservationProjectionPlan {
        std::array<DagNode, 2> nodes;
        std::array<bool, 2> process_nodes{};
        std::size_t node_count{};
        DagEdge edge;
        bool has_edge{};
        bool set_exit_time{};
        bool set_uid{};
        bool set_parent_node_id{};
        uint64_t exit_time{};
        uint32_t uid{};
        std::string parent_node_id;
    };
    [[nodiscard]] ExecProjectionStatus prepare_observation_plan(
        ObservationProjectionPlan&& plan, ExecProjectionReservation& reservation);
    [[nodiscard]] ExecProjectionStatus prepare_projection_impl(
        const ProcessIdentity& identity, const DagNode& event_node,
        const NodeId& immutable_revision_id, uint64_t revision_time_ns,
        uint64_t trusted_now_boottime_ns, ExecProjectionReservation& reservation);
    ObservationAdmissionFailure last_observation_failure_{ObservationAdmissionFailure::None};
    std::unordered_map<NodeId, CurrentExecState> current_exec_by_process_;
    // Bounded by MAX_NODE_CAPACITY. Exact anchors isolate PID reuse; historical
    // revisions remain distinct nodes and are never redirected to a newer exec.
    std::unordered_map<NodeId, std::vector<NodeId>> process_revision_ids_;
    std::unordered_map<NodeId, DagNode, TransparentStringHash, std::equal_to<>> nodes_;
    std::vector<DagEdge> edges_;
    std::unordered_map<NodeId, std::vector<NodeId>, TransparentStringHash, std::equal_to<>> adj_;     // from -> [to]
    std::unordered_map<NodeId, std::vector<NodeId>, TransparentStringHash, std::equal_to<>> rev_adj_; // to -> [from]
    std::unordered_map<NodeId, size_t, TransparentStringHash, std::equal_to<>> in_degree_;
    std::unordered_map<NodeId, std::vector<ParsedSocketConnect>> socket_connects_;
    std::unordered_map<NodeId, std::vector<ParsedFileOpen>> file_opens_;
    std::unordered_map<NodeId, std::vector<ParsedLifecycle>> lifecycles_;
    std::unordered_map<NodeId, std::vector<ParsedMmap>> mmaps_;
    size_t mmap_count_{0};
    std::optional<PendingProjection> pending_projection_;
    uint64_t next_projection_token_{1};
    bool projected_history_incomplete_{false};
    // Reused only by the single writer during metadata digesting. This avoids
    // placing BLAKE3's ~1.8 KiB internal CV stack on every reexec call stack.
    blake3_hasher projection_digest_hasher_{};
    std::array<uint8_t, PROJECTION_METADATA_MAX_BYTES> projection_digest_bytes_{};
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

