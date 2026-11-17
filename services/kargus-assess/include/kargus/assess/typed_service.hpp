#pragma once

#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <optional>
#include <cmath>
#include "kargus/assess/dag_engine.hpp"

namespace kargus::assess {

/**
 * Model version identifying the typed SCM consequence evaluation engine.
 */
inline constexpr const char* SCM_TYPED_MODEL_VERSION = "SCM-v2.1.0-TYPED";

/**
 * Provenance source for SCM telemetry, topology, and parameters.
 */
enum class ProvenanceSource : uint8_t {
    UNKNOWN    = 0,
    MEASURED   = 1, // Live telemetry (eBPF probes, socket metrics, cgroup counters)
    CONFIGURED = 2, // Declarative deployment manifest or SLA contract
    INFERRED   = 3  // Graph-derived or causal inference (carries uncertainty)
};

inline const char* provenance_source_to_string(ProvenanceSource src) noexcept {
    switch (src) {
        case ProvenanceSource::MEASURED:   return "MEASURED";
        case ProvenanceSource::CONFIGURED: return "CONFIGURED";
        case ProvenanceSource::INFERRED:   return "INFERRED";
        default:                           return "UNKNOWN";
    }
}

/**
 * Parameter with provenance, acquisition timestamp, and freshness validity window.
 * Invariant: Never fill missing parameters with safe-looking defaults.
 */
template <typename T>
struct ProvenanceValue {
    T value{};
    ProvenanceSource source{ProvenanceSource::UNKNOWN};
    uint64_t acquired_timestamp_ns{0};
    uint64_t freshness_window_ns{0}; // 0 = invalid window
    bool is_present{false};

    ProvenanceValue() = default;
    ProvenanceValue(T val, ProvenanceSource src, uint64_t acquired_ns, uint64_t window_ns)
        : value(std::move(val)), source(src),
          acquired_timestamp_ns(acquired_ns), freshness_window_ns(window_ns),
          is_present(true) {}

    [[nodiscard]] bool is_fresh(uint64_t current_time_ns) const noexcept {
        if (!is_present || source == ProvenanceSource::UNKNOWN) return false;
        if (freshness_window_ns == 0) return false;
        if (current_time_ns < acquired_timestamp_ns) return false; // Inverted timestamp
        return (current_time_ns - acquired_timestamp_ns) <= freshness_window_ns;
    }
};

/**
 * Typed classification of microservice dependencies (Problem 4 §7.2, ADR-0023).
 */
enum class ServiceDependencyType : uint8_t {
    SERIAL_CHAIN       = 0, // Mandatory serial / AND dependency: x_v = min_{u in req(v)} x_u
    PARALLEL_REDUNDANT = 1, // Parallel active-active redundancy / OR: requires spare healthy capacity
    QUORUM_CONSENSUS   = 2, // k-of-n consensus pool: x_v = 1[sum x_u >= k]
    SHARED_RESOURCE    = 3, // Shared resource contention: sum L_u + L_bkg <= C_pool
    UNSUPPORTED        = 4  // Ambiguous, uncalibrated, or OS-lineage-only relation
};

inline const char* dependency_type_to_string(ServiceDependencyType dep) noexcept {
    switch (dep) {
        case ServiceDependencyType::SERIAL_CHAIN:       return "SERIAL_CHAIN";
        case ServiceDependencyType::PARALLEL_REDUNDANT: return "PARALLEL_REDUNDANT";
        case ServiceDependencyType::QUORUM_CONSENSUS:   return "QUORUM_CONSENSUS";
        case ServiceDependencyType::SHARED_RESOURCE:    return "SHARED_RESOURCE";
        default:                                        return "UNSUPPORTED";
    }
}

/**
 * Service criticality tiers governing invariant enforcement.
 */
enum class ServiceCriticality : uint8_t {
    BEST_EFFORT            = 0,
    BUSINESS_IMPORTANT     = 1,
    BUSINESS_CRITICAL      = 2,
    CRITICAL_CONTROL_PLANE = 3 // PID 1, systemd, kubelet, etcd leader
};

/**
 * Assessment completeness status enforcing honest bounding and non-escalation.
 */
enum class AssessmentCompleteness : uint8_t {
    COMPLETE                  = 0,
    INSUFFICIENT_PROVENANCE   = 1, // Missing parameter (refuses default filling)
    STALE_INPUTS              = 2, // Freshness window expired
    UNSUPPORTED_TOPOLOGY      = 3, // Unsupported dependency structure
    OS_LINEAGE_REJECTED       = 4, // OS lineage wrongly supplied as service causation
    CRITICAL_INVARIANT_BROKEN = 5,
    UNKNOWN_ERROR             = 6
};

inline const char* completeness_to_string(AssessmentCompleteness comp) noexcept {
    switch (comp) {
        case AssessmentCompleteness::COMPLETE:                  return "COMPLETE";
        case AssessmentCompleteness::INSUFFICIENT_PROVENANCE:   return "INSUFFICIENT_PROVENANCE";
        case AssessmentCompleteness::STALE_INPUTS:              return "STALE_INPUTS";
        case AssessmentCompleteness::UNSUPPORTED_TOPOLOGY:      return "UNSUPPORTED_TOPOLOGY";
        case AssessmentCompleteness::OS_LINEAGE_REJECTED:       return "OS_LINEAGE_REJECTED";
        case AssessmentCompleteness::CRITICAL_INVARIANT_BROKEN: return "CRITICAL_INVARIANT_BROKEN";
        default:                                                return "UNKNOWN_ERROR";
    }
}

/**
 * Measured operational state and capacity of an individual service replica.
 * Invariant: Replica count is NEVER proof of spare healthy capacity.
 */
struct ReplicaState {
    std::string replica_id;
    ProvenanceValue<bool> is_alive;
    ProvenanceValue<bool> is_healthy;
    ProvenanceValue<double> current_load_rps;
    ProvenanceValue<double> max_capacity_rps;

    [[nodiscard]] bool has_valid_provenance(uint64_t now) const noexcept {
        return is_alive.is_fresh(now) &&
               is_healthy.is_fresh(now) &&
               current_load_rps.is_fresh(now) &&
               max_capacity_rps.is_fresh(now);
    }

    [[nodiscard]] bool is_operational_and_healthy(uint64_t now) const noexcept {
        return has_valid_provenance(now) &&
               is_alive.value &&
               is_healthy.value &&
               max_capacity_rps.value > 0.0;
    }

    [[nodiscard]] double spare_capacity(uint64_t now) const noexcept {
        if (!is_operational_and_healthy(now)) return 0.0;
        double spare = max_capacity_rps.value - current_load_rps.value;
        return (spare > 0.0) ? spare : 0.0;
    }

    [[nodiscard]] double utilization(uint64_t now) const noexcept {
        if (!is_operational_and_healthy(now) || max_capacity_rps.value <= 0.0) return 1.0;
        return current_load_rps.value / max_capacity_rps.value;
    }
};

/**
 * Shared resource pool definition (e.g. database connection pool, NIC bandwidth).
 */
struct SharedResourcePool {
    std::string id;
    std::string label;
    ProvenanceValue<double> total_capacity;
    ProvenanceValue<double> background_load;
    std::vector<std::string> consumer_service_ids;

    [[nodiscard]] bool has_valid_provenance(uint64_t now) const noexcept {
        return total_capacity.is_fresh(now) && background_load.is_fresh(now);
    }
};

/**
 * Typed microservice entity in the SCM.
 */
struct TypedServiceNode {
    std::string id;
    std::string label;
    ServiceCriticality criticality{ServiceCriticality::BEST_EFFORT};

    // Capacity & Queuing
    ProvenanceValue<double> aggregate_capacity_rps;
    ProvenanceValue<double> nominal_arrival_rate_rps;
    ProvenanceValue<double> current_queue_depth;
    ProvenanceValue<double> max_queue_capacity;

    // Retries
    ProvenanceValue<double> retry_probability;      // r in [0, 1)
    ProvenanceValue<uint32_t> max_retry_attempts;   // K

    // Replicas & Redundancy
    std::vector<ReplicaState> replicas;
    uint32_t quorum_k{0}; // Minimum healthy replicas needed if quorum consensus

    // Shared Resource Binding
    std::vector<std::string> shared_resource_ids;

    // Uncertainty interval bounds
    double arrival_uncertainty_interval{0.0}; // +/- delta
    double capacity_uncertainty_interval{0.0}; // +/- delta

    [[nodiscard]] AssessmentCompleteness validate_provenance(uint64_t now) const noexcept {
        if (!aggregate_capacity_rps.is_present || !nominal_arrival_rate_rps.is_present ||
            !current_queue_depth.is_present || !max_queue_capacity.is_present ||
            !retry_probability.is_present || !max_retry_attempts.is_present) {
            return AssessmentCompleteness::INSUFFICIENT_PROVENANCE;
        }

        if (!aggregate_capacity_rps.is_fresh(now) || !nominal_arrival_rate_rps.is_fresh(now) ||
            !current_queue_depth.is_fresh(now) || !max_queue_capacity.is_fresh(now) ||
            !retry_probability.is_fresh(now) || !max_retry_attempts.is_fresh(now)) {
            return AssessmentCompleteness::STALE_INPUTS;
        }

        for (const auto& rep : replicas) {
            if (!rep.has_valid_provenance(now)) {
                return AssessmentCompleteness::STALE_INPUTS;
            }
        }

        return AssessmentCompleteness::COMPLETE;
    }
};

/**
 * Typed dependency edge connecting service nodes.
 */
struct TypedServiceEdge {
    std::string source_id;
    std::string target_id;
    ServiceDependencyType dependency_type{ServiceDependencyType::SERIAL_CHAIN};

    ProvenanceSource provenance{ProvenanceSource::UNKNOWN};
    uint64_t acquired_timestamp_ns{0};
    uint64_t freshness_window_ns{0};
    bool is_os_lineage{false}; // MUST NOT be true for service causation!
    double traffic_weight{1.0};

    [[nodiscard]] bool is_valid_service_causation(uint64_t now) const noexcept {
        if (is_os_lineage) return false; // Hard rejection of OS lineage
        if (dependency_type == ServiceDependencyType::UNSUPPORTED) return false;
        if (provenance == ProvenanceSource::UNKNOWN) return false;
        if (freshness_window_ns == 0) return false;
        if (now < acquired_timestamp_ns) return false;
        return (now - acquired_timestamp_ns) <= freshness_window_ns;
    }
};

/**
 * Analytical outcome of evaluating consequence on a typed service topology.
 */
struct ServiceAssessmentResult {
    AssessmentCompleteness completeness{AssessmentCompleteness::COMPLETE};
    std::string analytical_model_version{SCM_TYPED_MODEL_VERSION};
    bool action_allowed{true};
    bool is_executable{true};
    bool requires_human_override{false};
    bool redundancy_absorbed{false};
    bool quorum_preserved{true};
    bool pool_saturated{false};
    double outage_score{0.0}; // [0.0, 1.0]
    double downstream_loss_fraction{0.0};
    double retry_multiplier{1.0};
    double time_to_overflow_sec{-1.0};
    std::vector<std::string> impacted_service_ids;
    std::vector<std::string> collateral_starvation_ids;
    std::string reason;
};

/**
 * DAG View Adapter extracting verified microservice dependency graphs from CausalDagEngine.
 * Enforces strict boundary: OS fork/clone lineage is rejected from service causation.
 */
class DagViewAdapter {
public:
    static AssessmentCompleteness extract_service_edges(
        const CausalDagEngine& dag,
        uint64_t now,
        std::vector<TypedServiceEdge>& out_edges
    );
    // Declarations carry their own type, provenance and acquisition/validity.
    // Observed lineage, files and endpoints never populate these inputs.
    static AssessmentCompleteness extract_service_edges(
        const CausalDagEngine& dag, uint64_t now,
        std::span<const TypedServiceEdge> declarations,
        std::vector<TypedServiceEdge>& out_edges);
};

/**
 * Closed-form analytical evaluator for typed service equations.
 */
class TypedServiceEvaluator {
public:
    TypedServiceEvaluator() = default;
    ~TypedServiceEvaluator() = default;

    /// Registers a typed service node in the SCM arena
    void register_service_node(const TypedServiceNode& node);

    /// Registers a shared resource pool
    void register_shared_resource(const SharedResourcePool& pool);

    /// Retrieves registered service node
    [[nodiscard]] std::optional<TypedServiceNode> get_service_node(const std::string& id) const;

    /// Retrieves service node by service/pool ID or by contained replica ID
    [[nodiscard]] std::optional<TypedServiceNode> find_service_node_by_replica_or_id(const std::string& id) const;

    /// Computes finite retry amplification multiplier: E[N] = (1 - r^K) / (1 - r)
    [[nodiscard]] static double compute_retry_multiplier(double retry_prob, uint32_t max_retries) noexcept;

    /// Evaluates serial chain (AND) dependency impact
    [[nodiscard]] ServiceAssessmentResult evaluate_serial_chain(
        const std::string& target_service_id,
        const std::vector<TypedServiceEdge>& edges,
        uint64_t now
    ) const;

    /// Evaluates redundant active-active pool impact (verifying real spare healthy capacity)
    [[nodiscard]] ServiceAssessmentResult evaluate_redundant_pool(
        const std::string& pool_service_id,
        const std::string& target_replica_id,
        uint64_t now
    ) const;

    /// Evaluates quorum consensus pool impact (k-of-n)
    [[nodiscard]] ServiceAssessmentResult evaluate_quorum_consensus(
        const std::string& cluster_service_id,
        const std::string& target_replica_id,
        uint64_t now
    ) const;

    /// Evaluates shared resource pool saturation under containment-induced traffic perturbation
    [[nodiscard]] ServiceAssessmentResult evaluate_shared_resource(
        const std::string& target_service_id,
        bool triggers_retry_spiral,
        uint64_t now
    ) const;

    /// Evaluates complete service assessment for a scenario
    [[nodiscard]] ServiceAssessmentResult evaluate_scenario(
        const std::string& target_service_or_replica_id,
        const std::string& target_pool_id,
        ServiceDependencyType dep_type,
        const std::vector<TypedServiceEdge>& edges,
        bool triggers_retry_spiral,
        uint64_t now
    ) const;

    void clear() noexcept;

private:
    std::unordered_map<std::string, TypedServiceNode> service_nodes_;
    std::unordered_map<std::string, SharedResourcePool> shared_resources_;
};

} // namespace kargus::assess
