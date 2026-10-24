#pragma once

#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <optional>
#include "kargus/assess/dag_engine.hpp"
#include "kargus/assess/typed_service.hpp"

namespace kargus::assess {

/**
 * Standard containment action primitives (Problem 4, Tiers E0–E5).
 * Aligns with proto/kargus/v1/proposal.proto action_type.
 * The meanings require explicit action_translation.hpp conversion; the internal
 * integer values are historical SCM identifiers and DO NOT align with wire IDs.
 */
enum class ContainmentActionType : uint32_t {
    SAFE_HOLD        = 0, // E0: Passive monitoring & forensic capture
    CGROUP_FREEZE    = 1, // E2: Reversible SIGSTOP via cgroup v2 freezer
    RATE_LIMIT       = 2, // E1: Traffic throttling via eBPF token bucket
    NETWORK_ISOLATE  = 3, // E3: Hard packet drop via eBPF LPM trie
    KILL_PROCESS     = 5  // E5: Irreversible SIGKILL (destroys volatile memory)
};

/**
 * Operational structural state of a node within the Pearlian SCM.
 */
enum class NodeStructuralState : uint8_t {
    ACTIVE_RUNNING   = 0,
    FROZEN           = 1,
    RATE_LIMITED     = 2,
    NETWORK_ISOLATED = 3,
    TERMINATED       = 4
};

/**
 * Epistemic guarantee tag attached to consequence predictions (Problem 4 §8.7).
 */
enum class GuaranteeType : uint8_t {
    NONE                     = 0,
    ESTIMATE                 = 1,
    CALIBRATED_PROBABILITY   = 2,
    ROBUST_PROBABILITY_BOUND = 3,
    DETERMINISTIC_BOUND      = 4
};

/**
 * Structural and queuing properties of an endogenous entity in the SCM.
 */
struct SCMNodeProperties {
    std::string id;
    std::string label;
    bool is_critical_service{false};    // PID 1, systemd, sshd, kubelet
    uint32_t replica_count{1};          // Redundancy degree (P3)
    double nominal_service_rate{100.0}; // Requests per second
    double buffer_capacity{500.0};      // Maximum queue capacity
    double current_queue_depth{0.0};    // Current backlog
    bool has_circuit_breaker{false};
    double retry_probability{0.2};      // Client retry rate
};

/**
 * Result of executing Judea Pearl's do(A) graph surgery on the causal DAG.
 */
struct SCMInterventionResult {
    ContainmentActionType action{ContainmentActionType::SAFE_HOLD};
    NodeStructuralState clamped_state{NodeStructuralState::ACTIVE_RUNNING};
    std::vector<std::string> severed_edges;
    std::vector<std::string> reachable_impacted_nodes;
    size_t affected_subgraph_size{0};
    bool violates_critical_invariant{false};
    std::string veto_reason;
};

/**
 * Structural Causal Model Engine (Problem 4, Phase ENG-05 / ENG-07).
 * Implements Pearl's do-calculus graph mutilation G_{\overline{A}} by severing
 * incoming causal mechanisms to the target entity, clamping its state, and
 * computing structural downstream impact without naive node deletion.
 */
class SCMEngine {
public:
    SCMEngine() = default;
    ~SCMEngine() = default;

    /// Registers or updates node structural properties in the SCM arena.
    void register_node_properties(const SCMNodeProperties& props);

    /// Registers a typed service node in the SCM arena.
    void register_typed_service(const TypedServiceNode& node);

    /// Registers a shared resource pool in the SCM arena.
    void register_shared_resource(const SharedResourcePool& pool);

    /// Access to the underlying typed service evaluator.
    [[nodiscard]] const TypedServiceEvaluator& typed_evaluator() const noexcept { return typed_evaluator_; }
    [[nodiscard]] TypedServiceEvaluator& typed_evaluator() noexcept { return typed_evaluator_; }

    /// Retrieves registered node properties if present.
    [[nodiscard]] std::optional<SCMNodeProperties> get_node_properties(const std::string& id) const;

    /// Executes Pearl's do(A) graph surgery:
    /// Constructs G_{\overline{A}} by severing all incoming causal edges to target and clamping its state.
    [[nodiscard]] SCMInterventionResult perform_graph_surgery(
        const CausalDagEngine& dag,
        const std::string& target_node_id,
        ContainmentActionType action
    ) const;

    /// Checks if alternative redundant routes or healthy peer replicas exist (P3, P4).
    [[nodiscard]] bool has_healthy_redundancy(const std::string& target_node_id, uint64_t now = 0) const;

    /// Evaluates if an intervention breaks service quorum (N_alive < ceil((N+1)/2)).
    [[nodiscard]] bool preserves_quorum(const std::string& target_node_id, uint64_t now = 0) const;

    void clear() noexcept;

private:
    std::unordered_map<std::string, SCMNodeProperties> node_props_;
    TypedServiceEvaluator typed_evaluator_;
};

} // namespace kargus::assess
