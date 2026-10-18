#include "kargus/assess/scm_engine.hpp"
#include <queue>
#include <algorithm>

namespace kargus::assess {

void SCMEngine::register_node_properties(const SCMNodeProperties& props) {
    node_props_[props.id] = props;
}

std::optional<SCMNodeProperties> SCMEngine::get_node_properties(const std::string& id) const {
    auto it = node_props_.find(id);
    if (it != node_props_.end()) {
        return it->second;
    }
    return std::nullopt;
}

void SCMEngine::clear() noexcept {
    node_props_.clear();
}

bool SCMEngine::has_healthy_redundancy(const std::string& target_node_id) const {
    auto prop_opt = get_node_properties(target_node_id);
    if (prop_opt.has_value()) {
        return prop_opt->replica_count > 1;
    }
    return false;
}

bool SCMEngine::preserves_quorum(const std::string& target_node_id) const {
    auto prop_opt = get_node_properties(target_node_id);
    if (!prop_opt.has_value() || prop_opt->replica_count <= 1) {
        // Singleton service has no quorum to preserve
        return true;
    }
    uint32_t total = prop_opt->replica_count;
    uint32_t remaining = total - 1;
    uint32_t quorum_needed = (total / 2) + 1;
    return remaining >= quorum_needed;
}

SCMInterventionResult SCMEngine::perform_graph_surgery(
    const CausalDagEngine& dag,
    const std::string& target_node_id,
    ContainmentActionType action
) const {
    SCMInterventionResult result;
    result.action = action;

    auto target_opt = dag.get_node(target_node_id);
    if (!target_opt.has_value()) {
        result.violates_critical_invariant = true;
        result.veto_reason = "Target node does not exist in active causal DAG";
        return result;
    }

    const auto& target_node = *target_opt;

    // Determine clamped structural state under intervention do(A)
    switch (action) {
        case ContainmentActionType::SAFE_HOLD:
            result.clamped_state = NodeStructuralState::ACTIVE_RUNNING;
            break;
        case ContainmentActionType::CGROUP_FREEZE:
            result.clamped_state = NodeStructuralState::FROZEN;
            break;
        case ContainmentActionType::RATE_LIMIT:
            result.clamped_state = NodeStructuralState::RATE_LIMITED;
            break;
        case ContainmentActionType::NETWORK_ISOLATE:
            result.clamped_state = NodeStructuralState::NETWORK_ISOLATED;
            break;
        case ContainmentActionType::KILL_PROCESS:
            result.clamped_state = NodeStructuralState::TERMINATED;
            break;
    }

    // Critical Infrastructure Check (INV-ACT-10, Problem 7)
    // Autonomous disruption of PID 1, systemd, sshd, or designated critical services is strictly vetoed.
    bool is_critical = target_node.is_critical_service;
    auto prop_opt = get_node_properties(target_node_id);
    if (prop_opt.has_value() && prop_opt->is_critical_service) {
        is_critical = true;
    }
    if (target_node.host_pid == 1 || target_node.binary_path == "/lib/systemd/systemd" ||
        target_node.binary_path == "/usr/lib/systemd/systemd" || target_node.label == "systemd") {
        is_critical = true;
    }

    if (is_critical && action != ContainmentActionType::SAFE_HOLD) {
        result.violates_critical_invariant = true;
        result.veto_reason = "Deterministic Shield Veto: Target is protected critical infrastructure (INV-ACT-10)";
        return result;
    }

    // Check Quorum Preservation
    if (!preserves_quorum(target_node_id) && action != ContainmentActionType::SAFE_HOLD) {
        result.violates_critical_invariant = true;
        result.veto_reason = "Quorum Loss Invariant: Intervening on target would violate minimum replica quorum (Problem 4 §7.2)";
        return result;
    }

    // Judea Pearl do(A) Graph Surgery:
    // Sever all incoming directed edges to target node: G_{\overline{A}} = (V, E \ {(u, A) in E})
    std::vector<std::string> parents = dag.get_parents(target_node_id);
    for (const auto& parent : parents) {
        result.severed_edges.push_back(parent + " -> " + target_node_id);
    }

    // If action is non-disruptive (SAFE_HOLD or mild RATE_LIMIT), downstream impact is zero
    if (action == ContainmentActionType::SAFE_HOLD) {
        result.affected_subgraph_size = 0;
        return result;
    }

    // Compute downstream causal consequence under G_{\overline{A}}
    // Collect all reachable descendants from the target node
    std::unordered_set<std::string> descendants;
    std::queue<std::string> q;
    q.push(target_node_id);

    while (!q.empty()) {
        std::string curr = q.front();
        q.pop();

        for (const auto& child : dag.get_children(curr)) {
            if (descendants.find(child) == descendants.end()) {
                descendants.insert(child);
                q.push(child);
            }
        }
    }

    // Check if the target node itself has redundant healthy replicas
    bool target_has_redundancy = has_healthy_redundancy(target_node_id);

    // Evaluate alternative path survivability:
    // For each candidate descendant, check if there exists an alternative path from an active
    // ancestor that does NOT pass through target_node_id.
    std::vector<std::string> strictly_impacted;

    for (const auto& desc_id : descendants) {
        // If the intervened target has healthy replicas, load can be absorbed without breaking the descendant
        if (target_has_redundancy) {
            continue;
        }

        // Check if desc_id has any parent outside the intervened subgraph
        bool has_external_parent = false;
        for (const auto& p : dag.get_parents(desc_id)) {
            if (p != target_node_id && descendants.find(p) == descendants.end()) {
                has_external_parent = true;
                break;
            }
        }

        if (!has_external_parent) {
            strictly_impacted.push_back(desc_id);
        }
    }

    // Add target node itself to impacted set
    result.reachable_impacted_nodes.push_back(target_node_id);
    for (const auto& impacted : strictly_impacted) {
        result.reachable_impacted_nodes.push_back(impacted);
    }
    result.affected_subgraph_size = result.reachable_impacted_nodes.size();

    // Verify if any strictly impacted downstream node is a critical service
    for (const auto& impacted_id : strictly_impacted) {
        auto node_meta = dag.get_node(impacted_id);
        if (node_meta.has_value() && node_meta->is_critical_service) {
            result.violates_critical_invariant = true;
            result.veto_reason = "Deterministic Shield Veto: Cascading containment reaches critical service: " + impacted_id;
            break;
        }
    }

    return result;
}

} // namespace kargus::assess
