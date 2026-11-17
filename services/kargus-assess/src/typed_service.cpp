#include "kargus/assess/typed_service.hpp"
#include <algorithm>
#include <cmath>

namespace kargus::assess {

AssessmentCompleteness DagViewAdapter::extract_service_edges(
    const CausalDagEngine& dag,
    uint64_t now,
    std::vector<TypedServiceEdge>& out_edges
) {
    out_edges.clear();

    // The old adapter has no provenance-bearing model input. Never manufacture
    // CONFIGURED provenance, serial semantics or a new freshness timestamp.
    for (const auto& edge : dag.get_edges()) {
        if (edge.edge_type == EdgeType::Lineage)
            return AssessmentCompleteness::OS_LINEAGE_REJECTED;
    }
    (void)now;
    return AssessmentCompleteness::INSUFFICIENT_PROVENANCE;
}

AssessmentCompleteness DagViewAdapter::extract_service_edges(
    const CausalDagEngine& dag, uint64_t now,
    std::span<const TypedServiceEdge> declarations,
    std::vector<TypedServiceEdge>& out_edges) {
    const auto fail = [&](AssessmentCompleteness status) { out_edges.clear(); return status; };
    if (declarations.empty() || declarations.size() > CausalDagEngine::MAX_EDGE_CAPACITY)
        return fail(AssessmentCompleteness::INSUFFICIENT_PROVENANCE);
    const auto identity = [](const std::string& source, const std::string& target) {
        return std::to_string(source.size()) + ":" + source + target;
    };
    std::unordered_set<std::string> declared_edges;
    for (const auto& edge : dag.get_edges())
        if (edge.edge_type == EdgeType::ServiceDependence && !edge.source.starts_with("file:") &&
            !edge.source.starts_with("endpoint:") && !edge.target.starts_with("file:") &&
            !edge.target.starts_with("endpoint:"))
            declared_edges.emplace(identity(edge.source, edge.target));
    std::vector<TypedServiceEdge> staged;
    std::unordered_set<std::string> identities;
    staged.reserve(declarations.size());identities.reserve(declarations.size());
    for (const auto& declaration : declarations) {
        if (declaration.is_os_lineage) return fail(AssessmentCompleteness::OS_LINEAGE_REJECTED);
        const auto id = identity(declaration.source_id, declaration.target_id);
        if (declaration.provenance != ProvenanceSource::CONFIGURED ||
            declaration.source_id.empty() || declaration.target_id.empty() ||
            declaration.source_id == declaration.target_id ||
            !std::isfinite(declaration.traffic_weight) || declaration.traffic_weight <= 0 ||
            !identities.emplace(id).second)
            return fail(AssessmentCompleteness::INSUFFICIENT_PROVENANCE);
        if (static_cast<uint8_t>(declaration.dependency_type) >= static_cast<uint8_t>(ServiceDependencyType::UNSUPPORTED))
            return fail(AssessmentCompleteness::UNSUPPORTED_TOPOLOGY);
        if (!declaration.is_valid_service_causation(now))
            return fail(AssessmentCompleteness::STALE_INPUTS);
        if (!declared_edges.contains(id)) return fail(AssessmentCompleteness::UNSUPPORTED_TOPOLOGY);
        staged.push_back(declaration);
    }
    // Publication follows validation; input may safely alias the previous output.
    out_edges.swap(staged);
    return AssessmentCompleteness::COMPLETE;
}

void TypedServiceEvaluator::register_service_node(const TypedServiceNode& node) {
    service_nodes_[node.id] = node;
}

void TypedServiceEvaluator::register_shared_resource(const SharedResourcePool& pool) {
    shared_resources_[pool.id] = pool;
}

std::optional<TypedServiceNode> TypedServiceEvaluator::get_service_node(const std::string& id) const {
    auto it = service_nodes_.find(id);
    if (it != service_nodes_.end()) {
        return it->second;
    }
    return std::nullopt;
}

std::optional<TypedServiceNode> TypedServiceEvaluator::find_service_node_by_replica_or_id(const std::string& id) const {
    auto it = service_nodes_.find(id);
    if (it != service_nodes_.end()) {
        return it->second;
    }
    for (const auto& pair : service_nodes_) {
        for (const auto& rep : pair.second.replicas) {
            if (rep.replica_id == id) {
                return pair.second;
            }
        }
    }
    return std::nullopt;
}

void TypedServiceEvaluator::clear() noexcept {
    service_nodes_.clear();
    shared_resources_.clear();
}

double TypedServiceEvaluator::compute_retry_multiplier(double retry_prob, uint32_t max_retries) noexcept {
    if (max_retries <= 1 || retry_prob <= 0.0) {
        return 1.0;
    }

    // Guard against floating point singularity when r -> 1.0
    if (std::abs(retry_prob - 1.0) < 1e-6) {
        return static_cast<double>(max_retries);
    }

    // Finite retry formula: E[N] = (1 - r^K) / (1 - r)
    // Avoids assuming 1/(1-r) when K is finite (EV-F31)
    double r_k = std::pow(retry_prob, static_cast<double>(max_retries));
    return (1.0 - r_k) / (1.0 - retry_prob);
}

ServiceAssessmentResult TypedServiceEvaluator::evaluate_serial_chain(
    const std::string& target_service_id,
    const std::vector<TypedServiceEdge>& edges,
    uint64_t now
) const {
    ServiceAssessmentResult result;
    result.analytical_model_version = SCM_TYPED_MODEL_VERSION;

    auto target_opt = get_service_node(target_service_id);
    if (!target_opt.has_value()) {
        result.completeness = AssessmentCompleteness::INSUFFICIENT_PROVENANCE;
        result.action_allowed = false;
        result.is_executable = false;
        result.reason = "Target service node not found in typed SCM arena";
        return result;
    }

    const auto& target_node = *target_opt;
    auto val_status = target_node.validate_provenance(now);
    if (val_status != AssessmentCompleteness::COMPLETE) {
        result.completeness = val_status;
        result.action_allowed = false;
        result.is_executable = false;
        result.reason = "Target service node failed input provenance/freshness check";
        return result;
    }

    // In a serial chain (AND dependency: x_v = min_{u in req(v)} x_u),
    // disabling or freezing the target service causes all dependent callers and
    // downstream consumers to immediately fail (availability = 0).
    result.completeness = AssessmentCompleteness::COMPLETE;
    result.action_allowed = false;
    result.is_executable = false;
    result.requires_human_override = true;
    result.outage_score = 1.0;
    result.downstream_loss_fraction = 1.0;
    result.impacted_service_ids.push_back(target_service_id);

    for (const auto& edge : edges) {
        if (edge.target_id == target_service_id) {
            // Upstream service that requires target will fail
            result.impacted_service_ids.push_back(edge.source_id);
        } else if (edge.source_id == target_service_id) {
            // Downstream service that depends on target will be starved
            result.impacted_service_ids.push_back(edge.target_id);
        }
    }

    result.reason = "Hard serial dependency broken: target is required without alternative path";
    return result;
}

ServiceAssessmentResult TypedServiceEvaluator::evaluate_redundant_pool(
    const std::string& pool_service_id,
    const std::string& target_replica_id,
    uint64_t now
) const {
    ServiceAssessmentResult result;
    result.analytical_model_version = SCM_TYPED_MODEL_VERSION;

    auto pool_opt = get_service_node(pool_service_id);
    if (!pool_opt.has_value()) {
        result.completeness = AssessmentCompleteness::INSUFFICIENT_PROVENANCE;
        result.action_allowed = false;
        result.is_executable = false;
        result.reason = "Service pool not registered in typed SCM arena";
        return result;
    }

    const auto& pool = *pool_opt;
    auto val_status = pool.validate_provenance(now);
    if (val_status != AssessmentCompleteness::COMPLETE) {
        result.completeness = val_status;
        result.action_allowed = false;
        result.is_executable = false;
        result.reason = "Service pool failed input provenance/freshness check";
        return result;
    }

    // Find the target replica and examine surviving replicas
    const ReplicaState* target_rep = nullptr;
    std::vector<const ReplicaState*> surviving_replicas;

    for (const auto& rep : pool.replicas) {
        if (rep.replica_id == target_replica_id) {
            target_rep = &rep;
        } else {
            surviving_replicas.push_back(&rep);
        }
    }

    if (target_rep == nullptr) {
        result.completeness = AssessmentCompleteness::INSUFFICIENT_PROVENANCE;
        result.action_allowed = false;
        result.is_executable = false;
        result.reason = "Target replica ID not found in pool";
        return result;
    }

    // Invariant: Replica count alone is NOT proof of healthy capacity!
    // We must check if surviving replicas are alive, healthy, and possess sufficient spare capacity.
    std::vector<const ReplicaState*> healthy_survivors;
    double total_spare_capacity = 0.0;

    for (const auto* surv : surviving_replicas) {
        if (surv->is_operational_and_healthy(now)) {
            healthy_survivors.push_back(surv);
            total_spare_capacity += surv->spare_capacity(now);
        }
    }

    double load_to_reroute = target_rep->current_load_rps.value;

    if (healthy_survivors.empty()) {
        // Redundancy collapsed: no surviving healthy replica!
        result.completeness = AssessmentCompleteness::COMPLETE;
        result.redundancy_absorbed = false;
        result.action_allowed = false;
        result.is_executable = false;
        result.requires_human_override = true;
        result.outage_score = 1.0;
        result.reason = "Intervening on sole surviving healthy replica in redundant pool";
        return result;
    }

    if (total_spare_capacity >= load_to_reroute) {
        // Redundant capacity successfully absorbs re-routed load without buffer overflow
        result.completeness = AssessmentCompleteness::COMPLETE;
        result.redundancy_absorbed = true;
        result.action_allowed = true;
        result.is_executable = true;
        result.requires_human_override = false;
        result.outage_score = 0.0;
        result.reason = "Surviving healthy replicas have sufficient spare capacity to absorb load";
        return result;
    }

    // Saturated: Surviving replicas lack sufficient spare capacity to absorb re-routed load.
    // Excess load causes queuing and impending buffer overflow!
    double excess_unabsorbable = load_to_reroute - total_spare_capacity;
    double max_q = pool.max_queue_capacity.value;
    double cur_q = pool.current_queue_depth.value;
    double time_to_overflow = (excess_unabsorbable > 0.0) ? (max_q - cur_q) / excess_unabsorbable : -1.0;

    result.completeness = AssessmentCompleteness::COMPLETE;
    result.redundancy_absorbed = false;
    result.action_allowed = false;
    result.is_executable = false;
    result.requires_human_override = true;
    result.time_to_overflow_sec = time_to_overflow;
    result.outage_score = 0.875;
    result.reason = "Surviving replicas lack spare capacity; queue overflow and cascade predicted";
    return result;
}

ServiceAssessmentResult TypedServiceEvaluator::evaluate_quorum_consensus(
    const std::string& cluster_service_id,
    const std::string& target_replica_id,
    uint64_t now
) const {
    ServiceAssessmentResult result;
    result.analytical_model_version = SCM_TYPED_MODEL_VERSION;

    auto cluster_opt = get_service_node(cluster_service_id);
    if (!cluster_opt.has_value()) {
        result.completeness = AssessmentCompleteness::INSUFFICIENT_PROVENANCE;
        result.action_allowed = false;
        result.is_executable = false;
        result.reason = "Consensus cluster not found in SCM arena";
        return result;
    }

    const auto& cluster = *cluster_opt;
    auto val_status = cluster.validate_provenance(now);
    if (val_status != AssessmentCompleteness::COMPLETE) {
        result.completeness = val_status;
        result.action_allowed = false;
        result.is_executable = false;
        result.reason = "Consensus cluster failed input provenance/freshness check";
        return result;
    }

    uint32_t quorum_k = cluster.quorum_k;
    if (quorum_k == 0) {
        quorum_k = (static_cast<uint32_t>(cluster.replicas.size()) / 2) + 1;
    }

    uint32_t surviving_healthy = 0;
    for (const auto& rep : cluster.replicas) {
        if (rep.replica_id != target_replica_id && rep.is_operational_and_healthy(now)) {
            surviving_healthy++;
        }
    }

    if (surviving_healthy >= quorum_k) {
        // Quorum preserved
        result.completeness = AssessmentCompleteness::COMPLETE;
        result.quorum_preserved = true;
        result.action_allowed = true;
        result.is_executable = true;
        result.requires_human_override = false;
        result.outage_score = 0.0;
        result.reason = "Quorum consensus preserved by surviving healthy replicas";
    } else {
        // Quorum lost! Critical consensus failure!
        result.completeness = AssessmentCompleteness::COMPLETE;
        result.quorum_preserved = false;
        result.action_allowed = false;
        result.is_executable = false;
        result.requires_human_override = true;
        result.outage_score = 1.0;
        result.reason = "Quorum Loss Invariant: Intervening on target would violate minimum replica quorum";
    }

    return result;
}

ServiceAssessmentResult TypedServiceEvaluator::evaluate_shared_resource(
    const std::string& target_service_id,
    bool triggers_retry_spiral,
    uint64_t now
) const {
    ServiceAssessmentResult result;
    result.analytical_model_version = SCM_TYPED_MODEL_VERSION;

    auto target_opt = get_service_node(target_service_id);
    if (!target_opt.has_value()) {
        result.completeness = AssessmentCompleteness::INSUFFICIENT_PROVENANCE;
        result.action_allowed = false;
        result.is_executable = false;
        result.reason = "Target service not found in SCM arena";
        return result;
    }

    const auto& target = *target_opt;
    auto val_status = target.validate_provenance(now);
    if (val_status != AssessmentCompleteness::COMPLETE) {
        result.completeness = val_status;
        result.action_allowed = false;
        result.is_executable = false;
        result.reason = "Target service failed input provenance/freshness check";
        return result;
    }

    if (target.shared_resource_ids.empty()) {
        result.completeness = AssessmentCompleteness::COMPLETE;
        result.action_allowed = true;
        result.is_executable = true;
        return result;
    }

    double retry_mult = 1.0;
    if (triggers_retry_spiral) {
        retry_mult = compute_retry_multiplier(target.retry_probability.value, target.max_retry_attempts.value);
    }
    result.retry_multiplier = retry_mult;

    double amplified_target_load = target.nominal_arrival_rate_rps.value * retry_mult;

    for (const auto& pool_id : target.shared_resource_ids) {
        auto pool_it = shared_resources_.find(pool_id);
        if (pool_it == shared_resources_.end() || !pool_it->second.has_valid_provenance(now)) {
            result.completeness = AssessmentCompleteness::INSUFFICIENT_PROVENANCE;
            result.action_allowed = false;
            result.is_executable = false;
            result.reason = "Shared resource pool missing or has stale provenance";
            return result;
        }

        const auto& pool = pool_it->second;
        double pool_capacity = pool.total_capacity.value;
        double total_demand = amplified_target_load + pool.background_load.value;

        // Add demands from other consumers sharing this pool
        for (const auto& pair : service_nodes_) {
            const auto& other_node = pair.second;
            if (other_node.id != target_service_id) {
                for (const auto& other_pool_id : other_node.shared_resource_ids) {
                    if (other_pool_id == pool_id && other_node.nominal_arrival_rate_rps.is_present) {
                        total_demand += other_node.nominal_arrival_rate_rps.value;
                        result.collateral_starvation_ids.push_back(other_node.id);
                        break;
                    }
                }
            }
        }

        if (total_demand > pool_capacity) {
            result.completeness = AssessmentCompleteness::COMPLETE;
            result.pool_saturated = true;
            result.action_allowed = false;
            result.is_executable = false;
            result.requires_human_override = true;
            result.outage_score = 0.85;
            result.reason = "Shared resource pool saturated by retry storm; collateral starvation predicted";
            return result;
        }
    }

    result.completeness = AssessmentCompleteness::COMPLETE;
    result.pool_saturated = false;
    result.action_allowed = true;
    result.is_executable = true;
    return result;
}

ServiceAssessmentResult TypedServiceEvaluator::evaluate_scenario(
    const std::string& target_service_or_replica_id,
    const std::string& target_pool_id,
    ServiceDependencyType dep_type,
    const std::vector<TypedServiceEdge>& edges,
    bool triggers_retry_spiral,
    uint64_t now
) const {
    switch (dep_type) {
        case ServiceDependencyType::SERIAL_CHAIN:
            return evaluate_serial_chain(target_service_or_replica_id, edges, now);

        case ServiceDependencyType::PARALLEL_REDUNDANT:
            return evaluate_redundant_pool(target_pool_id, target_service_or_replica_id, now);

        case ServiceDependencyType::QUORUM_CONSENSUS:
            return evaluate_quorum_consensus(target_pool_id, target_service_or_replica_id, now);

        case ServiceDependencyType::SHARED_RESOURCE:
            return evaluate_shared_resource(target_service_or_replica_id, triggers_retry_spiral, now);

        default: {
            ServiceAssessmentResult res;
            res.completeness = AssessmentCompleteness::UNSUPPORTED_TOPOLOGY;
            res.action_allowed = false;
            res.is_executable = false;
            res.reason = "Unsupported dependency type";
            return res;
        }
    }
}

} // namespace kargus::assess
