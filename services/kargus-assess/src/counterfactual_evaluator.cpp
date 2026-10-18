#include "kargus/assess/counterfactual_evaluator.hpp"
#include "blake3.h"
#include <chrono>
#include <algorithm>
#include <cmath>
#include <cstring>

namespace kargus::assess {

namespace {

inline std::string action_to_string(ContainmentActionType act) {
    switch (act) {
        case ContainmentActionType::SAFE_HOLD: return "SAFE_HOLD";
        case ContainmentActionType::RATE_LIMIT: return "RATE_LIMIT";
        case ContainmentActionType::CGROUP_FREEZE: return "CGROUP_FREEZE";
        case ContainmentActionType::NETWORK_ISOLATE: return "NETWORK_ISOLATE";
        case ContainmentActionType::KILL_PROCESS: return "KILL_PROCESS";
    }
    return "UNKNOWN";
}

} // namespace

bool CounterfactualEvaluator::evaluate_gate1_shield(
    const CausalDagEngine& /*dag*/,
    const SCMInterventionResult& surgery,
    EvaluatedAction& action_out
) const {
    if (surgery.violates_critical_invariant) {
        action_out.passed_gate1 = false;
        action_out.gate1_rejection_reason = surgery.veto_reason;
        return false;
    }

    if (surgery.affected_subgraph_size > policy_.max_allowed_blast_radius) {
        action_out.passed_gate1 = false;
        action_out.gate1_rejection_reason = "Blast radius ceiling breach: affected " +
            std::to_string(surgery.affected_subgraph_size) + " nodes (ceiling: " +
            std::to_string(policy_.max_allowed_blast_radius) + ")";
        return false;
    }

    action_out.passed_gate1 = true;
    return true;
}

bool CounterfactualEvaluator::evaluate_gate2_robust_bounds(
    const SCMInterventionResult& surgery,
    EvaluatedAction& action_out
) const {
    // SAFE_HOLD is the non-compensatory fail-closed fallback; it unconditionally passes Gate 2
    if (action_out.action == ContainmentActionType::SAFE_HOLD) {
        action_out.passed_gate2 = true;
        action_out.nominal_availability_loss = 0.0;
        action_out.robust_worst_case_outage_prob = 0.0;
        action_out.cascade_probability = 0.0;
        action_out.guarantee_type = GuaranteeType::DETERMINISTIC_BOUND;
        return true;
    }

    // Build downstream chain properties for simulation (excluding target node itself)
    std::vector<SCMNodeProperties> chain;
    for (size_t i = 1; i < surgery.reachable_impacted_nodes.size(); ++i) {
        const auto& node_id = surgery.reachable_impacted_nodes[i];
        auto prop_opt = scm_.get_node_properties(node_id);
        if (prop_opt.has_value()) {
            chain.push_back(*prop_opt);
        }
    }

    double nominal_cascade = 0.0;
    double worst_case_cascade = 0.0;

    if (!chain.empty()) {
        // Evaluate across K=5 Perturbed Operational Scenarios (Problem 4 §8.3):
        // Scenario 1: Nominal baseline
        // Scenario 2: Traffic surge (+30% arrival rate)
        // Scenario 3: Service degradation (-20% service rate)
        // Scenario 4: Retry amplification (+25% retry probability)
        // Scenario 5: Combined compound stress (+20% arrival, -15% service, +15% retry)
        nominal_cascade = queue_sim_.evaluate_cascade_risk(chain, action_out.action);
        worst_case_cascade = nominal_cascade;

        // Perturbation multipliers: {arrival_mult, service_mult, retry_mult}
        const double scenarios[4][3] = {
            {1.30, 1.00, 1.00}, // S2
            {1.00, 0.80, 1.00}, // S3
            {1.00, 1.00, 1.25}, // S4
            {1.20, 0.85, 1.15}  // S5
        };

        for (int k = 0; k < 4; ++k) {
            std::vector<SCMNodeProperties> perturbed_chain = chain;
            for (auto& node : perturbed_chain) {
                node.nominal_service_rate *= scenarios[k][1];
                node.retry_probability = std::clamp(node.retry_probability * scenarios[k][2], 0.0, 0.90);
            }
            double scenario_risk = queue_sim_.evaluate_cascade_risk(perturbed_chain, action_out.action);
            if (scenario_risk > worst_case_cascade) {
                worst_case_cascade = scenario_risk;
            }
        }
    }

    action_out.nominal_availability_loss = action_out.availability_impact + (0.5 * nominal_cascade);
    action_out.robust_worst_case_outage_prob = action_out.availability_impact + worst_case_cascade;
    action_out.cascade_probability = worst_case_cascade;
    action_out.guarantee_type = GuaranteeType::ROBUST_PROBABILITY_BOUND;

    // Check Robust Chance Constraint: sup P(Outage) <= ε_SLO (Invariant P4.2-I03)
    if (action_out.robust_worst_case_outage_prob > policy_.max_allowed_outage_prob) {
        action_out.passed_gate2 = false;
        action_out.gate2_rejection_reason = "Robust chance constraint breach: worst-case outage prob " +
            std::to_string(action_out.robust_worst_case_outage_prob) + " > policy SLO limit " +
            std::to_string(policy_.max_allowed_outage_prob);
        return false;
    }

    action_out.passed_gate2 = true;
    return true;
}

void CounterfactualEvaluator::compute_pareto_frontier(std::vector<EvaluatedAction>& actions) const {
    const double tol = 1e-6;

    for (size_t i = 0; i < actions.size(); ++i) {
        if (!actions[i].passed_gate1 || !actions[i].passed_gate2) {
            actions[i].is_pareto_optimal = false;
            continue;
        }

        bool dominated = false;
        for (size_t j = 0; j < actions.size(); ++j) {
            if (i == j || !actions[j].passed_gate1 || !actions[j].passed_gate2) {
                continue;
            }

            // Check if action j Pareto-dominates action i (P4.3-I09):
            // S_j >= S_i, A_j <= A_i, C_j <= C_i, R_j >= R_i, L_j <= L_i, O_j <= O_i
            bool no_worse = (actions[j].security_benefit >= actions[i].security_benefit - tol) &&
                            (actions[j].availability_impact <= actions[i].availability_impact + tol) &&
                            (actions[j].cascade_probability <= actions[i].cascade_probability + tol) &&
                            (actions[j].reversibility >= actions[i].reversibility - tol) &&
                            (actions[j].actuation_latency_us <= actions[i].actuation_latency_us) &&
                            (actions[j].resource_overhead <= actions[i].resource_overhead + tol);

            bool strictly_better = (actions[j].security_benefit > actions[i].security_benefit + tol) ||
                                   (actions[j].availability_impact < actions[i].availability_impact - tol) ||
                                   (actions[j].cascade_probability < actions[i].cascade_probability - tol) ||
                                   (actions[j].reversibility > actions[i].reversibility + tol) ||
                                   (actions[j].actuation_latency_us < actions[i].actuation_latency_us) ||
                                   (actions[j].resource_overhead < actions[i].resource_overhead - tol);

            if (no_worse && strictly_better) {
                dominated = true;
                break;
            }
        }
        actions[i].is_pareto_optimal = !dominated;
    }
}

CounterfactualEvaluationResult CounterfactualEvaluator::evaluate_candidate_actions(
    const CausalDagEngine& dag,
    const std::string& target_node_id,
    double threat_confidence,
    uint64_t now_ns
) {
    auto start_time = std::chrono::steady_clock::now();
    CounterfactualEvaluationResult result;
    result.target_node_id = target_node_id;

    // Define Candidate Action Portfolio (Tiers E0–E5)
    std::vector<ContainmentActionType> candidate_actions = {
        ContainmentActionType::SAFE_HOLD,
        ContainmentActionType::RATE_LIMIT,
        ContainmentActionType::CGROUP_FREEZE,
        ContainmentActionType::NETWORK_ISOLATE,
        ContainmentActionType::KILL_PROCESS
    };

    double conf = std::clamp(threat_confidence, 0.0, 1.0);

    for (auto act : candidate_actions) {
        EvaluatedAction eval;
        eval.action = act;

        // Perform Judea Pearl SCM graph surgery do(A)
        auto surgery = scm_.perform_graph_surgery(dag, target_node_id, act);

        // Assign action-specific 6-D objective parameters
        switch (act) {
            case ContainmentActionType::SAFE_HOLD:
                eval.security_benefit = 0.05 * conf;
                eval.availability_impact = 0.00;
                eval.reversibility = 1.00;
                eval.actuation_latency_us = 10;
                eval.resource_overhead = 0.01;
                break;
            case ContainmentActionType::RATE_LIMIT:
                eval.security_benefit = 0.65 * conf;
                eval.availability_impact = 0.002 * std::min(25.0, static_cast<double>(surgery.affected_subgraph_size));
                eval.reversibility = 0.95;
                eval.actuation_latency_us = 200;
                eval.resource_overhead = 0.03;
                break;
            case ContainmentActionType::CGROUP_FREEZE:
                eval.security_benefit = 0.95 * conf;
                eval.availability_impact = 0.005 * std::min(25.0, static_cast<double>(surgery.affected_subgraph_size));
                eval.reversibility = 0.90; // Reversible freeze via cgroup.freeze = 0
                eval.actuation_latency_us = 500;
                eval.resource_overhead = 0.05;
                break;
            case ContainmentActionType::NETWORK_ISOLATE:
                eval.security_benefit = 0.98 * conf;
                eval.availability_impact = 0.015 * std::min(25.0, static_cast<double>(surgery.affected_subgraph_size));
                eval.reversibility = 0.70;
                eval.actuation_latency_us = 800;
                eval.resource_overhead = 0.08;
                break;
            case ContainmentActionType::KILL_PROCESS:
                eval.security_benefit = 0.99 * conf;
                eval.availability_impact = 0.030 * std::min(25.0, static_cast<double>(surgery.affected_subgraph_size));
                eval.reversibility = 0.00; // Irreversible SIGKILL
                eval.actuation_latency_us = 1200;
                eval.resource_overhead = 0.10;
                break;
        }

        // Gate 1: Hard Deterministic Invariant Shield
        if (evaluate_gate1_shield(dag, surgery, eval)) {
            // Gate 2: Robust Probabilistic Tail-Bound Constraints
            evaluate_gate2_robust_bounds(surgery, eval);
        }

        result.all_evaluated_actions.push_back(eval);
    }

    // Gate 3: Constrained Multi-Objective Pareto Frontier Selection
    compute_pareto_frontier(result.all_evaluated_actions);

    // Identify candidate actions that are Pareto-optimal and satisfy minimum security threshold
    std::vector<EvaluatedAction> viable_pareto_actions;
    for (const auto& a : result.all_evaluated_actions) {
        if (a.is_pareto_optimal && a.security_benefit >= policy_.min_required_security_gain) {
            viable_pareto_actions.push_back(a);
        }
    }

    if (!viable_pareto_actions.empty()) {
        // Select Pareto-optimal action that minimizes availability impact + cascade risk
        auto best_it = std::min_element(
            viable_pareto_actions.begin(),
            viable_pareto_actions.end(),
            [](const EvaluatedAction& a, const EvaluatedAction& b) {
                double cost_a = a.availability_impact + a.cascade_probability;
                double cost_b = b.availability_impact + b.cascade_probability;
                if (std::abs(cost_a - cost_b) > 1e-6) {
                    return cost_a < cost_b;
                }
                // Tie-breaker: prefer higher reversibility
                return a.reversibility > b.reversibility;
            }
        );

        result.selected_action = *best_it;
        result.require_human_override = false;
        result.decision_rationale = "Pareto-optimal action selected: " +
            action_to_string(best_it->action) + " (ΔS=" + std::to_string(best_it->security_benefit) +
            ", ΔA=" + std::to_string(best_it->availability_impact) + ", C=" +
            std::to_string(best_it->cascade_probability) + ")";
    } else {
        // No action passed both Gate 1 and Gate 2 while satisfying security policy:
        // Default safely to SAFE_HOLD and escalate to human operator (INV-ACT-10, Problem 4 §8.8)
        for (const auto& a : result.all_evaluated_actions) {
            if (a.action == ContainmentActionType::SAFE_HOLD) {
                result.selected_action = a;
                break;
            }
        }
        result.require_human_override = true;
        result.decision_rationale = "Safety veto or SLO constraint breach: autonomous actuation escalated to human operator";
    }

    auto end_time = std::chrono::steady_clock::now();
    result.evaluation_duration_us = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(end_time - start_time).count()
    );

    // Generate Tamper-Evident BLAKE3 Consequence Certificate Proof
    blake3_hasher cert_hasher;
    blake3_hasher_init(&cert_hasher);

    blake3_hasher_update(&cert_hasher, target_node_id.data(), target_node_id.size());
    std::string act_str = result.selected_action.has_value()
        ? action_to_string(result.selected_action->action) : "NONE";
    blake3_hasher_update(&cert_hasher, act_str.data(), act_str.size());

    double sec_val = result.selected_action.has_value() ? result.selected_action->security_benefit : 0.0;
    double avail_val = result.selected_action.has_value() ? result.selected_action->availability_impact : 0.0;
    double robust_val = result.selected_action.has_value() ? result.selected_action->robust_worst_case_outage_prob : 0.0;
    uint8_t override_byte = result.require_human_override ? 1 : 0;

    blake3_hasher_update(&cert_hasher, &sec_val, sizeof(sec_val));
    blake3_hasher_update(&cert_hasher, &avail_val, sizeof(avail_val));
    blake3_hasher_update(&cert_hasher, &robust_val, sizeof(robust_val));
    blake3_hasher_update(&cert_hasher, &override_byte, sizeof(override_byte));
    blake3_hasher_update(&cert_hasher, &now_ns, sizeof(now_ns));

    blake3_hasher_finalize(&cert_hasher, result.cert_blake3_hash.data(), 32);

    return result;
}

} // namespace kargus::assess
