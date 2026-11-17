#include "kargus/assess/counterfactual_evaluator.hpp"
#include <algorithm>
#include <cmath>
#include <chrono>
#include <cstdint>
#include <cassert>
#include <cstring>
#include <queue>
#include <unordered_set>
#include "kargus/assess/action_translation.hpp"

extern "C" {
#include <blake3.h>
}

namespace kargus::assess {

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

InactionTrajectory CounterfactualEvaluator::compute_inaction_trajectory(
    const CausalDagEngine& dag,
    const std::string& target_node_id,
    double threat_confidence
) const {
    InactionTrajectory traj;
    traj.uncontained_threat_severity = std::clamp(threat_confidence, 0.0, 1.0);
    traj.threat_remains_active = true;

    // Traverse downstream descendants reached by uncontained threat
    std::unordered_set<std::string> visited;
    std::queue<std::string> q;
    q.push(target_node_id);
    visited.insert(target_node_id);

    std::vector<SCMNodeProperties> chain;
    while (!q.empty()) {
        std::string curr = q.front();
        q.pop();

        auto prop_opt = scm_.get_node_properties(curr);
        if (prop_opt.has_value()) {
            chain.push_back(*prop_opt);
        }

        for (const auto& child : dag.get_children(curr)) {
            if (visited.find(child) == visited.end()) {
                visited.insert(child);
                q.push(child);
            }
        }
    }

    traj.projected_compromised_nodes = visited.size();

    if (chain.size() > 1) {
        double cascade_risk = queue_sim_.evaluate_cascade_risk(chain, ContainmentActionType::SAFE_HOLD);
        traj.projected_cascade_probability = cascade_risk;
        traj.projected_availability_loss = std::min(1.0, 0.5 * cascade_risk + (0.5 * traj.uncontained_threat_severity));
        traj.time_to_critical_compromise_us = 50000;
    } else {
        traj.projected_cascade_probability = 0.0;
        traj.projected_availability_loss = 0.10 * traj.uncontained_threat_severity;
        traj.time_to_critical_compromise_us = 100000;
    }

    traj.trajectory_summary = "Inaction trajectory: threat severity " +
        std::to_string(traj.uncontained_threat_severity) + ", projected cascade risk " +
        std::to_string(traj.projected_cascade_probability) + "; threat remains active.";
    return traj;
}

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
        action_out.gate1_rejection_reason = "Blast radius breach: affected " +
            std::to_string(surgery.affected_subgraph_size) + " nodes > max policy limit " +
            std::to_string(policy_.max_allowed_blast_radius);
        return false;
    }

    action_out.passed_gate1 = true;
    return true;
}

bool CounterfactualEvaluator::evaluate_gate2_robust_bounds(
    const SCMInterventionResult& surgery,
    EvaluatedAction& action_out,
    const ComputationBudget& budget
) const {
    // Enforce computation deadline budget
    if (!budget.check_deadline()) {
        action_out.passed_gate2 = false;
        action_out.assurance_class = AssuranceClass::COMPUTE_UNKNOWN;
        action_out.is_proved = false;
        action_out.guarantee_type = GuaranteeType::NONE;
        action_out.gate2_rejection_reason = "Computation budget exceeded: strict deadline elapsed";
        return false;
    }

    // SAFE_HOLD is the non-compensatory fail-closed fallback; it unconditionally passes Gate 2
    if (action_out.action == ContainmentActionType::SAFE_HOLD) {
        action_out.passed_gate2 = true;
        action_out.nominal_availability_loss = 0.0;
        action_out.robust_worst_case_outage_prob = 0.0;
        action_out.cascade_probability = 0.0;
        action_out.guarantee_type = GuaranteeType::DETERMINISTIC_BOUND;
        action_out.assurance_class = AssuranceClass::STRUCTURAL_BOUND;
        action_out.is_proved = true;
        action_out.bounds = {0.0, 0.0};
        return true;
    }

    // Build downstream chain properties for simulation (excluding target node itself)
    std::vector<SCMNodeProperties> chain;
    for (size_t i = 1; i < surgery.reachable_impacted_nodes.size(); ++i) {
        const auto& node_id = surgery.reachable_impacted_nodes[i];
        auto prop_opt = scm_.get_node_properties(node_id);
        if (prop_opt.has_value()) {
            if (prop_opt->buffer_capacity <= 0.0 || prop_opt->nominal_service_rate <= 0.0) {
                // Missing or unphysical parameter: COMPUTE_UNKNOWN (refuse safe-looking defaults)
                action_out.passed_gate2 = false;
                action_out.assurance_class = AssuranceClass::COMPUTE_UNKNOWN;
                action_out.is_proved = false;
                action_out.guarantee_type = GuaranteeType::NONE;
                action_out.gate2_rejection_reason = "Missing input provenance: non-positive buffer capacity or service rate";
                return false;
            }
            chain.push_back(*prop_opt);
        }
    }

    double nominal_cascade = 0.0;
    double worst_case_cascade = 0.0;

    if (!chain.empty()) {
        // Evaluate baseline cascade risk
        nominal_cascade = queue_sim_.evaluate_cascade_risk(chain, action_out.action);
        worst_case_cascade = nominal_cascade;

        // Perturbation multipliers: {arrival_mult, service_mult, retry_mult}
        const double scenarios[4][3] = {
            {1.30, 1.00, 1.00}, // S2: Traffic surge (+30% arrival)
            {1.00, 0.80, 1.00}, // S3: Service degradation (-20% service)
            {1.00, 1.00, 1.25}, // S4: Retry amplification (+25% retry)
            {1.20, 0.85, 1.15}  // S5: Combined compound stress
        };

        for (int k = 0; k < 4; ++k) {
            if (!budget.check_deadline()) {
                action_out.passed_gate2 = false;
                action_out.assurance_class = AssuranceClass::COMPUTE_UNKNOWN;
                action_out.is_proved = false;
                action_out.guarantee_type = GuaranteeType::NONE;
                action_out.gate2_rejection_reason = "Computation budget exceeded during perturbation search";
                return false;
            }

            std::vector<SCMNodeProperties> perturbed_chain = chain;
            for (auto& node : perturbed_chain) {
                // ACTIVELY APPLY ARRIVAL PERTURBATION: Scale service and retry bounds
                double arrival_factor = scenarios[k][0];
                node.nominal_service_rate = (node.nominal_service_rate * scenarios[k][1]) / arrival_factor;
                node.retry_probability = std::clamp(node.retry_probability * scenarios[k][2], 0.0, 0.90);
            }
            double scenario_risk = queue_sim_.evaluate_cascade_risk(perturbed_chain, action_out.action);
            if (scenario_risk > worst_case_cascade) {
                worst_case_cascade = scenario_risk;
            }
        }

        action_out.nominal_availability_loss = action_out.availability_impact + (0.5 * nominal_cascade);
        action_out.robust_worst_case_outage_prob = action_out.availability_impact + worst_case_cascade;
        action_out.cascade_probability = worst_case_cascade;

        // Epistemic honesty (C08-B03): Evaluating 5 discrete scenarios is a SAMPLED_ESTIMATE,
        // NOT a mathematical supremum proof!
        action_out.guarantee_type = GuaranteeType::ESTIMATE;
        action_out.assurance_class = AssuranceClass::SAMPLED_ESTIMATE;
        action_out.is_proved = false;
        action_out.bounds = {action_out.availability_impact, action_out.robust_worst_case_outage_prob};
    } else {
        // Empty downstream queue chain: Pure structural bound
        action_out.nominal_availability_loss = action_out.availability_impact;
        action_out.robust_worst_case_outage_prob = action_out.availability_impact;
        action_out.cascade_probability = 0.0;
        action_out.guarantee_type = GuaranteeType::DETERMINISTIC_BOUND;
        action_out.assurance_class = AssuranceClass::STRUCTURAL_BOUND;
        action_out.is_proved = true;
        action_out.bounds = {action_out.availability_impact, action_out.availability_impact};
    }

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
        // NON-COMPENSATORY SAFETY: Actions failing Gate 1 or Gate 2 cannot enter Pareto frontier
        if (!actions[i].passed_gate1 || !actions[i].passed_gate2) {
            actions[i].is_pareto_optimal = false;
            continue;
        }

        bool dominated = false;
        for (size_t j = 0; j < actions.size(); ++j) {
            if (i == j || !actions[j].passed_gate1 || !actions[j].passed_gate2) {
                continue;
            }

            // In 6-D space:
            // Maximize: security_benefit (S), reversibility (R)
            // Minimize: availability_impact (A), cascade_probability (C), actuation_latency_us (L), resource_overhead (O)
            bool j_at_least_as_good =
                (actions[j].security_benefit >= actions[i].security_benefit - tol) &&
                (actions[j].availability_impact <= actions[i].availability_impact + tol) &&
                (actions[j].cascade_probability <= actions[i].cascade_probability + tol) &&
                (actions[j].reversibility >= actions[i].reversibility - tol) &&
                (actions[j].actuation_latency_us <= actions[i].actuation_latency_us) &&
                (actions[j].resource_overhead <= actions[i].resource_overhead + tol);

            bool j_strictly_better =
                (actions[j].security_benefit > actions[i].security_benefit + tol) ||
                (actions[j].availability_impact < actions[i].availability_impact - tol) ||
                (actions[j].cascade_probability < actions[i].cascade_probability - tol) ||
                (actions[j].reversibility > actions[i].reversibility + tol) ||
                (actions[j].actuation_latency_us < actions[i].actuation_latency_us) ||
                (actions[j].resource_overhead < actions[i].resource_overhead - tol);

            if (j_at_least_as_good && j_strictly_better) {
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
    uint64_t now_ns,
    const ComputationBudget& budget,
    const WireProcessAnchor& process_anchor,
    const std::vector<std::string>& evidence_ids
) {
    auto start_time = std::chrono::steady_clock::now();
    CounterfactualEvaluationResult result;
    result.target_node_id = target_node_id;

    if (observation_only_) {
        // Observed lineage and resource use provide attribution, not declared
        // application equations or capacity. No graph surgery, probabilistic
        // estimate or authority-bearing consequence can be justified here.
        result.model_completeness = AssessmentCompleteness::INSUFFICIENT_PROVENANCE;
        result.overall_assurance = AssuranceClass::COMPUTE_UNKNOWN;
        result.safe_set_empty = true;
        result.require_human_override = true;
        result.decision_rationale = "UNKNOWN: explicit declared consequence model unavailable; non-executable SAFE_HOLD";
        result.inaction_trajectory.uncontained_threat_severity = std::clamp(threat_confidence, 0.0, 1.0);
        result.inaction_trajectory.threat_remains_active = true;
        result.inaction_trajectory.trajectory_summary = "UNKNOWN: inaction consequences have no declared model; threat remains active";
        EvaluatedAction hold;
        hold.is_executable = false;
        hold.assurance_class = AssuranceClass::COMPUTE_UNKNOWN;
        hold.guarantee_type = GuaranteeType::NONE;
        hold.bounds = {0.0, 1.0};
        hold.gate1_rejection_reason = result.decision_rationale;
        result.selected_action = hold;
        result.all_evaluated_actions.push_back(hold);
        auto& certificate = result.certificate;
        certificate.certificate_id = "unknown-" + target_node_id + "-" + std::to_string(now_ns);
        certificate.target_node_id = target_node_id;
        certificate.target_process = process_anchor;
        certificate.internal_action = ContainmentActionType::SAFE_HOLD;
        certificate.wire_action_type = kWireSafeHold.wire_value;
        certificate.supporting_evidence_ids = evidence_ids;
        certificate.evaluation_timestamp_ns = now_ns;
        certificate.valid_from_ns = now_ns;
        certificate.valid_until_ns = now_ns; // No executable validity interval.
        certificate.lease_duration_ms = 0;
        certificate.analytical_model_version = "observed-projection-v1;consequence=UNKNOWN";
        certificate.parameter_uncertainty_bounds = {0.0, 1.0};
        certificate.guarantee_type = GuaranteeType::NONE;
        certificate.assurance_class = AssuranceClass::COMPUTE_UNKNOWN;
        certificate.is_proved = false;
        certificate.is_executable = false;
        certificate.safe_set_empty = true;
        certificate.require_human_override = true;
        certificate.inaction_trajectory = result.inaction_trajectory;
        certificate.compute_canonical_digest();
        result.cert_blake3_hash = certificate.cert_blake3_digest;
        result.proposal_certificate_hash = certificate.proposal_compatible_hash;
        result.evaluation_duration_us = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - start_time).count());
        return result;
    }

    double conf = std::clamp(threat_confidence, 0.0, 1.0);

    // Compute Inaction Trajectory do(∅) (C08-B04)
    result.inaction_trajectory = compute_inaction_trajectory(dag, target_node_id, conf);

    // Define Candidate Action Portfolio (Tiers E0–E5)
    std::vector<ContainmentActionType> candidate_actions = {
        ContainmentActionType::SAFE_HOLD,
        ContainmentActionType::RATE_LIMIT,
        ContainmentActionType::CGROUP_FREEZE,
        ContainmentActionType::NETWORK_ISOLATE,
        ContainmentActionType::KILL_PROCESS
    };

    for (auto act : candidate_actions) {
        EvaluatedAction eval;
        eval.action = act;

        // Check budget deadline
        if (!budget.check_deadline()) {
            eval.passed_gate1 = false;
            eval.passed_gate2 = false;
            eval.passed_hard_safety = false;
            eval.is_executable = false;
            eval.assurance_class = AssuranceClass::COMPUTE_UNKNOWN;
            eval.gate1_rejection_reason = "Computation budget exceeded";
            result.all_evaluated_actions.push_back(eval);
            continue;
        }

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
            // Gate 2: Robust Probabilistic Tail-Bound Constraints with deadline monitoring
            evaluate_gate2_robust_bounds(surgery, eval, budget);
        }

        eval.passed_hard_safety = eval.passed_gate1 && eval.passed_gate2;
        eval.is_executable = eval.passed_hard_safety;

        result.all_evaluated_actions.push_back(eval);
    }

    result.budget_exceeded = budget.is_budget_exceeded();

    // Gate 3: Constrained Multi-Objective Pareto Frontier Selection
    // HARD SAFETY PRECEDES PARETO: compute_pareto_frontier only operates on actions passing Gate 1 & 2
    compute_pareto_frontier(result.all_evaluated_actions);

    // Identify candidate actions that are Pareto-optimal, cleared hard safety gates, and meet minimum security gain
    std::vector<EvaluatedAction> viable_pareto_actions;
    for (const auto& a : result.all_evaluated_actions) {
        if (a.is_pareto_optimal && a.passed_hard_safety &&
            a.action != ContainmentActionType::SAFE_HOLD &&
            a.security_benefit >= policy_.min_required_security_gain) {
            viable_pareto_actions.push_back(a);
        }
    }

    if (!viable_pareto_actions.empty() && !result.budget_exceeded) {
        // Lexicographic Multi-Objective Selection:
        // 1. Minimal Disruption: min(availability_impact + cascade_probability)
        // 2. Maximal Reversibility: max(reversibility)
        // 3. Minimal Latency: min(actuation_latency_us)
        auto best_it = std::min_element(
            viable_pareto_actions.begin(),
            viable_pareto_actions.end(),
            [](const EvaluatedAction& a, const EvaluatedAction& b) {
                double cost_a = a.availability_impact + a.cascade_probability;
                double cost_b = b.availability_impact + b.cascade_probability;
                if (std::abs(cost_a - cost_b) > 1e-6) {
                    return cost_a < cost_b;
                }
                if (std::abs(a.reversibility - b.reversibility) > 1e-6) {
                    return a.reversibility > b.reversibility;
                }
                return a.actuation_latency_us < b.actuation_latency_us;
            }
        );

        result.selected_action = *best_it;
        result.overall_assurance = best_it->assurance_class;
        result.safe_set_empty = false;

        // INVARIANT (C08-B03 / C08-B04): No unproved guarantee reaches autonomous minting policy!
        if (best_it->action != ContainmentActionType::SAFE_HOLD && !best_it->is_proved) {
            result.require_human_override = true;
            result.is_executable = false; // Cannot autonomously execute without proved guarantee
            result.decision_rationale = "Pareto-optimal action selected: " +
                action_to_string(best_it->action) + " [UNPROVED_GUARANTEE_ESCALATED: requires human override]";
        } else {
            result.require_human_override = false;
            result.is_executable = true;
            result.decision_rationale = "Pareto-optimal action selected: " +
                action_to_string(best_it->action) + " (ΔS=" + std::to_string(best_it->security_benefit) +
                ", ΔA=" + std::to_string(best_it->availability_impact) + ", C=" +
                std::to_string(best_it->cascade_probability) + ")";
        }
    } else {
        // Infeasible safe set: No disruptive action cleared hard safety gates or budget expired (C08-B04)
        result.safe_set_empty = true;
        result.is_executable = false;
        result.require_human_override = true;

        for (const auto& a : result.all_evaluated_actions) {
            if (a.action == ContainmentActionType::SAFE_HOLD) {
                result.selected_action = a;
                break;
            }
        }
        if (result.selected_action.has_value()) {
            result.selected_action->is_executable = false;
        }

        if (result.budget_exceeded) {
            result.overall_assurance = AssuranceClass::COMPUTE_UNKNOWN;
            result.decision_rationale = "Computation budget exceeded: strict deadline elapsed; safe hold enforced [NON-EXECUTABLE]";
        } else {
            result.overall_assurance = AssuranceClass::STRUCTURAL_BOUND;
            result.decision_rationale = "Safety veto or SLO constraint breach: Infeasible safe set: all candidate actions breach deterministic shield or SLO chance constraints. SAFE_HOLD enforced [NON-EXECUTABLE: threat remains active along inaction trajectory]. Escalated to human operator.";
        }
    }

    auto end_time = std::chrono::steady_clock::now();
    result.evaluation_duration_us = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(end_time - start_time).count()
    );

    // Bind Canonical Typed Consequence Certificate (C08-B04 / ADR-0004 / ADR-0020)
    TypedConsequenceCertificate cert;
    cert.certificate_version = 2;
    cert.certificate_id = "cert-" + target_node_id + "-" + std::to_string(now_ns);
    cert.target_node_id = target_node_id;
    cert.target_process = process_anchor;

    cert.internal_action = result.selected_action.has_value()
        ? result.selected_action->action : ContainmentActionType::SAFE_HOLD;
    auto resolved_action = resolve_proposal_action(cert.internal_action);
    cert.wire_action_type = resolved_action.mapping.wire_value;
    cert.target_resource = "";

    auto last_surgery = scm_.perform_graph_surgery(dag, target_node_id, cert.internal_action);
    cert.affected_subgraph_size = last_surgery.affected_subgraph_size;
    cert.affected_node_ids = last_surgery.reachable_impacted_nodes;
    cert.max_allowed_blast_radius = policy_.max_allowed_blast_radius;

    cert.supporting_evidence_ids = evidence_ids;
    cert.evaluation_timestamp_ns = now_ns;
    cert.valid_from_ns = now_ns;
    cert.valid_until_ns = now_ns + 500'000'000ULL; // 500ms validity lease
    cert.lease_duration_ms = 500;

    cert.nominal_availability_loss = result.selected_action.has_value()
        ? result.selected_action->nominal_availability_loss : 0.0;
    cert.robust_worst_case_outage_prob = result.selected_action.has_value()
        ? result.selected_action->robust_worst_case_outage_prob : 0.0;
    cert.declared_numerical_error = queue_sim_.config().time_step_sec * 0.5 * 100.0;
    cert.parameter_uncertainty_bounds = result.selected_action.has_value()
        ? result.selected_action->bounds : SoundInterval{0.0, 0.0};

    cert.guarantee_type = result.selected_action.has_value()
        ? result.selected_action->guarantee_type : GuaranteeType::NONE;
    cert.assurance_class = result.overall_assurance;
    cert.is_proved = result.selected_action.has_value()
        ? result.selected_action->is_proved : false;
    cert.is_executable = result.is_executable;
    cert.safe_set_empty = result.safe_set_empty;
    cert.require_human_override = result.require_human_override;
    cert.inaction_trajectory = result.inaction_trajectory;

    cert.compute_canonical_digest();
    result.certificate = cert;
    result.cert_blake3_hash = cert.cert_blake3_digest;
    result.proposal_certificate_hash = cert.proposal_compatible_hash;

    return result;
}

} // namespace kargus::assess
