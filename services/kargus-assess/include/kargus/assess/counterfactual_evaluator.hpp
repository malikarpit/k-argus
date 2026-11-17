#pragma once

#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>
#include <array>
#include <optional>
#include "kargus/assess/scm_engine.hpp"
#include "kargus/assess/fluid_queue.hpp"
#include "kargus/assess/assurance.hpp"
#include "kargus/assess/consequence_certificate.hpp"

namespace kargus::assess {

/**
 * Organizational policy thresholds governing autonomous containment (Problem 4 §8.8).
 */
struct PolicyThresholds {
    double max_allowed_outage_prob{0.050};   // SLO ε = 5.0% availability loss limit
    double min_required_security_gain{0.80}; // Action must contain at least 80% threat
    size_t max_allowed_blast_radius{25};     // Maximum affected processes ceiling
    double max_tail_risk_cvar{0.050};        // CVaR limit
};

/**
 * Fully evaluated candidate containment action across all three safety gates.
 */
struct EvaluatedAction {
    ContainmentActionType action{ContainmentActionType::SAFE_HOLD};
    bool passed_gate1{false};
    std::string gate1_rejection_reason;
    bool passed_gate2{false};
    std::string gate2_rejection_reason;
    bool passed_hard_safety{false};     // Gate 1 && Gate 2 cleared unconditionally
    bool is_pareto_optimal{false};
    bool is_executable{true};           // False for infeasible/safe-hold fallback

    // 6-Dimensional Objective Vector J(A)
    double security_benefit{0.0};       // ΔS ∈ [0, 1] (Higher is better)
    double availability_impact{0.0};    // ΔA ∈ [0, 1] (Lower is better)
    double cascade_probability{0.0};    // C ∈ [0, 1] (Lower is better)
    double reversibility{1.0};          // R ∈ [0, 1] (Higher is better)
    uint32_t actuation_latency_us{500}; // L in μs (Lower is better)
    double resource_overhead{0.05};     // O (Lower is better)

    // Uncertainty and Robust Bounds
    double nominal_availability_loss{0.0};
    double robust_worst_case_outage_prob{0.0};
    GuaranteeType guarantee_type{GuaranteeType::ESTIMATE};

    // Epistemic Assurance Classification (C08-B03)
    AssuranceClass assurance_class{AssuranceClass::SAMPLED_ESTIMATE};
    bool is_proved{false};
    SoundInterval bounds{0.0, 1.0};
};

/**
 * Result of the Three-Tier Multi-Gate Counterfactual Action Evaluation Pipeline.
 * Enforces hard safety gates before Pareto preference and binds typed certificate (C08-B04).
 */
struct CounterfactualEvaluationResult {
    AssessmentCompleteness model_completeness{AssessmentCompleteness::COMPLETE};
    std::string target_node_id;
    std::vector<EvaluatedAction> all_evaluated_actions;
    std::optional<EvaluatedAction> selected_action;
    bool require_human_override{false};
    std::string decision_rationale;
    uint64_t evaluation_duration_us{0};
    std::array<uint8_t, 32> cert_blake3_hash{};

    // Epistemic assurance and budget telemetry (C08-B03)
    AssuranceClass overall_assurance{AssuranceClass::SAMPLED_ESTIMATE};
    bool budget_exceeded{false};

    // Inaction trajectory & Safe set feasibility (C08-B04)
    // Quantitative trajectory fields are defined only when the model is
    // complete. Incomplete live consumers must use inaction_if_known().
    InactionTrajectory inaction_trajectory;
    [[nodiscard]] const InactionTrajectory* inaction_if_known() const noexcept {
        return model_completeness == AssessmentCompleteness::COMPLETE ? &inaction_trajectory : nullptr;
    }
    bool safe_set_empty{false};
    bool is_executable{false};

    // Canonical Typed Consequence Certificate (C08-B04 / ADR-0004 / ADR-0020)
    TypedConsequenceCertificate certificate;
    std::string proposal_certificate_hash;
};

/**
 * Three-Tier Counterfactual Action Evaluator (Problem 4, Phase ENG-05 / ENG-07 / C08).
 * Evaluates candidate interventions through:
 * - Gate 1: Hard Deterministic Shield (O(V+E) invariant checks)
 * - Gate 2: Robust Probabilistic Tail-Bound Verification (sup P(Outage) <= ε_SLO)
 * - Gate 3: Constrained 6-Dimensional Multi-Objective Pareto & Lexicographic Selection
 *
 * Invariants (C08-B04):
 * - Non-compensatory safety: Weighted benefit CANNOT cancel availability violation.
 * - Inaction trajectory: SAFE_HOLD does NOT prove the threat is harmless.
 * - Infeasible safe set: Gives an explicit non-executable result.
 * - Typed certificate: Binds target, action, scope, evidence, state, model, uncertainty, validity, guarantee.
 */
class CounterfactualEvaluator {
public:
    explicit CounterfactualEvaluator(PolicyThresholds policy = {})
        : policy_(policy), scm_(), queue_sim_() {}
    ~CounterfactualEvaluator() = default;

    // An observed process/resource graph is not an explicit consequence model.
    // This live-service entry refuses quantitative consequences until a
    // separately validated declared model is integrated (D12/M1 -> D15/M1).
    [[nodiscard]] static CounterfactualEvaluator observed_projection() {
        CounterfactualEvaluator evaluator;
        evaluator.observation_only_ = true;
        return evaluator;
    }

    /// Executes the full Three-Tier Multi-Gate Action Evaluation Pipeline with sound computation budget.
    [[nodiscard]] CounterfactualEvaluationResult evaluate_candidate_actions(
        const CausalDagEngine& dag,
        const std::string& target_node_id,
        double threat_confidence,
        uint64_t now_ns,
        const ComputationBudget& budget = ComputationBudget{},
        const WireProcessAnchor& process_anchor = WireProcessAnchor{},
        const std::vector<std::string>& evidence_ids = {}
    );

    /// Projects counterfactual threat propagation under inaction do(∅).
    [[nodiscard]] InactionTrajectory compute_inaction_trajectory(
        const CausalDagEngine& dag,
        const std::string& target_node_id,
        double threat_confidence
    ) const;

    /// Evaluates sound interval over-approximation over a parameter box domain.
    [[nodiscard]] AbstractTransformerResult evaluate_sound_box_enclosure(
        const ParameterBoxDomain& domain,
        double dt = 0.01
    ) const noexcept {
        return FluidAbstractTransformer::evaluate_box(domain, dt);
    }

    SCMEngine& scm() noexcept { return scm_; }
    const SCMEngine& scm() const noexcept { return scm_; }

    FluidQueueSimulator& queue_sim() noexcept { return queue_sim_; }
    const FluidQueueSimulator& queue_sim() const noexcept { return queue_sim_; }

    const PolicyThresholds& policy() const noexcept { return policy_; }
    void set_policy(const PolicyThresholds& policy) noexcept { policy_ = policy; }

private:
    bool observation_only_{false};
    PolicyThresholds policy_;
    SCMEngine scm_;
    FluidQueueSimulator queue_sim_;

    /// Gate 1: Hard Deterministic Shield (O(V+E))
    bool evaluate_gate1_shield(
        const CausalDagEngine& dag,
        const SCMInterventionResult& surgery,
        EvaluatedAction& action_out
    ) const;

    /// Gate 2: Robust Probabilistic Tail-Bound Constraints across K=5 scenarios
    bool evaluate_gate2_robust_bounds(
        const SCMInterventionResult& surgery,
        EvaluatedAction& action_out,
        const ComputationBudget& budget
    ) const;

    /// Gate 3: Constrained Multi-Objective Pareto Frontier Selection
    void compute_pareto_frontier(std::vector<EvaluatedAction>& actions) const;
};

} // namespace kargus::assess
