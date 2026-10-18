#include "kargus/assess/counterfactual_evaluator.hpp"
#include <iostream>
#include <cassert>

using namespace kargus::assess;

void test_full_three_tier_evaluation_pipeline() {
    std::cout << "[TEST] Running test_full_three_tier_evaluation_pipeline...\n";
    CausalDagEngine dag;
    CounterfactualEvaluator evaluator;

    DagNode worker("proc-web-worker", "web_worker", StateRisk::Suspicious, 1000, 0, 8080, 1000, "/usr/bin/nginx");
    DagNode helper("proc-helper", "worker_helper", StateRisk::Clean, 2000, 0, 8081, 1000, "/usr/bin/php");

    assert(dag.add_node(worker));
    assert(dag.add_node(helper));
    assert(dag.add_edge("proc-web-worker", "proc-helper"));

    // Evaluate candidate actions under high threat confidence (0.95)
    auto result = evaluator.evaluate_candidate_actions(dag, "proc-web-worker", 0.95, 5000000000ULL);

    assert(result.target_node_id == "proc-web-worker");
    assert(result.selected_action.has_value());
    assert(!result.require_human_override);

    // Gate 3 should have selected a Pareto-optimal action with high security benefit
    const auto& best = *result.selected_action;
    assert(best.is_pareto_optimal);
    assert(best.security_benefit >= 0.80);
    assert(best.action == ContainmentActionType::CGROUP_FREEZE ||
           best.action == ContainmentActionType::NETWORK_ISOLATE);

    // Verify 32-byte BLAKE3 consequence certificate proof was computed
    bool hash_non_zero = false;
    for (uint8_t byte : result.cert_blake3_hash) {
        if (byte != 0) {
            hash_non_zero = true;
            break;
        }
    }
    assert(hash_non_zero);
    assert(result.evaluation_duration_us < 5000); // Must be << 5ms budget
    std::cout << "  ✔ Passed test_full_three_tier_evaluation_pipeline (Selected: "
              << static_cast<uint32_t>(best.action) << ", Duration: "
              << result.evaluation_duration_us << " μs)\n";
}

void test_gate1_critical_service_veto() {
    std::cout << "[TEST] Running test_gate1_critical_service_veto...\n";
    CausalDagEngine dag;
    CounterfactualEvaluator evaluator;

    DagNode critical_node("proc-kubelet", "kubelet", StateRisk::Suspicious, 1000, 0, 10250, 0, "/usr/bin/kubelet", true);
    assert(dag.add_node(critical_node));

    auto result = evaluator.evaluate_candidate_actions(dag, "proc-kubelet", 0.99, 6000000000ULL);

    // Disruptive actions must fail Gate 1 deterministic shield; autonomous action escalated to human
    assert(result.require_human_override);
    assert(result.selected_action.has_value());
    assert(result.selected_action->action == ContainmentActionType::SAFE_HOLD);
    assert(result.decision_rationale.find("Safety veto") != std::string::npos);
    std::cout << "  ✔ Passed test_gate1_critical_service_veto\n";
}

void test_gate2_robust_slo_breach() {
    std::cout << "[TEST] Running test_gate2_robust_slo_breach...\n";
    CausalDagEngine dag;

    // Configure ultra-strict SLO policy threshold: max allowed outage prob = 0.0001 (0.01%)
    PolicyThresholds strict_policy;
    strict_policy.max_allowed_outage_prob = 0.0001;
    strict_policy.min_required_security_gain = 0.80;

    CounterfactualEvaluator evaluator(strict_policy);

    DagNode target("proc-db", "db_node", StateRisk::Suspicious, 1000, 0, 5432, 1000, "/usr/bin/postgres");
    assert(dag.add_node(target));

    auto result = evaluator.evaluate_candidate_actions(dag, "proc-db", 0.95, 7000000000ULL);

    // Because robust outage probability exceeds ultra-strict SLO, Gate 2 must veto autonomous actuation
    assert(result.require_human_override);
    assert(result.selected_action.has_value());
    assert(result.selected_action->action == ContainmentActionType::SAFE_HOLD);
    std::cout << "  ✔ Passed test_gate2_robust_slo_breach\n";
}

void test_gate3_pareto_dominance() {
    std::cout << "[TEST] Running test_gate3_pareto_dominance...\n";
    CausalDagEngine dag;
    CounterfactualEvaluator evaluator;

    DagNode app("proc-app", "app_proc", StateRisk::Suspicious, 1000, 0, 3000, 1000, "/usr/bin/node");
    assert(dag.add_node(app));

    auto result = evaluator.evaluate_candidate_actions(dag, "proc-app", 0.90, 8000000000ULL);

    size_t pareto_count = 0;
    for (const auto& eval : result.all_evaluated_actions) {
        if (eval.is_pareto_optimal) {
            pareto_count++;
        }
    }

    // At least one non-dominated action must exist on the Pareto frontier
    assert(pareto_count >= 1);
    std::cout << "  ✔ Passed test_gate3_pareto_dominance (" << pareto_count
              << " Pareto-optimal actions on frontier)\n";
}

int main() {
    std::cout << "======================================================================\n";
    std::cout << "  Running K-ARGUS Counterfactual Action Evaluator Tests (Path C)\n";
    std::cout << "======================================================================\n";

    test_full_three_tier_evaluation_pipeline();
    test_gate1_critical_service_veto();
    test_gate2_robust_slo_breach();
    test_gate3_pareto_dominance();

    std::cout << "✔ ALL COUNTERFACTUAL ACTION EVALUATOR TESTS PASSED\n";
    return 0;
}
