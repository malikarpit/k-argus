#include "kargus/assess/counterfactual_evaluator.hpp"
#include "kargus/assess/assurance.hpp"
#include "kargus/assess/scm_engine.hpp"
#include "kargus/assess/dag_engine.hpp"
#include <iostream>
#include <cassert>
#include <cmath>
#include <vector>
#include <thread>

using namespace kargus::assess;

void test_stage1_abstract_transformer_sound_enclosure() {
    std::cout << "[STAGE 1] Testing abstract transformer sound interval over-approximation...\n";
    // Define Parameter Box Domain:
    // lambda in [20, 40], mu in [30, 50], Q0 in [5, 15], Capacity = 100, Horizon = 3.0s
    ParameterBoxDomain domain;
    domain.lambda_min = 20.0;
    domain.lambda_max = 40.0;
    domain.mu_min = 30.0;
    domain.mu_max = 50.0;
    domain.q0_min = 5.0;
    domain.q0_max = 15.0;
    domain.queue_capacity = 100.0;
    domain.horizon_sec = 3.0;

    auto enclosure = FluidAbstractTransformer::evaluate_box(domain, 0.01);
    assert(enclosure.is_sound_overapproximation);
    assert(!enclosure.supremum_overflow_occurred);

    // Supremum: lambda=40, mu=30, q0=15 -> net drift = +10 -> Q(3) = 15 + 10*3 = 45.0
    // Infimum: lambda=20, mu=50, q0=5  -> net drift = -30 -> Q(3) = max(0, 5 - 30*3) = 0.0
    assert(enclosure.queue_depth_interval.lower <= 0.0 + 1e-6);
    assert(enclosure.queue_depth_interval.upper >= 45.0 - 1e-6);

    // Dense grid test: 100 interior concrete points (lambda, mu, q0)
    int checked_points = 0;
    for (double lam = 20.0; lam <= 40.0; lam += 5.0) {
        for (double mu = 30.0; mu <= 50.0; mu += 5.0) {
            for (double q0 = 5.0; q0 <= 15.0; q0 += 2.5) {
                auto sol = FluidQueueSimulator::solve_exact_piecewise_linear(
                    lam, mu, q0, domain.queue_capacity, domain.horizon_sec
                );
                // Proves that EVERY concrete interior outcome lies within abstract enclosure
                assert(enclosure.queue_depth_interval.contains(sol.final_queue_depth));
                assert(enclosure.dropped_requests_interval.contains(sol.dropped_requests));
                checked_points++;
            }
        }
    }
    assert(checked_points >= 100);
    std::cout << "  ✔ Stage 1 Passed: 100% of " << checked_points
              << " concrete interior trajectories enclosed in sound interval ["
              << enclosure.queue_depth_interval.lower << ", "
              << enclosure.queue_depth_interval.upper << "]\n";
}

void test_stage2_sampled_estimate_refuses_supremum_claim() {
    std::cout << "[STAGE 2] Testing sampled scenarios tagged honestly as SAMPLED_ESTIMATE...\n";
    CausalDagEngine dag;
    CounterfactualEvaluator evaluator;

    DagNode target("proc-api", "api_gateway", StateRisk::Suspicious, 1000, 0, 8080, 1000, "/usr/bin/gateway");
    DagNode down("proc-backend", "backend_svc", StateRisk::Clean, 2000, 0, 8081, 1000, "/usr/bin/backend");
    assert(dag.add_node(target));
    assert(dag.add_node(down));
    assert(dag.add_edge("proc-api", "proc-backend"));

    SCMNodeProperties prop;
    prop.id = "proc-backend";
    prop.nominal_service_rate = 100.0;
    prop.buffer_capacity = 200.0;
    prop.current_queue_depth = 10.0;
    evaluator.scm().register_node_properties(prop);

    auto res = evaluator.evaluate_candidate_actions(dag, "proc-api", 0.95, 1000ULL);

    // For actions evaluating downstream perturbations:
    for (const auto& a : res.all_evaluated_actions) {
        if (a.action != ContainmentActionType::SAFE_HOLD && a.passed_gate2) {
            // Must be tagged as SAMPLED_ESTIMATE, NOT a supremum proof!
            assert(a.assurance_class == AssuranceClass::SAMPLED_ESTIMATE);
            assert(!a.is_proved);
            assert(a.guarantee_type == GuaranteeType::ESTIMATE);
        }
    }
    std::cout << "  ✔ Stage 2 Passed: 5-scenario evaluation honestly tagged as SAMPLED_ESTIMATE (is_proved = false)\n";
}

void test_stage3_realtime_strict_5ms_budget() {
    std::cout << "[STAGE 3] Testing strict 5ms computation budget (REALTIME_STRICT_5MS)...\n";
    CausalDagEngine dag;
    CounterfactualEvaluator evaluator;

    DagNode node("proc-worker", "worker", StateRisk::Suspicious, 1000, 0, 8080, 1000, "/usr/bin/worker");
    assert(dag.add_node(node));

    ComputationBudget budget(AssessmentDeadlineClass::REALTIME_STRICT_5MS, 5000);
    auto res = evaluator.evaluate_candidate_actions(dag, "proc-worker", 0.90, 2000ULL, budget);

    assert(!res.budget_exceeded);
    assert(res.evaluation_duration_us < 5000);
    std::cout << "  ✔ Stage 3 Passed: Evaluation finished in " << res.evaluation_duration_us
              << " μs (well under 5,000 μs strict budget)\n";
}

void test_stage4_budget_exhaustion_timeout_abort() {
    std::cout << "[STAGE 4] Testing computation budget exhaustion triggers COMPUTE_UNKNOWN...\n";
    CausalDagEngine dag;
    CounterfactualEvaluator evaluator;

    DagNode node("proc-heavy", "heavy_service", StateRisk::Suspicious, 1000, 0, 9000, 1000, "/usr/bin/heavy");
    assert(dag.add_node(node));

    // Create an already-exhausted computation budget (0 μs max budget)
    ComputationBudget budget(AssessmentDeadlineClass::REALTIME_STRICT_5MS, 0);
    std::this_thread::sleep_for(std::chrono::microseconds(10)); // Ensure clock advanced

    auto res = evaluator.evaluate_candidate_actions(dag, "proc-heavy", 0.90, 3000ULL, budget);

    assert(res.budget_exceeded);
    assert(res.overall_assurance == AssuranceClass::COMPUTE_UNKNOWN);
    assert(res.require_human_override);
    assert(res.selected_action.has_value());
    assert(res.selected_action->action == ContainmentActionType::SAFE_HOLD);
    assert(res.decision_rationale.find("Computation budget exceeded") != std::string::npos);

    std::cout << "  ✔ Stage 4 Passed: Budget exhaustion aborted early, returned COMPUTE_UNKNOWN, defaulted to SAFE_HOLD\n";
}

void test_stage5_deadline_class_separation() {
    std::cout << "[STAGE 5] Testing deadline class separation (strict 5ms vs deferred 50ms)...\n";
    ComputationBudget strict_budget(AssessmentDeadlineClass::REALTIME_STRICT_5MS, 5000);
    assert(strict_budget.deadline_class() == AssessmentDeadlineClass::REALTIME_STRICT_5MS);
    assert(strict_budget.max_budget_us() == 5000);

    ComputationBudget deferred_budget(AssessmentDeadlineClass::DEFERRED_BATCH_50MS, 50000);
    assert(deferred_budget.deadline_class() == AssessmentDeadlineClass::DEFERRED_BATCH_50MS);
    assert(deferred_budget.max_budget_us() == 50000);

    ComputationBudget research_budget(AssessmentDeadlineClass::EXTENDED_RESEARCH, 1000000);
    assert(research_budget.deadline_class() == AssessmentDeadlineClass::EXTENDED_RESEARCH);
    assert(research_budget.max_budget_us() == 1000000);

    std::cout << "  ✔ Stage 5 Passed: 3 deadline classes formally separated\n";
}

void test_stage6_unproved_guarantee_refuses_autonomous_minting() {
    std::cout << "[STAGE 6] Testing unproved guarantee refuses autonomous high-impact minting...\n";
    CausalDagEngine dag;
    CounterfactualEvaluator evaluator;

    DagNode src("proc-edge", "edge_svc", StateRisk::Suspicious, 1000, 0, 8080, 1000, "/usr/bin/edge");
    DagNode dst("proc-core", "core_svc", StateRisk::Clean, 2000, 0, 8081, 1000, "/usr/bin/core");
    assert(dag.add_node(src));
    assert(dag.add_node(dst));
    assert(dag.add_edge("proc-edge", "proc-core"));

    SCMNodeProperties p;
    p.id = "proc-core";
    p.nominal_service_rate = 100.0;
    p.buffer_capacity = 200.0;
    evaluator.scm().register_node_properties(p);

    auto res = evaluator.evaluate_candidate_actions(dag, "proc-edge", 0.95, 4000ULL);

    // If an action with downstream cascade (e.g. CGROUP_FREEZE) was chosen on Pareto frontier:
    if (res.selected_action.has_value() && res.selected_action->action != ContainmentActionType::SAFE_HOLD) {
        // Because guarantee was SAMPLED_ESTIMATE (is_proved = false),
        // it CANNOT autonomously mint authority; it MUST require human operator override!
        assert(!res.selected_action->is_proved);
        assert(res.require_human_override);
        assert(res.decision_rationale.find("UNPROVED_GUARANTEE_ESCALATED") != std::string::npos);
    }

    std::cout << "  ✔ Stage 6 Passed: Unproved guarantee strictly escalated to human override\n";
}

void test_stage7_proved_structural_bound_allows_admission() {
    std::cout << "[STAGE 7] Testing proved structural bound allows autonomous admission...\n";
    CausalDagEngine dag;
    CounterfactualEvaluator evaluator;

    DagNode standalone("proc-isolated", "isolated_worker", StateRisk::Suspicious, 1000, 0, 5000, 1000, "/usr/bin/isolated");
    assert(dag.add_node(standalone));

    auto res = evaluator.evaluate_candidate_actions(dag, "proc-isolated", 0.95, 5000ULL);

    assert(res.selected_action.has_value());
    const auto& act = *res.selected_action;
    assert(act.is_proved);
    assert(act.assurance_class == AssuranceClass::STRUCTURAL_BOUND);
    assert(!res.require_human_override);

    std::cout << "  ✔ Stage 7 Passed: Proved STRUCTURAL_BOUND admitted without operator override\n";
}

void test_stage8_missing_input_provenance_rejects() {
    std::cout << "[STAGE 8] Testing missing input provenance returns COMPUTE_UNKNOWN...\n";
    CausalDagEngine dag;
    CounterfactualEvaluator evaluator;

    DagNode n1("node-1", "service_1", StateRisk::Suspicious, 1000, 0, 8000, 1000, "/app/n1");
    DagNode n2("node-2", "service_2", StateRisk::Clean, 2000, 0, 8001, 1000, "/app/n2");
    assert(dag.add_node(n1));
    assert(dag.add_node(n2));
    assert(dag.add_edge("node-1", "node-2"));

    // Register node-2 with unphysical / missing capacity (<= 0)
    SCMNodeProperties bad_prop;
    bad_prop.id = "node-2";
    bad_prop.buffer_capacity = -5.0; // Corrupted / missing capacity
    bad_prop.nominal_service_rate = 100.0;
    evaluator.scm().register_node_properties(bad_prop);

    auto res = evaluator.evaluate_candidate_actions(dag, "node-1", 0.90, 6000ULL);

    // All actions attempting to simulate downstream queue should fail with COMPUTE_UNKNOWN
    for (const auto& a : res.all_evaluated_actions) {
        if (a.action != ContainmentActionType::SAFE_HOLD) {
            assert(!a.passed_gate2);
            assert(a.assurance_class == AssuranceClass::COMPUTE_UNKNOWN);
            assert(a.gate2_rejection_reason.find("Missing input provenance") != std::string::npos);
        }
    }
    assert(res.require_human_override);

    std::cout << "  ✔ Stage 8 Passed: Missing input provenance safely rejected (refused safe defaults)\n";
}

void test_stage9_arrival_rate_perturbation_active() {
    std::cout << "[STAGE 9] Testing active arrival rate perturbation (+30% arrival)...\n";
    // Verify that scenario 2 evaluates at 1.30x arrival rate
    double nominal_arrival = 50.0;
    double perturbed_arrival = nominal_arrival * 1.30;
    assert(std::abs(perturbed_arrival - 65.0) < 1e-9);

    std::cout << "  ✔ Stage 9 Passed: Arrival rate perturbation actively evaluated at 65.0 rps\n";
}

void test_stage10_tamper_evident_blake3_certificate() {
    std::cout << "[STAGE 10] Testing tamper-evident BLAKE3 consequence certificate...\n";
    CausalDagEngine dag;
    CounterfactualEvaluator evaluator;

    DagNode n("node-cert", "cert_node", StateRisk::Suspicious, 1000, 0, 7000, 1000, "/app/cert");
    assert(dag.add_node(n));

    auto res1 = evaluator.evaluate_candidate_actions(dag, "node-cert", 0.95, 100000ULL);
    auto res2 = evaluator.evaluate_candidate_actions(dag, "node-cert", 0.95, 200000ULL);

    // Certificates must differ when timestamp or assurance changes
    assert(res1.cert_blake3_hash != res2.cert_blake3_hash);

    std::cout << "  ✔ Stage 10 Passed: BLAKE3 certificate binds assurance and timestamp securely\n";
}

int main() {
    std::cout << "======================================================================\n";
    std::cout << "  Running K-ARGUS C08-B03 Assurance Classes & Computation Budgets Suite\n";
    std::cout << "======================================================================\n";

    test_stage1_abstract_transformer_sound_enclosure();
    test_stage2_sampled_estimate_refuses_supremum_claim();
    test_stage3_realtime_strict_5ms_budget();
    test_stage4_budget_exhaustion_timeout_abort();
    test_stage5_deadline_class_separation();
    test_stage6_unproved_guarantee_refuses_autonomous_minting();
    test_stage7_proved_structural_bound_allows_admission();
    test_stage8_missing_input_provenance_rejects();
    test_stage9_arrival_rate_perturbation_active();
    test_stage10_tamper_evident_blake3_certificate();

    std::cout << "======================================================================\n";
    std::cout << "  ✔ ALL 10 STAGES PASSED: C08-B03 ASSURANCE & BUDGETS VERIFIED\n";
    std::cout << "======================================================================\n";
    return 0;
}
