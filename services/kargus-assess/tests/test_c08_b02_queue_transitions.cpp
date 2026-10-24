#include "kargus/assess/fluid_queue.hpp"
#include "kargus/assess/scm_engine.hpp"
#include "kargus/assess/dag_engine.hpp"
#include "kargus/assess/action_translation.hpp"
#include <iostream>
#include <cassert>
#include <cmath>
#include <vector>
#include <string>

using namespace kargus::assess;

void test_stage1_exact_solvable_stable_queue() {
    std::cout << "[STAGE 1] Testing exact solvable stable queue (lambda < mu)...\n";
    // Scenario 1: arrival = 20, service = 40, initial = 50, capacity = 200, horizon = 5.0s
    // Net drift = -20. Drain time = 50 / 20 = 2.5s. Final queue = 0.0.
    double lambda = 20.0;
    double mu = 40.0;
    double q0 = 50.0;
    double q_max = 200.0;
    double horizon = 5.0;

    // 1. Analytical exact solution
    auto exact = FluidQueueSimulator::solve_exact_piecewise_linear(lambda, mu, q0, q_max, horizon);
    assert(!exact.will_overflow);
    assert(std::abs(exact.drain_or_overflow_time_sec - 2.5) < 1e-9);
    assert(std::abs(exact.peak_queue_depth - 50.0) < 1e-9);
    assert(std::abs(exact.final_queue_depth - 0.0) < 1e-9);
    assert(std::abs(exact.dropped_requests - 0.0) < 1e-9);

    // 2. Numerical fluid simulation
    FluidQueueConfig cfg;
    cfg.simulation_horizon_sec = horizon;
    cfg.time_step_sec = 0.01;
    FluidQueueSimulator sim(cfg);

    auto num = sim.simulate_transient_response(lambda, mu, q_max, q0, 0.0, false, 1);
    assert(!num.buffer_overflow_occurred);
    assert(num.time_to_overflow_sec < 0.0);
    assert(std::abs(num.peak_queue_depth - exact.peak_queue_depth) < 1e-6);
    assert(std::abs(num.predicted_dropped_requests - exact.dropped_requests) < 1e-6);
    assert(!num.calibrated_probability_available);

    std::cout << "  ✔ Stage 1 Passed: Exact drain time 2.5s matched numerical simulation\n";
}

void test_stage2_exact_solvable_overflow_queue() {
    std::cout << "[STAGE 2] Testing exact solvable overflow queue (lambda > mu)...\n";
    // Scenario 2: arrival = 50, service = 20, initial = 10, capacity = 100, horizon = 5.0s
    // Net drift = +30. Overflow time = (100 - 10) / 30 = 3.0s.
    // Overflow duration = 5.0 - 3.0 = 2.0s. Dropped requests = 30 * 2.0 = 60.0.
    double lambda = 50.0;
    double mu = 20.0;
    double q0 = 10.0;
    double q_max = 100.0;
    double horizon = 5.0;

    // 1. Analytical exact solution
    auto exact = FluidQueueSimulator::solve_exact_piecewise_linear(lambda, mu, q0, q_max, horizon);
    assert(exact.will_overflow);
    assert(std::abs(exact.drain_or_overflow_time_sec - 3.0) < 1e-9);
    assert(std::abs(exact.peak_queue_depth - 100.0) < 1e-9);
    assert(std::abs(exact.final_queue_depth - 100.0) < 1e-9);
    assert(std::abs(exact.dropped_requests - 60.0) < 1e-9);

    // 2. Numerical fluid simulation
    FluidQueueConfig cfg;
    cfg.simulation_horizon_sec = horizon;
    cfg.time_step_sec = 0.01;
    FluidQueueSimulator sim(cfg);

    auto num = sim.simulate_transient_response(lambda, mu, q_max, q0, 0.0, false, 1);
    assert(num.buffer_overflow_occurred);
    assert(std::abs(num.time_to_overflow_sec - 3.0) < 0.02); // within 1 time step
    assert(std::abs(num.peak_queue_depth - 100.0) < 1e-6);
    assert(std::abs(num.predicted_dropped_requests - 60.0) < 0.5);
    assert(!num.calibrated_probability_available);

    std::cout << "  ✔ Stage 2 Passed: Exact overflow time 3.0s and 60.0 drops matched numerical simulation\n";
}

void test_stage3_zero_capacity_freeze_queue() {
    std::cout << "[STAGE 3] Testing zero capacity / cgroup freeze intervention (mu = 0)...\n";
    // Scenario 3: arrival = 25, service = 0 (cgroup freeze), initial = 0, capacity = 50, horizon = 4.0s
    // Net drift = +25. Overflow time = 50 / 25 = 2.0s.
    // Dropped requests = 25 * (4.0 - 2.0) = 50.0.
    double lambda = 25.0;
    double mu = 0.0;
    double q0 = 0.0;
    double q_max = 50.0;
    double horizon = 4.0;

    auto exact = FluidQueueSimulator::solve_exact_piecewise_linear(lambda, mu, q0, q_max, horizon);
    assert(exact.will_overflow);
    assert(std::abs(exact.drain_or_overflow_time_sec - 2.0) < 1e-9);
    assert(std::abs(exact.peak_queue_depth - 50.0) < 1e-9);
    assert(std::abs(exact.dropped_requests - 50.0) < 1e-9);

    FluidQueueConfig cfg;
    cfg.simulation_horizon_sec = horizon;
    cfg.time_step_sec = 0.01;
    FluidQueueSimulator sim(cfg);

    auto num = sim.simulate_transient_response(lambda, mu, q_max, q0, 0.0, false, 1);
    assert(num.buffer_overflow_occurred);
    assert(std::abs(num.time_to_overflow_sec - 2.0) < 0.02);
    assert(std::abs(num.peak_queue_depth - 50.0) < 1e-6);
    assert(std::abs(num.predicted_dropped_requests - 50.0) < 0.5);

    std::cout << "  ✔ Stage 3 Passed: Freeze mu=0 overflowed at 2.0s with 50.0 dropped requests\n";
}

void test_stage4_finite_retry_caps_ev_f31() {
    std::cout << "[STAGE 4] Testing finite capped retry multiplier (EV-F31)...\n";
    // Test helper directly:
    // 1. K = 3, r = 0.5 -> (1 - 0.5^3) / (1 - 0.5) = 0.875 / 0.5 = 1.75
    double mult_half = compute_capped_retry_multiplier(0.5, 3);
    assert(std::abs(mult_half - 1.75) < 1e-9);

    // 2. K = 4, r = 1.0 -> strictly 4.0 (no division by zero, no infinite series assumption)
    double mult_unity = compute_capped_retry_multiplier(1.0, 4);
    assert(std::abs(mult_unity - 4.0) < 1e-9);

    // 3. K = 1, r = 0.9 -> strictly 1.0 (no retries permitted)
    double mult_k1 = compute_capped_retry_multiplier(0.9, 1);
    assert(std::abs(mult_k1 - 1.0) < 1e-9);

    // 4. K = 0 -> strictly 1.0
    double mult_k0 = compute_capped_retry_multiplier(0.5, 0);
    assert(std::abs(mult_k0 - 1.0) < 1e-9);

    // 5. r = 0.0 -> strictly 1.0
    double mult_r0 = compute_capped_retry_multiplier(0.0, 5);
    assert(std::abs(mult_r0 - 1.0) < 1e-9);

    // End-to-end integration:
    // lambda = 20, mu = 30, initial = 10, capacity = 50, horizon = 2.0s, timeout_threshold = 0.2s
    // Initial latency = 10 / 30 = 0.333s > 0.2s -> triggers retry amplification = 1.75
    // Effective arrival = 20 * 1.75 = 35.0 -> net drift = 35.0 - 30.0 = +5.0 rps.
    // Over 2.0s: Q(2.0) = 10.0 + 5.0 * 2.0 = 20.0. No overflow (20 < 50).
    FluidQueueConfig cfg;
    cfg.simulation_horizon_sec = 2.0;
    cfg.time_step_sec = 0.01;
    cfg.timeout_threshold_sec = 0.2;
    FluidQueueSimulator sim(cfg);

    auto res = sim.simulate_transient_response(20.0, 30.0, 50.0, 10.0, 0.5, false, 3);
    assert(std::abs(res.retry_amplification_factor - 1.75) < 1e-9);
    assert(!res.buffer_overflow_occurred);
    assert(std::abs(res.peak_queue_depth - 20.0) < 0.2);

    std::cout << "  ✔ Stage 4 Passed: Finite retry cap E[N] = 1.75 and r=1.0 -> 4.0 verified\n";
}

void test_stage5_circuit_breaker_transitions() {
    std::cout << "[STAGE 5] Testing circuit breaker state transitions and load shedding...\n";
    // Arrival = 60, Service = 30, Initial = 70, Capacity = 100, Horizon = 5.0s
    // Without CB: net drift = +30. Reaches capacity in (100 - 70) / 30 = 1.0s.
    // With CB: trip threshold = 85% (85.0).
    // Reaches 85 in (85 - 70) / 30 = 0.5s -> CB trips to OPEN!
    // Sheds 90% load -> effective arrival = 60 * 0.10 = 6.0 rps.
    // Net drift becomes 6.0 - 30.0 = -24.0 rps -> queue drains!
    FluidQueueConfig cfg;
    cfg.simulation_horizon_sec = 5.0;
    cfg.time_step_sec = 0.01;
    cfg.cb_trip_threshold_ratio = 0.85;
    cfg.cb_reset_threshold_ratio = 0.40;
    cfg.cb_shed_fraction = 0.90;
    FluidQueueSimulator sim(cfg);

    // 1. Without circuit breaker -> buffer overflows
    auto res_no_cb = sim.simulate_transient_response(60.0, 30.0, 100.0, 70.0, 0.0, false, 1);
    assert(res_no_cb.buffer_overflow_occurred);
    assert(res_no_cb.predicted_dropped_requests > 0.0);

    // 2. With circuit breaker -> CB trips, sheds load, prevents overflow!
    auto res_cb = sim.simulate_transient_response(60.0, 30.0, 100.0, 70.0, 0.0, true, 1);
    assert(res_cb.circuit_breaker_tripped);
    assert(res_cb.circuit_breaker_trips_count >= 1);
    assert(res_cb.time_spent_in_open_state_sec > 0.0);
    assert(!res_cb.buffer_overflow_occurred);
    assert(res_cb.predicted_dropped_requests == 0.0);
    assert(res_cb.peak_queue_depth < 100.0);

    std::cout << "  ✔ Stage 5 Passed: Circuit breaker tripped at 85% capacity, shed 90% load, 0 drops\n";
}

void test_stage6_non_negative_queue_guard() {
    std::cout << "[STAGE 6] Testing physical non-negative queue guard (never serve negative queues)...\n";
    // Large time step dt = 0.05s, very small initial queue Q0 = 5.0, high service rate mu = 200.0
    // mu * dt = 10.0 > Q0 + lambda * dt = 5.0 + 0.5 = 5.5.
    // If service rate were unconstrained, q would drop to -4.5 in step 1!
    // With physical bounding mu_eff = min(mu, q/dt + lambda), q drops cleanly to 0.0 and stays >= 0.0.
    FluidQueueConfig cfg;
    cfg.simulation_horizon_sec = 1.0;
    cfg.time_step_sec = 0.05;
    FluidQueueSimulator sim(cfg);

    auto res = sim.simulate_transient_response(10.0, 200.0, 50.0, 5.0, 0.0, false, 1);
    assert(!res.buffer_overflow_occurred);
    assert(res.predicted_dropped_requests == 0.0);
    assert(std::abs(res.peak_queue_depth - 5.0) < 1e-9);

    std::cout << "  ✔ Stage 6 Passed: Negative queue excursions strictly prevented by physical bounding\n";
}

void test_stage7_dt_refinement_convergence() {
    std::cout << "[STAGE 7] Testing time-step refinement convergence O(dt)...\n";
    // Overload scenario: arrival = 45, service = 25, initial = 5, capacity = 80, horizon = 3.0s
    // Exact net drift = +20. Time to overflow = (80 - 5) / 20 = 3.75s (does not overflow in 3.0s).
    // Exact final queue = 5.0 + 20.0 * 3.0 = 65.0.
    double lambda = 45.0;
    double mu = 25.0;
    double q0 = 5.0;
    double q_max = 80.0;
    double horizon = 3.0;

    auto exact = FluidQueueSimulator::solve_exact_piecewise_linear(lambda, mu, q0, q_max, horizon);
    assert(std::abs(exact.final_queue_depth - 65.0) < 1e-9);

    std::vector<double> dt_steps = {0.05, 0.01, 0.002, 0.0005};
    double prev_error = 1e9;

    for (double dt : dt_steps) {
        FluidQueueConfig cfg;
        cfg.simulation_horizon_sec = horizon;
        cfg.time_step_sec = dt;
        FluidQueueSimulator sim(cfg);

        auto num = sim.simulate_transient_response(lambda, mu, q_max, q0, 0.0, false, 1);
        double error = std::abs(num.peak_queue_depth - exact.peak_queue_depth);
        assert(num.declared_numerical_error_bound > 0.0);
        // Numerical error should be bounded by declared bound
        assert(error <= num.declared_numerical_error_bound + 1e-4);
        assert(error <= prev_error + 1e-6);
        prev_error = error;
    }

    std::cout << "  ✔ Stage 7 Passed: Time-step refinement converges within declared error bounds\n";
}

void test_stage8_no_arbitrary_calibrated_probabilities() {
    std::cout << "[STAGE 8] Testing rejection of arbitrary calibrated probabilities...\n";
    FluidQueueSimulator sim;
    auto res = sim.simulate_transient_response(100.0, 20.0, 50.0, 10.0, 0.20, false, 3);

    // Invariant: System explicitly refuses to claim calibrated probability without empirical calibration
    assert(!res.calibrated_probability_available);
    assert(res.uncalibrated_cascade_risk_indicator >= 0.0 && res.uncalibrated_cascade_risk_indicator <= 1.0);
    assert(res.cascade_collapse_probability == res.uncalibrated_cascade_risk_indicator);

    std::cout << "  ✔ Stage 8 Passed: Calibrated probability correctly flagged as unavailable\n";
}

void test_stage9_exhaustive_ev_f31_action_mapping() {
    std::cout << "[STAGE 9] Testing exhaustive EV-F31 action translation (no integer casting)...\n";
    // Check all internal actions
    auto hold = to_wire_action(ContainmentActionType::SAFE_HOLD);
    assert(hold.has_value());
    assert(hold->wire_value == 6); // Wire 6 is SAFE_HOLD
    assert(hold->certificate_name == "SAFE_HOLD");

    auto freeze = to_wire_action(ContainmentActionType::CGROUP_FREEZE);
    assert(freeze.has_value());
    assert(freeze->wire_value == 1); // Wire 1 is CGROUP_FREEZE
    assert(freeze->certificate_name == "CGROUP_FREEZE");

    auto isolate = to_wire_action(ContainmentActionType::NETWORK_ISOLATE);
    assert(isolate.has_value());
    assert(isolate->wire_value == 3); // Wire 3 is NETWORK_ISOLATE
    assert(isolate->certificate_name == "NETWORK_ISOLATE");

    auto kill = to_wire_action(ContainmentActionType::KILL_PROCESS);
    assert(kill.has_value());
    assert(kill->wire_value == 4); // Wire 4 is PROCESS_TERMINATE
    assert(kill->certificate_name == "PROCESS_TERMINATE");

    // Internal RATE_LIMIT (2) has NO corresponding wire operation in proposal.proto
    auto rate_limit = to_wire_action(ContainmentActionType::RATE_LIMIT);
    assert(!rate_limit.has_value());

    // Resolve proposal action: unsupported RATE_LIMIT must escalate to SAFE_HOLD wire 6 with rejected = true
    auto resolved_rl = resolve_proposal_action(ContainmentActionType::RATE_LIMIT);
    assert(resolved_rl.rejected);
    assert(resolved_rl.mapping.wire_value == 6);

    // Invalid enum values must reject rather than invent a freeze fallback
    for (uint32_t invalid : {4U, 7U, 10U, 999U}) {
        auto invalid_act = static_cast<ContainmentActionType>(invalid);
        assert(!to_wire_action(invalid_act).has_value());
        auto res = resolve_proposal_action(invalid_act);
        assert(res.rejected);
        assert(res.mapping.wire_value == 6);
    }

    std::cout << "  ✔ Stage 9 Passed: Exhaustive EV-F31 action translation verified\n";
}

void test_stage10_tiny_graph_surgery_preserves_outgoing_edges() {
    std::cout << "[STAGE 10] Testing tiny graph surgery preserves outgoing edges...\n";
    // Tiny graph: A -> B -> C
    CausalDagEngine dag;
    DagNode na("node-A", "ingress", StateRisk::Clean, 1000, 0, 100, 0, "/app/ingress");
    DagNode nb("node-B", "service-processor", StateRisk::Suspicious, 2000, 0, 101, 1000, "/app/proc");
    DagNode nc("node-C", "database", StateRisk::Clean, 3000, 0, 102, 1000, "/app/db");

    assert(dag.add_node(na));
    assert(dag.add_node(nb));
    assert(dag.add_node(nc));

    assert(dag.add_edge("node-A", "node-B"));
    assert(dag.add_edge("node-B", "node-C"));

    SCMEngine scm;
    SCMNodeProperties prop_b;
    prop_b.id = "node-B";
    prop_b.nominal_service_rate = 100.0;
    scm.register_node_properties(prop_b);

    SCMNodeProperties prop_c;
    prop_c.id = "node-C";
    prop_c.nominal_service_rate = 100.0;
    scm.register_node_properties(prop_c);

    // Perform Judea Pearl do(B = CGROUP_FREEZE)
    auto surgery = scm.perform_graph_surgery(dag, "node-B", ContainmentActionType::CGROUP_FREEZE);
    assert(!surgery.violates_critical_invariant);
    assert(surgery.clamped_state == NodeStructuralState::FROZEN);

    // 1. Incoming edge to B must be severed
    bool incoming_severed = false;
    for (const auto& edge : surgery.severed_edges) {
        if (edge == "node-A -> node-B") {
            incoming_severed = true;
        }
    }
    assert(incoming_severed);

    // 2. CRITICAL ROADMAP INVARIANT: Outgoing edge B -> C must NOT be cut!
    for (const auto& edge : surgery.severed_edges) {
        assert(edge != "node-B -> node-C");
    }

    // 3. Downstream structure is preserved: node-C is reached as an impacted descendant
    bool c_reached = false;
    for (const auto& node_id : surgery.reachable_impacted_nodes) {
        if (node_id == "node-C") {
            c_reached = true;
        }
    }
    assert(c_reached);

    std::cout << "  ✔ Stage 10 Passed: Outgoing edges strictly preserved in G_{B}; downstream consequence evaluated\n";
}

int main() {
    std::cout << "======================================================================\n";
    std::cout << "  Running K-ARGUS C08-B02 Queue & Intervention Verification Suite\n";
    std::cout << "======================================================================\n";

    test_stage1_exact_solvable_stable_queue();
    test_stage2_exact_solvable_overflow_queue();
    test_stage3_zero_capacity_freeze_queue();
    test_stage4_finite_retry_caps_ev_f31();
    test_stage5_circuit_breaker_transitions();
    test_stage6_non_negative_queue_guard();
    test_stage7_dt_refinement_convergence();
    test_stage8_no_arbitrary_calibrated_probabilities();
    test_stage9_exhaustive_ev_f31_action_mapping();
    test_stage10_tiny_graph_surgery_preserves_outgoing_edges();

    std::cout << "======================================================================\n";
    std::cout << "  ✔ ALL 10 STAGES PASSED: C08-B02 QUEUE TRANSITION SEMANTICS VERIFIED\n";
    std::cout << "======================================================================\n";
    return 0;
}
