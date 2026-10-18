#include "kargus/assess/fluid_queue.hpp"
#include <iostream>
#include <cassert>

using namespace kargus::assess;

void test_stable_queue_kinetics() {
    std::cout << "[TEST] Running test_stable_queue_kinetics...\n";
    FluidQueueSimulator sim;

    // Arrival rate 50 req/s, service rate 100 req/s, capacity 200, initial 10
    auto res = sim.simulate_transient_response(
        50.0,  // lambda
        100.0, // mu
        200.0, // capacity
        10.0,  // current queue
        0.10,  // retry prob
        false  // circuit breaker
    );

    assert(!res.buffer_overflow_occurred);
    assert(res.predicted_dropped_requests == 0.0);
    assert(res.cascade_collapse_probability < 0.10);
    assert(res.time_to_overflow_sec < 0.0);
    std::cout << "  ✔ Passed test_stable_queue_kinetics\n";
}

void test_queue_overflow_and_retry_spiral() {
    std::cout << "[TEST] Running test_queue_overflow_and_retry_spiral...\n";
    FluidQueueSimulator sim;

    // Severely degraded service: arrival rate 120 req/s, service rate 20 req/s, capacity 50
    auto res = sim.simulate_transient_response(
        120.0, // lambda
        20.0,  // mu
        50.0,  // capacity
        10.0,  // current queue
        0.40,  // retry prob
        false  // circuit breaker disabled
    );

    assert(res.buffer_overflow_occurred);
    assert(res.time_to_overflow_sec >= 0.0);
    assert(res.predicted_dropped_requests > 0.0);
    assert(res.cascade_collapse_probability > 0.50);
    assert(res.retry_amplification_factor > 1.5);
    std::cout << "  ✔ Passed test_queue_overflow_and_retry_spiral\n";
}

void test_circuit_breaker_protection() {
    std::cout << "[TEST] Running test_circuit_breaker_protection...\n";
    FluidQueueSimulator sim;

    // Same overload scenario with circuit breaker enabled
    auto res_without_cb = sim.simulate_transient_response(150.0, 30.0, 100.0, 20.0, 0.30, false);
    auto res_with_cb = sim.simulate_transient_response(150.0, 30.0, 100.0, 20.0, 0.30, true);

    // Circuit breaker sheds 90% load upon reaching 85% capacity, reducing drops significantly
    assert(res_with_cb.predicted_dropped_requests < res_without_cb.predicted_dropped_requests);
    std::cout << "  ✔ Passed test_circuit_breaker_protection (Drops: "
              << res_with_cb.predicted_dropped_requests << " with CB vs "
              << res_without_cb.predicted_dropped_requests << " without CB)\n";
}

void test_downstream_cascade_chain() {
    std::cout << "[TEST] Running test_downstream_cascade_chain...\n";
    FluidQueueSimulator sim;

    std::vector<SCMNodeProperties> chain;
    for (int i = 0; i < 3; ++i) {
        SCMNodeProperties node;
        node.id = "svc-" + std::to_string(i);
        node.nominal_service_rate = 100.0;
        node.buffer_capacity = 150.0;
        node.current_queue_depth = 20.0;
        node.retry_probability = 0.20;
        node.has_circuit_breaker = true;
        chain.push_back(node);
    }

    double risk_hold = sim.evaluate_cascade_risk(chain, ContainmentActionType::SAFE_HOLD);
    assert(risk_hold == 0.0);

    double risk_throttle = sim.evaluate_cascade_risk(chain, ContainmentActionType::RATE_LIMIT);
    double risk_freeze = sim.evaluate_cascade_risk(chain, ContainmentActionType::CGROUP_FREEZE);
    double risk_isolate = sim.evaluate_cascade_risk(chain, ContainmentActionType::NETWORK_ISOLATE);

    // Harder containment primitives cause higher downstream cascade risk
    assert(risk_throttle <= risk_freeze);
    assert(risk_freeze <= risk_isolate);
    std::cout << "  ✔ Passed test_downstream_cascade_chain (Hold: " << risk_hold
              << ", Throttle: " << risk_throttle << ", Freeze: " << risk_freeze
              << ", Isolate: " << risk_isolate << ")\n";
}

int main() {
    std::cout << "======================================================================\n";
    std::cout << "  Running K-ARGUS Fluid Queue Simulator Unit Tests (Path C)\n";
    std::cout << "======================================================================\n";

    test_stable_queue_kinetics();
    test_queue_overflow_and_retry_spiral();
    test_circuit_breaker_protection();
    test_downstream_cascade_chain();

    std::cout << "✔ ALL FLUID QUEUE SIMULATOR TESTS PASSED\n";
    return 0;
}
