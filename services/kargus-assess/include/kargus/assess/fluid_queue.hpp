#pragma once

#include <cstdint>
#include <cstddef>
#include <vector>
#include <string>
#include <cmath>
#include <algorithm>
#include "kargus/assess/scm_engine.hpp"

namespace kargus::assess {

/**
 * State of dynamic circuit breaker protecting downstream service buffers.
 */
enum class CircuitBreakerState : uint8_t {
    CLOSED    = 0, // Normal operation: full traffic admission
    OPEN      = 1, // Tripped: shedding incoming load to protect service
    HALF_OPEN = 2  // Probing recovery under reduced admission
};

/**
 * Computes finite capped retry multiplier (EV-F31 / Problem 4 §6.3).
 * Under request retry probability r and finite attempt cap K:
 *   E[N] = sum_{j=0}^{K-1} r^j = (1 - r^K) / (1 - r)  for 0 <= r < 1.0
 *   E[N] = K                                          for r = 1.0
 * Rejects infinite geometric series assumption (1 / (1 - r)) and eliminates
 * mathematical singularities at r = 1.0.
 */
[[nodiscard]] inline double compute_capped_retry_multiplier(
    double retry_prob,
    uint32_t max_attempts
) noexcept {
    if (max_attempts <= 1 || retry_prob <= 0.0) {
        return 1.0;
    }
    double r = std::clamp(retry_prob, 0.0, 1.0);
    if (std::abs(r - 1.0) < 1e-9) {
        return static_cast<double>(max_attempts);
    }
    return (1.0 - std::pow(r, static_cast<double>(max_attempts))) / (1.0 - r);
}

/**
 * Configuration parameters for numerical fluid queue integration.
 */
struct FluidQueueConfig {
    double simulation_horizon_sec{5.0};     // 5-second transient analysis window
    double time_step_sec{0.01};             // 10ms Euler integration step
    double timeout_threshold_sec{1.0};      // Latency threshold triggering client timeout
    double default_retry_prob{0.25};        // Baseline client retry probability
    uint32_t max_retry_attempts{3};         // Bounded finite retry attempt cap (EV-F31)
    double cb_trip_threshold_ratio{0.85};   // Trip to OPEN when buffer reaches 85% capacity
    double cb_reset_threshold_ratio{0.40};  // Reset to CLOSED when buffer drains below 40% capacity
    double cb_shed_fraction{0.90};          // Load fraction shed during OPEN state (90%)
};

/**
 * Outcome of dynamic fluid queue transient simulation.
 */
struct FluidQueueSimulationResult {
    double peak_queue_depth{0.0};
    double queue_capacity{0.0};
    bool buffer_overflow_occurred{false};
    double time_to_overflow_sec{-1.0};      // -1.0 if buffer capacity was never breached
    double overflow_duration_sec{0.0};      // Total time spent saturated at capacity
    double predicted_dropped_requests{0.0};
    double retry_amplification_factor{1.0};

    // Circuit breaker state tracking
    bool circuit_breaker_tripped{false};
    uint32_t circuit_breaker_trips_count{0};
    double time_spent_in_open_state_sec{0.0};
    CircuitBreakerState final_cb_state{CircuitBreakerState::CLOSED};

    // Declared numerical error bound: O(dt) global truncation bound for Euler integration
    double declared_numerical_error_bound{0.0};

    // Assurance telemetry: explicitly flags that calibrated probability is NOT inferred
    // from arbitrary constants (Roadmap C08-B02 contract).
    bool calibrated_probability_available{false};
    double uncalibrated_cascade_risk_indicator{0.0};

    // Backward-compatibility alias for existing evaluators
    double cascade_collapse_probability{0.0};
};

/**
 * Analytical exact solution for piecewise-linear constant (lambda, mu) queues.
 */
struct ExactQueueSolution {
    double drain_or_overflow_time_sec{-1.0};
    double peak_queue_depth{0.0};
    double final_queue_depth{0.0};
    bool will_overflow{false};
    double dropped_requests{0.0};
};

/**
 * Dynamic Fluid Queue Simulator (Problem 4 §6.3, Invariant P4-P05).
 * Evaluates continuous differential queue kinetics: dQ/dt = lambda(t) - mu(t),
 * models bounded retry amplification with finite caps, enforces physical non-negative
 * queues (never serves negative queues), and provides declared numerical error bounds.
 */
class FluidQueueSimulator {
public:
    explicit FluidQueueSimulator(FluidQueueConfig config = {}) : config_(config) {}
    ~FluidQueueSimulator() = default;

    /// Simulates dynamic queue evolution when an entity's service capacity is modulated by containment.
    [[nodiscard]] FluidQueueSimulationResult simulate_transient_response(
        double arrival_rate,
        double service_rate,
        double queue_capacity,
        double current_queue,
        double retry_probability,
        bool circuit_breaker_active,
        uint32_t max_retry_attempts = 3
    ) const;

    /// Closed-form exact analytical solution for piecewise-constant (lambda, mu) queues.
    [[nodiscard]] static ExactQueueSolution solve_exact_piecewise_linear(
        double arrival_rate,
        double service_rate,
        double initial_queue,
        double queue_capacity,
        double horizon_sec
    ) noexcept;

    /// Evaluates multi-hop queue cascade collapse risk across a downstream microservice dependency path.
    [[nodiscard]] double evaluate_cascade_risk(
        const std::vector<SCMNodeProperties>& downstream_chain,
        ContainmentActionType action
    ) const;

    const FluidQueueConfig& config() const noexcept { return config_; }
    FluidQueueConfig& config() noexcept { return config_; }

private:
    FluidQueueConfig config_;
};

} // namespace kargus::assess
