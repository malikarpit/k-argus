#pragma once

#include <cstdint>
#include <cstddef>
#include <vector>
#include <string>
#include "kargus/assess/scm_engine.hpp"

namespace kargus::assess {

/**
 * Configuration parameters for numerical fluid queue integration.
 */
struct FluidQueueConfig {
    double simulation_horizon_sec{5.0}; // 5-second transient analysis window
    double time_step_sec{0.01};         // 10ms Euler integration step
    double timeout_threshold_sec{1.0};  // Latency threshold triggering client timeout
    double default_retry_prob{0.25};    // Baseline client retry probability
};

/**
 * Outcome of dynamic fluid queue transient simulation.
 */
struct FluidQueueSimulationResult {
    double peak_queue_depth{0.0};
    double queue_capacity{0.0};
    bool buffer_overflow_occurred{false};
    double time_to_overflow_sec{-1.0}; // -1.0 if buffer capacity was never breached
    double predicted_dropped_requests{0.0};
    double retry_amplification_factor{1.0};
    double cascade_collapse_probability{0.0};
};

/**
 * Dynamic Fluid Queue Simulator (Problem 4 §6.3, Invariant P4-P05).
 * Evaluates continuous differential queue kinetics: dQ/dt = λ(t) - μ(t),
 * models retry amplification spirals: λ_eff = λ / (1 - r), and detects
 * impending buffer overflow and downstream cascade collapse.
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
        bool circuit_breaker_active
    ) const;

    /// Evaluates multi-hop queue cascade collapse risk across a downstream microservice dependency path.
    [[nodiscard]] double evaluate_cascade_risk(
        const std::vector<SCMNodeProperties>& downstream_chain,
        ContainmentActionType action
    ) const;

    const FluidQueueConfig& config() const noexcept { return config_; }

private:
    FluidQueueConfig config_;
};

} // namespace kargus::assess
