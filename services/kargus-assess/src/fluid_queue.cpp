#include "kargus/assess/fluid_queue.hpp"
#include <algorithm>
#include <cmath>

namespace kargus::assess {

FluidQueueSimulationResult FluidQueueSimulator::simulate_transient_response(
    double arrival_rate,
    double service_rate,
    double queue_capacity,
    double current_queue,
    double retry_probability,
    bool circuit_breaker_active,
    uint32_t max_retry_attempts
) const {
    FluidQueueSimulationResult result;
    result.queue_capacity = queue_capacity > 0.0 ? queue_capacity : 100.0;

    double q = std::max(0.0, current_queue);
    double peak_q = q;
    double dropped = 0.0;
    bool overflow_seen = false;
    double overflow_time = -1.0;
    double overflow_duration = 0.0;

    // Finite capped retry multiplier (EV-F31: rejects 1/(1-r) and r=1 singularities)
    uint32_t k = (max_retry_attempts > 0) ? max_retry_attempts : config_.max_retry_attempts;
    double retry_amplification = compute_capped_retry_multiplier(retry_probability, k);
    result.retry_amplification_factor = retry_amplification;

    double dt = config_.time_step_sec > 0.0 ? config_.time_step_sec : 0.01;
    double horizon = std::max(0.1, config_.simulation_horizon_sec);
    int num_steps = static_cast<int>(horizon / dt);

    CircuitBreakerState cb_state = CircuitBreakerState::CLOSED;
    uint32_t cb_trips = 0;
    double cb_open_time = 0.0;

    double trip_threshold = config_.cb_trip_threshold_ratio * result.queue_capacity;
    double reset_threshold = config_.cb_reset_threshold_ratio * result.queue_capacity;

    for (int step = 0; step < num_steps; ++step) {
        double current_time = step * dt;

        // Dynamic Circuit Breaker State Machine (Problem 4 §6.3)
        if (circuit_breaker_active) {
            if (cb_state == CircuitBreakerState::CLOSED) {
                if (q >= trip_threshold) {
                    cb_state = CircuitBreakerState::OPEN;
                    cb_trips++;
                }
            } else if (cb_state == CircuitBreakerState::OPEN) {
                cb_open_time += dt;
                if (q <= reset_threshold) {
                    cb_state = CircuitBreakerState::CLOSED;
                }
            }
        }

        // Effective arrival rate calculation
        double eff_lambda = arrival_rate;
        if (circuit_breaker_active && cb_state == CircuitBreakerState::OPEN) {
            // Circuit breaker sheds configured load fraction (e.g. 90%)
            eff_lambda *= (1.0 - config_.cb_shed_fraction);
        } else {
            // Check if queue latency exceeds timeout threshold
            double est_latency = (service_rate > 0.0) ? (q / service_rate) : 999.0;
            if (est_latency > config_.timeout_threshold_sec) {
                // Client timeouts trigger bounded retry amplification spiral
                eff_lambda *= retry_amplification;
            }
        }

        // Bounded effective service rate: NEVER SERVE NEGATIVE QUEUES!
        // In time dt, service cannot exceed available queue volume plus incoming flow
        double max_available_service = (q / dt) + eff_lambda;
        double eff_mu = std::min(service_rate, max_available_service);

        // Differential Euler step: dQ = (eff_lambda - eff_mu) * dt
        double dq = (eff_lambda - eff_mu) * dt;
        q += dq;

        // Physical non-negativity constraint
        if (q < 0.0) {
            q = 0.0;
        }

        // Bounded capacity saturation check
        if (q >= result.queue_capacity) {
            dropped += (q - result.queue_capacity);
            q = result.queue_capacity;
            overflow_duration += dt;
            if (!overflow_seen) {
                overflow_seen = true;
                overflow_time = current_time;
            }
        }

        if (q > peak_q) {
            peak_q = q;
        }
    }

    result.peak_queue_depth = peak_q;
    result.buffer_overflow_occurred = overflow_seen;
    result.time_to_overflow_sec = overflow_time;
    result.overflow_duration_sec = overflow_duration;
    result.predicted_dropped_requests = dropped;
    result.circuit_breaker_tripped = (cb_trips > 0);
    result.circuit_breaker_trips_count = cb_trips;
    result.time_spent_in_open_state_sec = cb_open_time;
    result.final_cb_state = cb_state;

    // Declared numerical error bound: O(dt) global truncation bound for Euler integration
    double max_flux = std::max(arrival_rate * retry_amplification, service_rate);
    result.declared_numerical_error_bound = 0.5 * max_flux * dt;

    // Epistemic assurance: Calibrated outage probability is explicitly NOT available
    // from arbitrary constants (Roadmap C08-B02 contract).
    result.calibrated_probability_available = false;

    // Structural uncalibrated collapse indicator in [0, 1]
    if (overflow_seen) {
        double overflow_ratio = std::clamp(overflow_duration / horizon, 0.0, 1.0);
        result.uncalibrated_cascade_risk_indicator = 0.50 + (0.50 * overflow_ratio);
    } else if (peak_q >= 0.80 * result.queue_capacity) {
        result.uncalibrated_cascade_risk_indicator = 0.20 * (peak_q / result.queue_capacity);
    } else {
        result.uncalibrated_cascade_risk_indicator = 0.01 * (peak_q / result.queue_capacity);
    }
    result.cascade_collapse_probability = result.uncalibrated_cascade_risk_indicator;

    return result;
}

ExactQueueSolution FluidQueueSimulator::solve_exact_piecewise_linear(
    double arrival_rate,
    double service_rate,
    double initial_queue,
    double queue_capacity,
    double horizon_sec
) noexcept {
    ExactQueueSolution sol;
    double q0 = std::max(0.0, initial_queue);
    double q_max = queue_capacity > 0.0 ? queue_capacity : 100.0;
    double t = std::max(0.0, horizon_sec);

    if (arrival_rate <= service_rate) {
        // Stable draining or equilibrium queue
        double drain_rate = service_rate - arrival_rate;
        if (drain_rate > 1e-9) {
            double t_drain = q0 / drain_rate;
            sol.drain_or_overflow_time_sec = t_drain;
            if (t >= t_drain) {
                sol.final_queue_depth = 0.0;
            } else {
                sol.final_queue_depth = q0 - (drain_rate * t);
            }
        } else {
            sol.drain_or_overflow_time_sec = -1.0;
            sol.final_queue_depth = q0;
        }
        sol.peak_queue_depth = q0;
        sol.will_overflow = false;
        sol.dropped_requests = 0.0;
    } else {
        // Accumulating queue: arrival > service
        double accum_rate = arrival_rate - service_rate;
        double remaining_cap = q_max - q0;
        if (remaining_cap <= 0.0) {
            sol.will_overflow = true;
            sol.drain_or_overflow_time_sec = 0.0;
            sol.peak_queue_depth = q_max;
            sol.final_queue_depth = q_max;
            sol.dropped_requests = accum_rate * t;
        } else {
            double t_overflow = remaining_cap / accum_rate;
            sol.drain_or_overflow_time_sec = t_overflow;
            if (t >= t_overflow) {
                sol.will_overflow = true;
                sol.peak_queue_depth = q_max;
                sol.final_queue_depth = q_max;
                sol.dropped_requests = accum_rate * (t - t_overflow);
            } else {
                sol.will_overflow = false;
                sol.peak_queue_depth = q0 + (accum_rate * t);
                sol.final_queue_depth = sol.peak_queue_depth;
                sol.dropped_requests = 0.0;
            }
        }
    }
    return sol;
}

double FluidQueueSimulator::evaluate_cascade_risk(
    const std::vector<SCMNodeProperties>& downstream_chain,
    ContainmentActionType action
) const {
    if (action == ContainmentActionType::SAFE_HOLD || downstream_chain.empty()) {
        return 0.0;
    }

    double cumulative_cascade_risk = 0.0;
    double current_transfer_degradation = 0.0;

    // Mechanism-specific containment action degradation (Problem 4 / Tiers E0-E5)
    switch (action) {
        case ContainmentActionType::SAFE_HOLD:
            current_transfer_degradation = 0.0;
            break;
        case ContainmentActionType::RATE_LIMIT:
            current_transfer_degradation = 0.30; // 30% capacity throttle
            break;
        case ContainmentActionType::CGROUP_FREEZE:
            current_transfer_degradation = 0.80; // Reversible service freeze
            break;
        case ContainmentActionType::NETWORK_ISOLATE:
            current_transfer_degradation = 1.00; // Network connection severed
            break;
        case ContainmentActionType::KILL_PROCESS:
            current_transfer_degradation = 1.00; // Hard termination
            break;
    }

    for (const auto& node : downstream_chain) {
        // Reduced service rate due to upstream dependency starvation or retry backpressure
        double effective_service = node.nominal_service_rate * (1.0 - (0.5 * current_transfer_degradation));
        double effective_arrival = node.nominal_service_rate * 0.70; // Baseline 70% load

        auto sim = simulate_transient_response(
            effective_arrival,
            effective_service,
            node.buffer_capacity,
            node.current_queue_depth,
            node.retry_probability,
            node.has_circuit_breaker
        );

        // Chain risk compounds monotonically (P4-D02)
        cumulative_cascade_risk = std::max(cumulative_cascade_risk, sim.uncalibrated_cascade_risk_indicator);

        // Cascade propagates further if buffer overflowed
        if (sim.buffer_overflow_occurred) {
            current_transfer_degradation = std::min(1.0, current_transfer_degradation + 0.25);
        }
    }

    return std::clamp(cumulative_cascade_risk, 0.0, 1.0);
}

} // namespace kargus::assess
