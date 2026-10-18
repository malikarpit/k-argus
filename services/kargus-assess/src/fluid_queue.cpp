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
    bool circuit_breaker_active
) const {
    FluidQueueSimulationResult result;
    result.queue_capacity = queue_capacity > 0.0 ? queue_capacity : 100.0;

    double q = std::max(0.0, current_queue);
    double peak_q = q;
    double dropped = 0.0;
    bool overflow_seen = false;
    double overflow_time = -1.0;

    // Bound retry probability to prevent mathematical singularity at r = 1.0
    double bounded_r = std::clamp(retry_probability, 0.0, 0.90);
    double retry_amplification = 1.0 / (1.0 - bounded_r);
    result.retry_amplification_factor = retry_amplification;

    double dt = config_.time_step_sec > 0.0 ? config_.time_step_sec : 0.01;
    int num_steps = static_cast<int>(std::max(0.1, config_.simulation_horizon_sec) / dt);

    bool cb_tripped = false;

    for (int step = 0; step < num_steps; ++step) {
        double current_time = step * dt;

        // Circuit Breaker Logic: trip to OPEN when buffer reaches 85% capacity (Problem 4 §6.3)
        if (circuit_breaker_active && q >= 0.85 * result.queue_capacity) {
            cb_tripped = true;
        }

        // Effective arrival rate calculation
        double eff_lambda = arrival_rate;
        if (cb_tripped) {
            // Circuit breaker sheds 90% of incoming load to protect service
            eff_lambda *= 0.10;
        } else {
            // Check if queue latency exceeds timeout threshold
            double est_latency = (service_rate > 0.0) ? (q / service_rate) : 999.0;
            if (est_latency > config_.timeout_threshold_sec) {
                // Client timeouts trigger retry amplification spiral
                eff_lambda *= retry_amplification;
            }
        }

        // Effective service rate: cannot serve if queue is empty
        double eff_mu = (q > 0.0) ? service_rate : 0.0;

        // Differential Euler step: dQ = (lambda - mu) * dt
        double dq = (eff_lambda - eff_mu) * dt;
        q += dq;

        // Bounded capacity saturation check
        if (q >= result.queue_capacity) {
            dropped += (q - result.queue_capacity);
            q = result.queue_capacity;
            if (!overflow_seen) {
                overflow_seen = true;
                overflow_time = current_time;
            }
        } else if (q < 0.0) {
            q = 0.0;
        }

        if (q > peak_q) {
            peak_q = q;
        }
    }

    result.peak_queue_depth = peak_q;
    result.buffer_overflow_occurred = overflow_seen;
    result.time_to_overflow_sec = overflow_time;
    result.predicted_dropped_requests = dropped;

    // Calculate probability of queue-induced cascade collapse
    if (overflow_seen) {
        double severity = std::clamp(dropped / (result.queue_capacity + 1.0), 0.0, 1.0);
        result.cascade_collapse_probability = 0.60 + (0.40 * severity);
    } else if (peak_q >= 0.80 * result.queue_capacity) {
        result.cascade_collapse_probability = 0.25 * (peak_q / result.queue_capacity);
    } else {
        result.cascade_collapse_probability = 0.02 * (peak_q / result.queue_capacity);
    }

    return result;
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

    switch (action) {
        case ContainmentActionType::RATE_LIMIT:
            current_transfer_degradation = 0.30; // 30% capacity throttle
            break;
        case ContainmentActionType::CGROUP_FREEZE:
            current_transfer_degradation = 0.80; // Severe immediate backlog
            break;
        case ContainmentActionType::NETWORK_ISOLATE:
        case ContainmentActionType::KILL_PROCESS:
            current_transfer_degradation = 1.00; // 100% capacity loss
            break;
        default:
            current_transfer_degradation = 0.0;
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
        cumulative_cascade_risk = std::max(cumulative_cascade_risk, sim.cascade_collapse_probability);

        // Cascade propagates further if buffer overflowed
        if (sim.buffer_overflow_occurred) {
            current_transfer_degradation = std::min(1.0, current_transfer_degradation + 0.25);
        }
    }

    return std::clamp(cumulative_cascade_risk, 0.0, 1.0);
}

} // namespace kargus::assess
