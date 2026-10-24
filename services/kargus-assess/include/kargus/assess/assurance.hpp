#pragma once

#include <cstdint>
#include <cstddef>
#include <string>
#include <string_view>
#include <chrono>
#include <cmath>
#include <algorithm>
#include "kargus/assess/scm_engine.hpp"
#include "kargus/assess/fluid_queue.hpp"

namespace kargus::assess {

/**
 * Epistemic Assurance Classes (Problem 4 §8.7, Roadmap C08-B03).
 * Formally separates mathematical proofs, sound interval over-approximations,
 * calibrated statistics, and sampled point estimates.
 */
enum class AssuranceClass : uint8_t {
    STRUCTURAL_BOUND           = 0, // Deterministic topological / capacity bound (e.g. cut, max flux)
    INTERVAL_OVERAPPROXIMATION = 1, // Abstract transformer sound interval [y_min, y_max] enclosing all concrete outcomes
    BOUNDED_ENUMERATION        = 2, // Exhaustive verification across finite discrete parameter grid
    CALIBRATED_PROBABILITY     = 3, // Empirically calibrated distribution with declared confidence alpha
    SAMPLED_ESTIMATE           = 4, // Finite sample / discrete scenarios (heuristic, NOT a supremum proof)
    COMPUTE_UNKNOWN            = 5  // Computation budget exceeded, timeout, or missing input provenance
};

[[nodiscard]] constexpr std::string_view assurance_class_to_string(AssuranceClass ac) noexcept {
    switch (ac) {
        case AssuranceClass::STRUCTURAL_BOUND:           return "STRUCTURAL_BOUND";
        case AssuranceClass::INTERVAL_OVERAPPROXIMATION: return "INTERVAL_OVERAPPROXIMATION";
        case AssuranceClass::BOUNDED_ENUMERATION:        return "BOUNDED_ENUMERATION";
        case AssuranceClass::CALIBRATED_PROBABILITY:     return "CALIBRATED_PROBABILITY";
        case AssuranceClass::SAMPLED_ESTIMATE:           return "SAMPLED_ESTIMATE";
        case AssuranceClass::COMPUTE_UNKNOWN:            return "COMPUTE_UNKNOWN";
    }
    return "UNKNOWN";
}

/**
 * Deadline classification separating online admission budgets from offline solvers.
 */
enum class AssessmentDeadlineClass : uint8_t {
    REALTIME_STRICT_5MS  = 0, // Strict PEP datapath: max 5,000 us (5 ms)
    DEFERRED_BATCH_50MS  = 1, // Background reconciliation: max 50,000 us (50 ms)
    EXTENDED_RESEARCH    = 2  // Offline model checking / theorem prover
};

/**
 * Sound computation budget monitor enforcing microsecond deadlines.
 */
class ComputationBudget {
public:
    explicit ComputationBudget(
        AssessmentDeadlineClass deadline_class = AssessmentDeadlineClass::REALTIME_STRICT_5MS,
        uint64_t max_budget_us = 5000
    ) : deadline_class_(deadline_class),
        max_budget_us_(max_budget_us),
        start_time_(std::chrono::steady_clock::now()) {}

    [[nodiscard]] AssessmentDeadlineClass deadline_class() const noexcept { return deadline_class_; }
    [[nodiscard]] uint64_t max_budget_us() const noexcept { return max_budget_us_; }

    [[nodiscard]] uint64_t elapsed_us() const noexcept {
        auto now = std::chrono::steady_clock::now();
        return static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(now - start_time_).count()
        );
    }

    [[nodiscard]] uint64_t remaining_us() const noexcept {
        uint64_t el = elapsed_us();
        return (el < max_budget_us_) ? (max_budget_us_ - el) : 0;
    }

    [[nodiscard]] bool check_deadline() const noexcept {
        if (elapsed_us() > max_budget_us_) {
            budget_exceeded_ = true;
            return false;
        }
        return true;
    }

    [[nodiscard]] bool is_budget_exceeded() const noexcept { return budget_exceeded_; }
    void mark_exhausted() const noexcept { budget_exceeded_ = true; }

private:
    AssessmentDeadlineClass deadline_class_;
    uint64_t max_budget_us_;
    std::chrono::time_point<std::chrono::steady_clock> start_time_;
    mutable bool budget_exceeded_{false};
};

/**
 * Sound numerical interval [lower, upper] guaranteeing containment of concrete outcomes.
 */
struct SoundInterval {
    double lower{0.0};
    double upper{0.0};

    [[nodiscard]] constexpr bool contains(double val) const noexcept {
        return val >= (lower - 1e-9) && val <= (upper + 1e-9);
    }

    [[nodiscard]] constexpr double width() const noexcept {
        return upper - lower;
    }
};

/**
 * Comprehensive epistemic assurance contract.
 */
struct EpistemicAssurance {
    AssuranceClass assurance_class{AssuranceClass::SAMPLED_ESTIMATE};
    GuaranteeType legacy_guarantee{GuaranteeType::ESTIMATE};
    bool is_mathematically_proved{false};
    SoundInterval interval{0.0, 1.0};
    std::string domain_description;
    uint32_t samples_or_grid_points{0};
    bool budget_exhausted{false};
};

/**
 * Parameter domain defining the hyper-rectangle over which consequence bounds are evaluated.
 */
struct ParameterBoxDomain {
    double lambda_min{0.0};
    double lambda_max{100.0};
    double mu_min{0.0};
    double mu_max{100.0};
    double q0_min{0.0};
    double q0_max{0.0};
    double queue_capacity{100.0};
    double horizon_sec{5.0};
};

/**
 * Result of abstract transformer evaluation.
 */
struct AbstractTransformerResult {
    SoundInterval queue_depth_interval{0.0, 0.0};
    SoundInterval dropped_requests_interval{0.0, 0.0};
    bool supremum_overflow_occurred{false};
    double supremum_time_to_overflow_sec{-1.0};
    double declared_numerical_error{0.0};
    bool is_sound_overapproximation{true};
};

/**
 * Abstract Transformer for Dynamical Fluid Queues (Problem 4 §6.3 / §8.8).
 * Proves monotonic enclosure:
 *   dQ/dt = lambda - mu is strictly increasing in lambda and non-increasing in mu.
 * Therefore, over any parameter box [lambda_min, lambda_max] x [mu_min, mu_max] x [q0_min, q0_max]:
 *   Supremum outcome = evaluate(lambda_max, mu_min, q0_max)
 *   Infimum outcome  = evaluate(lambda_min, mu_max, q0_min)
 * Guarantees that ALL concrete interior trajectories lie strictly within the computed sound interval.
 */
class FluidAbstractTransformer {
public:
    [[nodiscard]] static AbstractTransformerResult evaluate_box(
        const ParameterBoxDomain& domain,
        double dt = 0.01
    ) noexcept {
        AbstractTransformerResult result;

        // 1. Solve exact analytical infimum at (lambda_min, mu_max, q0_min)
        auto inf_exact = FluidQueueSimulator::solve_exact_piecewise_linear(
            domain.lambda_min,
            domain.mu_max,
            domain.q0_min,
            domain.queue_capacity,
            domain.horizon_sec
        );

        // 2. Solve exact analytical supremum at (lambda_max, mu_min, q0_max)
        auto sup_exact = FluidQueueSimulator::solve_exact_piecewise_linear(
            domain.lambda_max,
            domain.mu_min,
            domain.q0_max,
            domain.queue_capacity,
            domain.horizon_sec
        );

        // Numerical truncation error bound: O(dt)
        double max_flux = std::max(domain.lambda_max, domain.mu_max);
        double error_margin = 0.5 * max_flux * dt;

        result.queue_depth_interval = {
            std::max(0.0, inf_exact.final_queue_depth - error_margin),
            std::min(domain.queue_capacity, sup_exact.peak_queue_depth + error_margin)
        };

        result.dropped_requests_interval = {
            std::max(0.0, inf_exact.dropped_requests - error_margin),
            sup_exact.dropped_requests + error_margin
        };

        result.supremum_overflow_occurred = sup_exact.will_overflow;
        result.supremum_time_to_overflow_sec = sup_exact.drain_or_overflow_time_sec;
        result.declared_numerical_error = error_margin;
        result.is_sound_overapproximation = true;

        return result;
    }
};

} // namespace kargus::assess
