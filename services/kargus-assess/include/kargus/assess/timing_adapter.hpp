#pragma once

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <string>

namespace kargus::assess {

/**
 * High-resolution raw monotonic nanosecond timestamp.
 */
inline uint64_t monotonic_raw_nanos() noexcept {
    auto now = std::chrono::steady_clock::now().time_since_epoch();
    const auto count = std::chrono::duration_cast<std::chrono::nanoseconds>(now).count();
    return static_cast<uint64_t>(std::max<int64_t>(0, count));
}

/**
 * Nanosecond-Precision Stage Timing Adapter for Zone 2 Analytical DAG Engine.
 * Conforms to Problem 12 (P12.19), INV-P12-01, INV-P12-13, and ADR-0014.
 */
class StageTimingAdapter {
public:
    explicit StageTimingAdapter(uint64_t scheduled_emit_ns = 0) noexcept
        : scheduled_emit_ns_(scheduled_emit_ns),
          actual_emit_ns_(monotonic_raw_nanos()),
          t_dist_start_(0),
          t_dist_end_(0),
          t_assess_start_(0),
          t_assess_end_(0),
          active_nodes_(0),
          active_edges_(0) {}

    void mark_dist_start() noexcept {
        t_dist_start_ = monotonic_raw_nanos();
    }

    void mark_dist_end() noexcept {
        t_dist_end_ = monotonic_raw_nanos();
    }

    void mark_assess_start() noexcept {
        t_assess_start_ = monotonic_raw_nanos();
    }

    void mark_assess_end(size_t nodes = 0, size_t edges = 0) noexcept {
        t_assess_end_ = monotonic_raw_nanos();
        active_nodes_ = nodes;
        active_edges_ = edges;
    }

    [[nodiscard]] uint64_t l_dist_ns() const noexcept {
        return (t_dist_end_ > t_dist_start_) ? (t_dist_end_ - t_dist_start_) : 0;
    }

    [[nodiscard]] uint64_t l_assess_ns() const noexcept {
        return (t_assess_end_ > t_assess_start_) ? (t_assess_end_ - t_assess_start_) : 0;
    }

    [[nodiscard]] bool satisfies_dag_sla() const noexcept {
        // INV-P12-13: C++20 DAG Evaluation SLA L_assess <= 5.0ms (5,000,000 ns)
        return l_assess_ns() <= 5'000'000;
    }

    [[nodiscard]] size_t active_nodes() const noexcept { return active_nodes_; }
    [[nodiscard]] size_t active_edges() const noexcept { return active_edges_; }

private:
    uint64_t scheduled_emit_ns_;
    uint64_t actual_emit_ns_;
    uint64_t t_dist_start_;
    uint64_t t_dist_end_;
    uint64_t t_assess_start_;
    uint64_t t_assess_end_;
    size_t active_nodes_;
    size_t active_edges_;
};

} // namespace kargus::assess
