// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// REC-SINGLE-NODE-OBS-01: native local observations use the BPF BOOTTIME clock.
#pragma once
#include <cstdint>
#include <ctime>
#include <limits>
#include <optional>

namespace kargus::assess {

// The native broker already signs bpf_ktime_get_boot_ns / CLOCK_BOOTTIME
// coordinates. Never compare those values with a steady/monotonic clock after
// suspend. Remote evidence requires its separate receiving/freshness contract.
inline std::optional<uint64_t> observation_boottime_ns() {
    timespec time{};
#if defined(CLOCK_BOOTTIME)
    constexpr clockid_t clock = static_cast<clockid_t>(CLOCK_BOOTTIME);
#else
    // Portable diagnostics only; this host cannot qualify the Linux BPF path.
    constexpr clockid_t clock = static_cast<clockid_t>(CLOCK_MONOTONIC);
#endif
    if (::clock_gettime(clock, &time) != 0 || time.tv_sec < 0 ||
        time.tv_nsec < 0 || time.tv_nsec >= 1000000000L) return std::nullopt;
    const auto seconds = static_cast<uint64_t>(time.tv_sec);
    constexpr auto maximum = std::numeric_limits<uint64_t>::max();
    if (seconds > maximum / 1000000000ULL) return std::nullopt;
    const uint64_t base = seconds * 1000000000ULL;
    const auto fraction = static_cast<uint64_t>(time.tv_nsec);
    if (fraction > maximum - base) return std::nullopt;
    return base + fraction;
}

template <typename Observation>
bool observation_fresh_at(const Observation& obs, uint64_t now_ns) {
    return now_ns != 0 && obs.event_time_ns != 0 &&
           obs.event_time_ns <= obs.observed_time_ns &&
           obs.observed_time_ns <= obs.receive_time_ns &&
           obs.receive_time_ns <= obs.process_time_ns &&
           obs.process_time_ns <= now_ns && now_ns < obs.validity_time_ns;
}
} // namespace kargus::assess
