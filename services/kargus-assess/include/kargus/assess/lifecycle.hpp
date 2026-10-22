// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <optional>

namespace kargus::assess {

inline constexpr uint32_t KARGUS_LIFECYCLE_FORK = 1U;
inline constexpr uint32_t KARGUS_LIFECYCLE_EXIT = 2U;
inline constexpr uint32_t KARGUS_LIFECYCLE_CRED = 3U;

/**
 * Parsed process lifecycle observation extracted from the canonical
 * ObservationEvent (ProcessLifecycleEvent) wire contract (C05-B04, REQ-OBS-001).
 */
struct ParsedLifecycle {
    std::string event_id;
    uint64_t kernel_sequence{0};
    uint32_t syscall_type{0};

    // 5-Tuple Process Anchor (Parent / Target) (ADR-0017)
    std::string host_boot_uuid;
    std::string cgroup_uuid;
    uint64_t birth_time_ns{0};
    uint32_t host_pid{0};
    uint64_t mnt_ns_id{0};
    uint32_t uid{0};
    uint32_t gid{0};
    std::string comm;

    // 5-Point Temporal Coordinate (Section 0.3)
    uint64_t event_time_ns{0};
    uint64_t observed_time_ns{0};
    uint64_t receive_time_ns{0};
    uint64_t process_time_ns{0};
    uint64_t validity_time_ns{0};
    uint32_t clock_dispersion_ns{0};

    // Lifecycle Attributes
    uint32_t lifecycle_subtype{0}; // 1 = FORK, 2 = EXIT, 3 = CRED
    uint32_t child_pid{0};
    uint32_t exit_code{0};
    uint32_t new_uid{0};
    uint32_t new_gid{0};

    // Child Process Anchor (for FORK events)
    bool has_child_anchor{false};
    std::string child_host_boot_uuid;
    std::string child_cgroup_uuid;
    uint64_t child_birth_time_ns{0};
    uint32_t child_host_pid{0};
    uint64_t child_mnt_ns_id{0};

    // Helper queries
    [[nodiscard]] bool is_fork() const noexcept { return lifecycle_subtype == KARGUS_LIFECYCLE_FORK; }
    [[nodiscard]] bool is_exit() const noexcept { return lifecycle_subtype == KARGUS_LIFECYCLE_EXIT; }
    [[nodiscard]] bool is_cred() const noexcept { return lifecycle_subtype == KARGUS_LIFECYCLE_CRED; }
};

} // namespace kargus::assess
