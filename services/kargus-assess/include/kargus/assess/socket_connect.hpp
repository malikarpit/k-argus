// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <optional>

namespace kargus::assess {

/**
 * Parsed socket connect observation extracted from the canonical
 * ObservationEvent (SocketConnectEvent) wire contract (C05-B02, REQ-OBS-001).
 */
struct ParsedSocketConnect {
    std::string event_id;
    uint64_t kernel_sequence{0};
    uint32_t syscall_type{0};

    // 5-Tuple Process Anchor (ADR-0017)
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

    // Socket Connect Attributes
    uint32_t family{0};          // Address family (AF_INET=2, AF_INET6=10, AF_UNIX=1)
    std::string remote_ip;       // Remote IPv4 or IPv6 string (empty for non-IP)
    uint32_t remote_port{0};     // Destination port in host byte order
    uint32_t protocol{0};        // IP protocol (IPPROTO_TCP=6, IPPROTO_UDP=17)
    uint32_t connect_flags{0};   // KARGUS_CONNECT_FLAG_*
    std::string unix_path;       // UNIX domain socket path if AF_UNIX

    // Non-Compensatory Blind-Spot & Truncation Invariant Properties
    bool is_zero_endpoint{false}; // Destination is 0.0.0.0 or :: or port 0
    bool is_truncated{false};     // Raw sockaddr was shorter than expected
    bool is_non_ip{false};        // Non-IP address family (e.g. AF_UNIX)
};

} // namespace kargus::assess
