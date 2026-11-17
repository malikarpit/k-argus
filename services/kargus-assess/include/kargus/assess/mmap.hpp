#pragma once

#include <cstdint>
#include <string>

namespace kargus::assess {

/**
 * Parsed memory mapping observation extracted from the canonical
 * ObservationEvent (MmapMemoryEvent) wire contract (C05-B04, REQ-OBS-001).
 */
struct ParsedMmap {
    static constexpr uint32_t KARGUS_MMAP_FLAG_RANGE_UNAVAILABLE = 1U << 3;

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

    // Mmap Attributes
    std::string backing_path;
    uint32_t prot{0};
    uint32_t flags{0};
    uint32_t mmap_flags{0};
    uint64_t addr{0};
    uint64_t len{0};
};

} // namespace kargus::assess
