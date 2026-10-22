// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <optional>

namespace kargus::assess {

/**
 * Flag bitmasks matching kernel/bpf/include/kargus_bpf_common.h
 */
inline constexpr uint32_t KARGUS_FILE_FLAG_PATH_TRUNCATED = (1U << 0);
inline constexpr uint32_t KARGUS_FILE_FLAG_DELETED        = (1U << 1);
inline constexpr uint32_t KARGUS_FILE_FLAG_ANONYMOUS      = (1U << 2);
inline constexpr uint32_t KARGUS_FILE_FLAG_DIRECTORY      = (1U << 3);
inline constexpr uint32_t KARGUS_FILE_FLAG_WRITE_INTENT   = (1U << 4);

/**
 * Parsed file open observation extracted from the canonical
 * ObservationEvent (FileOpenEvent) wire contract (C05-B03, REQ-OBS-001).
 */
struct ParsedFileOpen {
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

    // File Access Attributes
    std::string file_path;       // Normalized path string
    uint32_t open_flags{0};      // Kernel file->f_flags (O_RDONLY, O_WRONLY, O_RDWR, etc.)
    uint32_t mode{0};            // Permissions / file mode
    uint64_t inode{0};           // Inode number
    uint64_t device_id{0};       // Target device identifier
    uint32_t file_flags{0};      // KARGUS_FILE_FLAG_*

    // Derived Non-Compensatory Properties & Invariants
    bool is_write_intent{false}; // O_WRONLY, O_RDWR, O_CREAT, O_TRUNC, or O_APPEND
    bool is_deleted{false};      // File was unlinked/marked (deleted) in dentry
    bool is_truncated{false};    // Path exceeded BPF buffer length
    bool is_directory{false};    // Target is a directory
    bool is_anonymous{false};    // Anonymous / memfd / pipe file descriptor
};

} // namespace kargus::assess
