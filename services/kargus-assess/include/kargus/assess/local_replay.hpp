// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

namespace kargus::assess {

struct LocalReplayIdentity {
    std::string_view boot_id;
    std::string_view cgroup_id;
    std::string_view event_id;
    uint64_t birth_ns;
    uint64_t pid;
    uint64_t mount_namespace;
    uint64_t sequence;
    uint64_t modality;
};

enum class LocalReplayResult { ADMITTED, REPLAYED, EXPIRED, WRONG_BOOT, RESOURCE_LIMIT, UNAVAILABLE };

// ENG-04-B04 / REQ-EVID-002. One private, single-writer, per-host-boot mapping.
// MAP_SHARED stores survive receiver process death; no power-loss guarantee is
// inferred. The signed local boot identity rejects evidence from previous boots.
// Keep this file through every receiver stop/restart in the same host boot.
class LocalReplayGuard {
public:
    static constexpr size_t capacity = 65536;
    static constexpr size_t header_bytes = 128;
    static constexpr size_t record_bytes = 72;
    static constexpr size_t mapping_bytes = header_bytes + capacity * record_bytes;

    LocalReplayGuard() = default;
    ~LocalReplayGuard();
    LocalReplayGuard(const LocalReplayGuard&) = delete;
    LocalReplayGuard& operator=(const LocalReplayGuard&) = delete;

    bool open(const std::string& path, const std::string& boot_id, uint64_t now_ns, std::string& error);
    // Single-writer preflight only: no clock, mapping, index or file mutation.
    LocalReplayResult inspect(const LocalReplayIdentity& identity, uint64_t expiry_ns, uint64_t now_ns) const;
    // Includes retained expired rows; used only to bind permanent custody
    // indexes to their archive at startup, never as a freshness decision.
    size_t stored_records() const;
    LocalReplayResult admit(const LocalReplayIdentity& identity, uint64_t expiry_ns, uint64_t now_ns);
    static bool host_boot_id(std::string& result);

private:
    static constexpr size_t index_capacity = capacity * 2;
    static constexpr size_t probe_limit = 128;
    static constexpr uint32_t tombstone = UINT32_MAX;
    int fd_{-1};
    uint8_t* mapping_{nullptr};
    std::unique_ptr<uint32_t[]> index_;
    std::string boot_id_;
    size_t cursor_{0};
    uint64_t last_now_{0};
    bool ready_{false};

    uint8_t* record(size_t slot) const;
    size_t home(const std::array<uint8_t, 32>& digest) const;
    size_t find(const std::array<uint8_t, 32>& digest) const;
    size_t insertion(const std::array<uint8_t, 32>& digest) const;
    void erase(const std::array<uint8_t, 32>& digest, size_t slot);
};

} // namespace kargus::assess
