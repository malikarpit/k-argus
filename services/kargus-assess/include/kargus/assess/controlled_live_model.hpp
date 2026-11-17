// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.
#pragma once

#include "kargus/assess/file_open.hpp"
#include "kargus/assess/socket_connect.hpp"
#include "kargus/assess/baseline_b0.hpp"

#include <optional>
#include <string>
#include <vector>

namespace kargus::assess {

struct ControlledLiveAnchor {
    std::string host_boot_uuid;
    std::string cgroup_uuid;
    uint64_t birth_time_ns{};
    uint32_t host_pid{};
    uint64_t mnt_ns_id{};
    [[nodiscard]] std::string id() const;
    friend bool operator==(const ControlledLiveAnchor&, const ControlledLiveAnchor&) = default;
};

struct ControlledLiveModel {
    std::string model_id;
    uint64_t valid_until_boottime_ns{};
    ControlledLiveAnchor parent;
    ControlledLiveAnchor child;
    std::string target_cgroup_uuid;
    std::string marker_path;
    std::string ack_endpoint;
    std::string independent_witness;
    uint32_t arrivals{};
    uint32_t queue{};
    uint32_t retries{};
    uint32_t service_rps{};
    uint32_t queue_capacity{};
    uint32_t horizon_ms{};
    uint32_t freeze_ms{};
    std::string digest;
};

// Strict, bounded ASCII model file. The caller samples trusted BOOTTIME once
// for loading and revalidates it on every join.
[[nodiscard]] std::optional<ControlledLiveModel> load_controlled_live_model(
    const std::string& path, uint64_t now_boottime_ns, std::string& error);

class ControlledLiveJoin {
public:
    explicit ControlledLiveJoin(ControlledLiveModel model) : model_(std::move(model)) {}
    void observe(const ParsedFileOpen& event, uint64_t now_boottime_ns);
    void observe(const ParsedSocketConnect& event, uint64_t now_boottime_ns);
    [[nodiscard]] std::optional<ActionProposalObject> proposal(
        uint64_t now_boottime_ns, const std::vector<ControlledLiveAnchor>& current_members,
        bool complete_graph, bool target_is_critical) const;
    [[nodiscard]] const ControlledLiveModel& model() const noexcept { return model_; }
private:
    ControlledLiveModel model_;
    std::optional<ParsedFileOpen> file_;
    std::optional<ParsedSocketConnect> socket_;
};

} // namespace kargus::assess
