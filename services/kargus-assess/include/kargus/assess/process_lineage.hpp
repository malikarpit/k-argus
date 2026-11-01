// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.
#pragma once
#include "kargus/assess/proto_decoder.hpp"

namespace kargus::assess {
// An OS-parent hint is useful context, but resolving a graph relationship
// requires the complete signed parent identity and an exact materialized match.
inline bool matches_observed_parent(const ParsedProcessExec& child, const DagNode& candidate) {
    return child.has_parent_anchor && !child.parent_identity_incomplete &&
        ProtoDecoder::is_complete_process_identity(child.parent_host_boot_uuid,
            child.parent_cgroup_uuid, child.parent_birth_time_ns,
            child.parent_host_pid, child.parent_mnt_ns_id) &&
        child.parent_host_pid != 0 && child.parent_host_pid == child.parent_pid &&
        child.parent_birth_time_ns != 0 && child.parent_birth_time_ns <= child.birth_time_ns &&
        candidate.host_pid == child.parent_host_pid &&
        candidate.host_boot_uuid == child.parent_host_boot_uuid &&
        candidate.host_boot_uuid == child.host_boot_uuid &&
        candidate.cgroup_uuid == child.parent_cgroup_uuid &&
        candidate.mnt_ns_id == child.parent_mnt_ns_id &&
        candidate.birth_boottime_ns == child.parent_birth_time_ns;
}
} // namespace kargus::assess
