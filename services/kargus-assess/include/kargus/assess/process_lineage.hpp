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
        candidate.birth_boottime_ns == child.parent_birth_time_ns &&
        (candidate.exit_time_ns == 0 || candidate.exit_time_ns >= child.birth_time_ns);
}
// Local-v1 and offline verification share the same bounded process projection.
// Exact signed envelopes remain immutable in custody; an exec revision is not a
// second process entity. Only a complete signed parent or an already recorded
// full-anchor FORK relationship can establish lineage (ADR-0017 / INV-E05).
inline ExecProjectionStatus project_observed_exec(CausalDagEngine& graph,
    const ParsedProcessExec& exec, uint64_t trusted_now_boottime_ns) {
    const ProcessIdentity identity{exec.host_boot_uuid, exec.cgroup_uuid,
        exec.birth_time_ns, exec.host_pid, exec.mnt_ns_id};
    auto node = ProtoDecoder::to_dag_node(exec);
    const auto entity = node.id;
    node.id = exec.event_id;
    node.parent_pid = exec.parent_pid;
    node.parent_node_id.clear();
    const auto fork_parent = graph.get_lineage_parent(entity);
    if (exec.has_parent_anchor && !exec.parent_identity_incomplete) {
        if (!ProtoDecoder::is_complete_process_identity(exec.parent_host_boot_uuid,
                exec.parent_cgroup_uuid, exec.parent_birth_time_ns,
                exec.parent_host_pid, exec.parent_mnt_ns_id) ||
            exec.parent_host_boot_uuid != exec.host_boot_uuid ||
            exec.parent_host_pid != exec.parent_pid ||
            exec.parent_birth_time_ns > exec.birth_time_ns)
            return ExecProjectionStatus::kInvalidCausality;
        const auto parent = "proc:v1:" + exec.parent_host_boot_uuid + ":" +
            exec.parent_cgroup_uuid + ":" + std::to_string(exec.parent_birth_time_ns) + ":" +
            std::to_string(exec.parent_host_pid) + ":" + std::to_string(exec.parent_mnt_ns_id);
        const auto candidate = graph.get_node(parent);
        if (candidate && candidate->exit_time_ns != 0 && candidate->exit_time_ns < exec.birth_time_ns)
            return ExecProjectionStatus::kInvalidCausality;
        if (fork_parent && *fork_parent != parent) return ExecProjectionStatus::kConflict;
        if (candidate && !matches_observed_parent(exec, *candidate))
            return ExecProjectionStatus::kInvalidCausality;
        const auto existing = graph.get_node(entity);
        if (existing && !existing->parent_node_id.empty() && existing->parent_node_id != parent)
            return ExecProjectionStatus::kConflict;
        // Preserve the exact signed identity while its node is not materialized.
        // This is pending context, not an inferred edge or a PID lookup.
        node.parent_node_id = parent;
        if (!candidate) node.traversal_uncertainty = true;
    } else if (fork_parent) {
        const auto candidate = graph.get_node(*fork_parent);
        if (candidate && candidate->exit_time_ns != 0 && candidate->exit_time_ns < exec.birth_time_ns)
            return ExecProjectionStatus::kInvalidCausality;
        if (candidate && candidate->host_boot_uuid == exec.host_boot_uuid &&
            candidate->host_pid == exec.parent_pid &&
            candidate->birth_boottime_ns <= exec.birth_time_ns)
            node.parent_node_id = *fork_parent;
        else node.traversal_uncertainty = true;
    } else if (exec.parent_pid != 0) node.traversal_uncertainty = true;
    const auto result = graph.project_current_exec(identity, node,
        std::string(CausalDagEngine::EXEC_REVISION_ID_PREFIX) + exec.event_id,
        exec.observed_time_ns, trusted_now_boottime_ns);
    if (result != ExecProjectionStatus::kAdded && result != ExecProjectionStatus::kUpdated)
        return result;
    const auto resolved = graph.resolve_pending_lineage(entity);
    if (resolved != ExecProjectionStatus::kUpdated && resolved != ExecProjectionStatus::kDuplicate)
        return resolved;
    return result;
}
} // namespace kargus::assess
