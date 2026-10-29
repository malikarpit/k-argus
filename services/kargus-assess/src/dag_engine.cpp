#include "kargus/assess/dag_engine.hpp"
#include "blake3.h"
#include <unordered_set>
#include <algorithm>
#include <charconv>
#include <ctime>
#include <thread>
#include <mutex>
#include <new>

namespace kargus::assess {

namespace {
NodeId canonical_process_key(const std::string& host_boot_uuid,
                             const std::string& cgroup_uuid,
                             uint64_t birth_time_ns, uint32_t host_pid,
                             uint64_t mnt_ns_id) {
    return "proc:v1:" + host_boot_uuid + ":" + cgroup_uuid + ":" +
        std::to_string(birth_time_ns) + ":" + std::to_string(host_pid) + ":" +
        std::to_string(mnt_ns_id);
}

bool valid_process_identity(const ProcessIdentity& identity) {
    if (identity.host_boot_uuid.size() != 36 || identity.birth_boottime_ns == 0 ||
        identity.host_pid == 0 || identity.mount_namespace_id == 0 ||
        identity.cgroup_uuid.empty()) return false;
    bool nonzero_uuid = false;
    for (std::size_t i = 0; i < identity.host_boot_uuid.size(); ++i) {
        const char ch = identity.host_boot_uuid[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (ch != '-') return false;
        } else if ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
            nonzero_uuid = nonzero_uuid || ch != '0';
        } else {
            return false;
        }
    }
    if (!nonzero_uuid || (identity.cgroup_uuid.size() > 1 && identity.cgroup_uuid[0] == '0'))
        return false;
    uint64_t cgroup_id = 0;
    const auto parsed = std::from_chars(identity.cgroup_uuid.data(),
        identity.cgroup_uuid.data() + identity.cgroup_uuid.size(), cgroup_id, 10);
    return parsed.ec == std::errc{} &&
        parsed.ptr == identity.cgroup_uuid.data() + identity.cgroup_uuid.size() && cgroup_id != 0;
}

bool canonical_key_matches(std::string_view key, const ProcessIdentity& identity) {
    std::array<char, 128> bytes{};
    std::size_t offset = 0;
    const auto append = [&](std::string_view value) {
        if (value.size() > bytes.size() - offset) return false;
        for (const char ch : value) bytes[offset++] = ch;
        return true;
    };
    const auto append_number = [&](uint64_t value) {
        std::array<char, 20> digits{};
        const auto converted = std::to_chars(digits.data(), digits.data() + digits.size(), value);
        return converted.ec == std::errc{} && append(std::string_view(
            digits.data(), static_cast<std::size_t>(converted.ptr - digits.data())));
    };
    if (!append("proc:v1:") || !append(identity.host_boot_uuid) || !append(":") ||
        !append(identity.cgroup_uuid) || !append(":") ||
        !append_number(identity.birth_boottime_ns) || !append(":") ||
        !append_number(identity.host_pid) || !append(":") ||
        !append_number(identity.mount_namespace_id))
        return false;
    return key == std::string_view(bytes.data(), offset);
}

bool same_process_identity(const DagNode& node, const ProcessIdentity& identity) {
    return node.host_boot_uuid == identity.host_boot_uuid &&
        node.cgroup_uuid == identity.cgroup_uuid &&
        node.birth_boottime_ns == identity.birth_boottime_ns &&
        node.host_pid == identity.host_pid &&
        node.mnt_ns_id == identity.mount_namespace_id;
}

StateRisk conservative_risk_join(StateRisk current, StateRisk incoming) {
    if (current == StateRisk::Compromised || incoming == StateRisk::Compromised)
        return StateRisk::Compromised;
    if (current == StateRisk::Suspicious || incoming == StateRisk::Suspicious)
        return StateRisk::Suspicious;
    if (current == StateRisk::Unassessed) return incoming;
    if (incoming == StateRisk::Unassessed) return current;
    return StateRisk::Clean;
}

NodeId canonical_process_key(const ProcessIdentity& identity) {
    return canonical_process_key(identity.host_boot_uuid, identity.cgroup_uuid,
        identity.birth_boottime_ns, identity.host_pid, identity.mount_namespace_id);
}

template <std::size_t Capacity>
bool projection_metadata_digest(blake3_hasher& hasher,
    std::array<uint8_t, Capacity>& bytes,
    const ProcessIdentity& identity, const DagNode& node,
    std::array<uint8_t, BLAKE3_OUT_LEN>& digest) {
    std::size_t offset = 0;
    const auto append = [&](const uint8_t* data, std::size_t length) {
        if (length > bytes.size() - offset) return false;
        for (std::size_t i = 0; i < length; ++i) bytes[offset + i] = data[i];
        offset += length;
        return true;
    };
    const auto append_u64 = [&](uint64_t value) {
        std::array<uint8_t, sizeof(value)> encoded{};
        for (std::size_t i = 0; i < encoded.size(); ++i)
            encoded[i] = static_cast<uint8_t>(value >> (i * 8));
        return append(encoded.data(), encoded.size());
    };
    const auto append_string = [&](std::string_view value) {
        return append_u64(value.size()) &&
            append(reinterpret_cast<const uint8_t*>(value.data()), value.size());
    };
    static constexpr char domain[] = "kargus.current-exec-metadata.v1";
    if (!append(reinterpret_cast<const uint8_t*>(domain), sizeof(domain)) ||
        !append_string(node.id) || !append_string(identity.host_boot_uuid) ||
        !append_string(identity.cgroup_uuid) || !append_u64(identity.birth_boottime_ns) ||
        !append_u64(identity.host_pid) || !append_u64(identity.mount_namespace_id) ||
        !append_string(node.label) || !append_string(node.binary_path) ||
        !append_string(node.parent_node_id) ||
        !append_u64(static_cast<uint8_t>(node.risk_state)) || !append_u64(node.uid) ||
        !append_u64(node.parent_pid) || !append_u64(node.is_critical_service ? 1 : 0) ||
        !append_u64(node.traversal_uncertainty ? 1 : 0))
        return false;
    blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher, bytes.data(), offset);
    blake3_hasher_finalize(&hasher, digest.data(), digest.size());
    return true;
}

template <typename Observation>
NodeId observation_process_key(const Observation& observation) {
    return canonical_process_key(observation.host_boot_uuid, observation.cgroup_uuid,
        observation.birth_time_ns, observation.host_pid, observation.mnt_ns_id);
}

NodeId socket_endpoint_key(const ParsedSocketConnect& conn) {
    if (conn.is_zero_endpoint) return {};
    if (!conn.unix_path.empty()) return "endpoint:unix:" + conn.unix_path;
    if (!conn.remote_ip.empty()) return "endpoint:net:" + conn.remote_ip + ":" + std::to_string(conn.remote_port);
    return "endpoint:family:" + std::to_string(conn.family);
}

NodeId file_resource_key(const ParsedFileOpen& file) {
    if (file.inode != 0) return "file:v1:" + std::to_string(file.device_id) + ":" + std::to_string(file.inode);
    if (!file.file_path.empty()) return "file:path:" + file.file_path;
    return "file:dev:" + std::to_string(file.device_id);
}

NodeId lifecycle_child_key(const ParsedLifecycle& lifecycle) {
    if (!lifecycle.is_fork() || !lifecycle.has_child_anchor) return {};
    return canonical_process_key(lifecycle.child_host_boot_uuid, lifecycle.child_cgroup_uuid,
        lifecycle.child_birth_time_ns, lifecycle.child_host_pid, lifecycle.child_mnt_ns_id);
}

NodeId process_key(const DagNode& node) {
    if (node.host_boot_uuid.empty() || node.cgroup_uuid.empty() || !node.host_pid ||
        !node.birth_boottime_ns || !node.mnt_ns_id) return {};
    return canonical_process_key(node.host_boot_uuid, node.cgroup_uuid,
        node.birth_boottime_ns, node.host_pid, node.mnt_ns_id);
}

}

bool CausalDagEngine::has_capacity_for_entities(const NodeId& process, const NodeId& resource) const {
    const size_t required = static_cast<size_t>(!has_node(process)) +
        static_cast<size_t>(!resource.empty() && resource != process && !has_node(resource));
    return nodes_.size() <= MAX_NODE_CAPACITY && required <= MAX_NODE_CAPACITY - nodes_.size();
}

bool CausalDagEngine::has_node_capacity_for(const ParsedSocketConnect& conn) const {
    return has_capacity_for_entities(observation_process_key(conn), socket_endpoint_key(conn));
}

bool CausalDagEngine::has_node_capacity_for(const ParsedFileOpen& file) const {
    return has_capacity_for_entities(observation_process_key(file), file_resource_key(file));
}

bool CausalDagEngine::has_node_capacity_for(const ParsedLifecycle& lifecycle) const {
    return has_capacity_for_entities(observation_process_key(lifecycle), lifecycle_child_key(lifecycle));
}

bool CausalDagEngine::add_node(const DagNode& node) {
    if (pending_projection_) return false;
    if (std::string_view(node.id).starts_with(EXEC_REVISION_ID_PREFIX)) return false;
    if (nodes_.find(node.id) != nodes_.end()) {
        return false;
    }

    // Emergency bounded capacity check (Fork-bomb / DoS defense):
    if (nodes_.size() >= MAX_NODE_CAPACITY) {
        uint64_t now_estimate = 0;
        if (now_estimate == 0) {
            struct timespec ts;
            #if defined(CLOCK_BOOTTIME)
            if (::clock_gettime(CLOCK_BOOTTIME, &ts) == 0) {
                now_estimate = static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
            }
            #elif defined(CLOCK_MONOTONIC)
            if (::clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
                now_estimate = static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
            }
            #endif
        }
        prune_expired_nodes(now_estimate, RETENTION_WINDOW_NS);
        if (nodes_.size() >= MAX_NODE_CAPACITY) {
            return false; // Hard capacity ceiling reached, reject to protect memory SLA
        }
    }

    nodes_[node.id] = node;
    const auto key = process_key(node);
    if (!key.empty()) process_revision_ids_[key].push_back(node.id);
    in_degree_[node.id] = 0;
    adj_[node.id] = {};
    rev_adj_[node.id] = {};
    return true;
}

ExecProjectionStatus CausalDagEngine::project_current_exec(
    const ProcessIdentity& identity, const DagNode& event_node,
    const NodeId& immutable_revision_id, uint64_t revision_time_ns,
    uint64_t trusted_now_boottime_ns) {
    ExecProjectionReservation reservation;
    const auto prepared = prepare_current_exec(identity, event_node, immutable_revision_id,
        revision_time_ns, trusted_now_boottime_ns, reservation);
    if (prepared != ExecProjectionStatus::kAdded && prepared != ExecProjectionStatus::kUpdated)
        return prepared;
    return commit_current_exec(reservation);
}

ExecProjectionStatus CausalDagEngine::prepare_current_exec(
    const ProcessIdentity& identity, const DagNode& event_node,
    const NodeId& immutable_revision_id, uint64_t revision_time_ns,
    uint64_t trusted_now_boottime_ns, ExecProjectionReservation& reservation) {
    reservation = {};
    if (pending_projection_) return ExecProjectionStatus::kResourceLimit;
    try {
        const auto result = prepare_projection_impl(identity, event_node, immutable_revision_id,
            revision_time_ns, trusted_now_boottime_ns, reservation);
        if (result != ExecProjectionStatus::kAdded && result != ExecProjectionStatus::kUpdated) {
            pending_projection_.reset();
            reservation = {};
        }
        return result;
    } catch (const std::bad_alloc&) {
        pending_projection_.reset();
        reservation = {};
        return ExecProjectionStatus::kResourceLimit;
    }
}

ExecProjectionStatus CausalDagEngine::commit_current_exec(
    ExecProjectionReservation reservation) {
    if (!pending_projection_ || reservation.token == 0 ||
        pending_projection_->reservation.token != reservation.token)
        return ExecProjectionStatus::kConflict;
    auto& pending = *pending_projection_;
    if (pending.add_parent_edge &&
        ((adj_.find(pending.edge.source) == adj_.end() &&
          pending.adj.find(pending.edge.source) == pending.adj.end()) ||
         (rev_adj_.find(pending.edge.target) == rev_adj_.end() &&
          pending.rev_adj.find(pending.edge.target) == pending.rev_adj.end()) ||
         (in_degree_.find(pending.edge.target) == in_degree_.end() &&
          pending.in_degree.find(pending.edge.target) == pending.in_degree.end()) ||
         edges_.size() == edges_.capacity()))
        return ExecProjectionStatus::kConflict;
    if (pending.update_lifecycle_fields &&
        nodes_.find(pending.lifecycle_node_id) == nodes_.end() &&
        pending.nodes.find(pending.lifecycle_node_id) == pending.nodes.end())
        return ExecProjectionStatus::kConflict;
    if (pending.replace_existing_node) {
        auto it = nodes_.find(pending.entity_id);
        if (it == nodes_.end()) return ExecProjectionStatus::kConflict;
        auto& node = it->second;
        node.label.swap(pending.updated_label);
        node.binary_path.swap(pending.updated_binary_path);
        node.uid = pending.updated_uid;
        node.parent_pid = pending.updated_parent_pid;
        node.risk_state = pending.updated_risk_state;
        node.is_critical_service = pending.updated_is_critical_service;
        node.traversal_uncertainty = pending.updated_traversal_uncertainty;
        if (pending.replace_parent_node_id)
            node.parent_node_id.swap(pending.updated_parent_node_id);
    }
    if (pending.update_lifecycle_fields) {
        auto node = nodes_.find(pending.lifecycle_node_id);
        if (node != nodes_.end()) {
            if (pending.set_exit_time) node->second.exit_time_ns = pending.lifecycle_exit_time;
            if (pending.set_uid) node->second.uid = pending.lifecycle_uid;
            if (pending.set_parent_node_id)
                node->second.parent_node_id.swap(pending.lifecycle_parent_node_id);
        } else {
            auto staged = pending.nodes.find(pending.lifecycle_node_id);
            if (pending.set_exit_time) staged->second.exit_time_ns = pending.lifecycle_exit_time;
            if (pending.set_uid) staged->second.uid = pending.lifecycle_uid;
            if (pending.set_parent_node_id)
                staged->second.parent_node_id.swap(pending.lifecycle_parent_node_id);
        }
    }
    nodes_.merge(pending.nodes);
    if (pending.replace_existing_node) {
        auto current = current_exec_by_process_.find(pending.entity_id);
        if (current != current_exec_by_process_.end()) {
            current->second = std::move(pending.current_state);
        } else {
            current_exec_by_process_.merge(pending.current);
        }
    } else {
        current_exec_by_process_.merge(pending.current);
    }
    process_revision_ids_.merge(pending.revisions);
    for (std::size_t i = 0; i < pending.revision_append_count; ++i) {
        auto revisions = process_revision_ids_.find(pending.revision_append_keys[i]);
        if (revisions != process_revision_ids_.end())
            revisions->second.push_back(std::move(pending.revision_append_ids[i]));
    }
    adj_.merge(pending.adj);
    rev_adj_.merge(pending.rev_adj);
    in_degree_.merge(pending.in_degree);
    if (pending.add_parent_edge) {
        auto source = adj_.find(pending.edge.source);
        source->second.push_back(std::move(pending.adjacency_target));
        rev_adj_.find(pending.edge.target)->second.push_back(
            std::move(pending.reverse_adjacency_source));
        ++in_degree_.find(pending.edge.target)->second;
        edges_.push_back(std::move(pending.edge));
    }
    projected_history_incomplete_ = projected_history_incomplete_ ||
        pending.mark_projected_history_incomplete;
    const auto result = pending.result;
    pending_projection_.reset();
    return result;
}

void CausalDagEngine::cancel_current_exec(ExecProjectionReservation reservation) noexcept {
    if (pending_projection_ && reservation.token != 0 &&
        pending_projection_->reservation.token == reservation.token)
        pending_projection_.reset();
}

bool CausalDagEngine::projection_metadata_digest(const ProcessIdentity& identity,
    const DagNode& node, std::array<uint8_t, 32>& digest) {
    return ::kargus::assess::projection_metadata_digest(projection_digest_hasher_,
        projection_digest_bytes_, identity, node, digest);
}

ExecProjectionStatus CausalDagEngine::prepare_projection_impl(
    const ProcessIdentity& identity, const DagNode& event_node,
    const NodeId& immutable_revision_id, uint64_t revision_time_ns,
    uint64_t trusted_now_boottime_ns, ExecProjectionReservation& reservation) {
    if (immutable_revision_id.size() > MAX_EXEC_REVISION_ID_BYTES ||
        event_node.label.size() > MAX_EXEC_LABEL_BYTES ||
        event_node.binary_path.size() > MAX_EXEC_BINARY_PATH_BYTES ||
        event_node.parent_node_id.size() > MAX_EXEC_PARENT_ID_BYTES)
        return ExecProjectionStatus::kResourceLimit;
    if (!valid_process_identity(identity) || immutable_revision_id.empty() ||
        event_node.id.empty() || event_node.id.size() > MAX_EXEC_EVENT_ID_BYTES ||
        !std::string_view(immutable_revision_id).starts_with(EXEC_REVISION_ID_PREFIX) ||
        immutable_revision_id.size() != EXEC_REVISION_ID_PREFIX.size() + event_node.id.size() ||
        std::string_view(immutable_revision_id).substr(EXEC_REVISION_ID_PREFIX.size()) != event_node.id ||
        event_node.exit_time_ns != 0 ||
        event_node.host_boot_uuid != identity.host_boot_uuid ||
        event_node.cgroup_uuid != identity.cgroup_uuid ||
        event_node.birth_boottime_ns != identity.birth_boottime_ns ||
        event_node.host_pid != identity.host_pid ||
        event_node.mnt_ns_id != identity.mount_namespace_id ||
        revision_time_ns < identity.birth_boottime_ns ||
        revision_time_ns > trusted_now_boottime_ns) {
        return ExecProjectionStatus::kInvalidCausality;
    }

    auto entity_id = canonical_process_key(identity);
    std::array<uint8_t, 32> metadata_digest{};
    if (!projection_metadata_digest(identity, event_node, metadata_digest))
        return ExecProjectionStatus::kResourceLimit;
    auto current_it = current_exec_by_process_.find(entity_id);
    const bool had_current = current_it != current_exec_by_process_.end();
    auto entity_it = nodes_.find(entity_id);
    if (entity_it != nodes_.end() && !same_process_identity(entity_it->second, identity))
        return ExecProjectionStatus::kConflict;
    if (entity_it != nodes_.end() && entity_it->second.exit_time_ns != 0)
        return ExecProjectionStatus::kExited;

    if (current_it != current_exec_by_process_.end()) {
        const auto& current = current_it->second;
        if (immutable_revision_id == current.immutable_revision_id) {
            const bool same = revision_time_ns == current.revision_time_ns &&
                metadata_digest == current.source_metadata_digest;
            return same ? ExecProjectionStatus::kDuplicate : ExecProjectionStatus::kConflict;
        }
        if (revision_time_ns < current.revision_time_ns)
            return ExecProjectionStatus::kInvalidCausality;
        if (revision_time_ns == current.revision_time_ns)
            return ExecProjectionStatus::kConflict;
    }
    if (nodes_.find(immutable_revision_id) != nodes_.end())
        return ExecProjectionStatus::kConflict;

    const bool new_entity = entity_it == nodes_.end();
    if (new_entity && nodes_.size() >= MAX_NODE_CAPACITY)
        return ExecProjectionStatus::kResourceLimit;

    bool add_parent_edge = false;
    bool parent_unavailable = event_node.parent_pid != 0 && event_node.parent_node_id.empty();
    if (!event_node.parent_node_id.empty()) {
        const auto parent_it = nodes_.find(event_node.parent_node_id);
        if (parent_it == nodes_.end()) {
            parent_unavailable = true;
        } else {
            const auto& parent = parent_it->second;
            if ((!parent.host_boot_uuid.empty() &&
                 parent.host_boot_uuid != identity.host_boot_uuid) ||
                (event_node.parent_pid != 0 && parent.host_pid != event_node.parent_pid) ||
                (parent.birth_boottime_ns != 0 &&
                 parent.birth_boottime_ns > identity.birth_boottime_ns))
                return ExecProjectionStatus::kInvalidCausality;
            const auto existing_lineage_parent = get_lineage_parent(entity_id);
            if (existing_lineage_parent.has_value() &&
                *existing_lineage_parent != event_node.parent_node_id)
                parent_unavailable = true;
            const bool already_has_parent = entity_it != nodes_.end() &&
                !entity_it->second.parent_node_id.empty();
            add_parent_edge = !already_has_parent && !existing_lineage_parent.has_value();
            if (!new_entity && add_parent_edge && is_ancestor(entity_id, event_node.parent_node_id))
                return ExecProjectionStatus::kInvalidCausality;
        }
    }

    pending_projection_.emplace();
    auto& pending = *pending_projection_;
    pending.mark_projected_history_incomplete = true;
    pending.replace_existing_node = !new_entity;
    pending.add_parent_edge = add_parent_edge;
    pending.result = had_current ? ExecProjectionStatus::kUpdated : ExecProjectionStatus::kAdded;
    auto& entity = pending.replacement_node;
    if (new_entity) {
        entity = event_node;
        entity.id = entity_id;
        entity.traversal_uncertainty = entity.traversal_uncertainty || parent_unavailable;
        if (entity.risk_state == StateRisk::Unassessed)
            entity.traversal_uncertainty = true;
    } else {
        const auto& current_entity = entity_it->second;
        pending.updated_label = event_node.label;
        pending.updated_binary_path = event_node.binary_path;
        pending.updated_uid = event_node.uid;
        pending.updated_parent_pid = current_entity.parent_pid == 0
            ? event_node.parent_pid : current_entity.parent_pid;
        if (current_entity.risk_state == StateRisk::Unassessed ||
            event_node.risk_state == StateRisk::Unassessed)
            pending.updated_traversal_uncertainty = true;
        pending.updated_risk_state = conservative_risk_join(
            current_entity.risk_state, event_node.risk_state);
        pending.updated_is_critical_service = current_entity.is_critical_service ||
            event_node.is_critical_service;
        pending.updated_traversal_uncertainty = pending.updated_traversal_uncertainty ||
            current_entity.traversal_uncertainty || event_node.traversal_uncertainty ||
            parent_unavailable;
        if (current_entity.parent_node_id.empty() && !event_node.parent_node_id.empty() &&
            !get_lineage_parent(entity_id).has_value()) {
            pending.updated_parent_node_id = event_node.parent_node_id;
            pending.replace_parent_node_id = true;
        } else if (current_entity.parent_node_id.empty() && parent_unavailable &&
                   !get_lineage_parent(entity_id).has_value()) {
            pending.updated_parent_node_id = event_node.parent_node_id;
            pending.replace_parent_node_id = true;
        }
    }

    pending.current_state.immutable_revision_id = immutable_revision_id;
    pending.current_state.revision_time_ns = revision_time_ns;
    pending.current_state.source_metadata_digest = metadata_digest;
    pending.entity_id = std::move(entity_id);
    const auto& pending_entity_id = pending.entity_id;
    if (!had_current) pending.current.emplace(pending_entity_id, pending.current_state);

    // Reserve every destination container before handing out the reservation.
    // Staged map nodes own the allocations needed by no-allocation commit.
    nodes_.reserve(nodes_.size() + static_cast<size_t>(new_entity));
    if (!had_current) current_exec_by_process_.reserve(current_exec_by_process_.size() + 1);
    edges_.reserve(edges_.size() + static_cast<size_t>(add_parent_edge));
    if (new_entity) {
        pending.nodes.emplace(pending_entity_id, std::move(pending.replacement_node));
        pending.adj.emplace(pending_entity_id, std::vector<NodeId>{});
        pending.rev_adj.emplace(pending_entity_id, std::vector<NodeId>{});
        pending.in_degree.emplace(pending_entity_id, 0);
        const auto existing_revisions = process_revision_ids_.find(pending_entity_id);
        if (existing_revisions == process_revision_ids_.end()) {
            std::vector<NodeId> revisions;
            revisions.push_back(pending_entity_id);
            pending.revisions.emplace(pending_entity_id, std::move(revisions));
        } else {
            existing_revisions->second.reserve(existing_revisions->second.size() + 1);
            pending.revision_append_keys[0] = pending_entity_id;
            pending.revision_append_ids[0] = pending_entity_id;
            pending.revision_append_count = 1;
        }
        adj_.reserve(adj_.size() + 1);
        rev_adj_.reserve(rev_adj_.size() + 1);
        in_degree_.reserve(in_degree_.size() + 1);
        process_revision_ids_.reserve(process_revision_ids_.size() +
            static_cast<std::size_t>(existing_revisions == process_revision_ids_.end()));
    }
    if (add_parent_edge) {
        auto source = adj_.find(event_node.parent_node_id);
        auto target = rev_adj_.find(pending_entity_id);
        if (source == adj_.end() || (new_entity ? target != rev_adj_.end() : target == rev_adj_.end()))
            return ExecProjectionStatus::kInvalidCausality;
        source->second.reserve(source->second.size() + 1);
        if (new_entity) {
            auto& incoming = pending.rev_adj.find(pending_entity_id)->second;
            incoming.reserve(1);
        } else {
            target->second.reserve(target->second.size() + 1);
        }
        pending.adjacency_target = pending_entity_id;
        pending.reverse_adjacency_source = event_node.parent_node_id;
        pending.edge = DagEdge{event_node.parent_node_id, pending_entity_id, 1.0, EdgeType::Lineage};
    }
    if (next_projection_token_ == 0) return ExecProjectionStatus::kResourceLimit;
    pending.reservation.token = next_projection_token_++;
    reservation = pending.reservation;
    return had_current ? ExecProjectionStatus::kUpdated : ExecProjectionStatus::kAdded;
}

ExecProjectionStatus CausalDagEngine::commit_observation(
    ExecProjectionReservation reservation) {
    return commit_current_exec(reservation);
}

void CausalDagEngine::cancel_observation(ExecProjectionReservation reservation) noexcept {
    cancel_current_exec(reservation);
}

std::optional<CurrentExecRef> CausalDagEngine::get_current_exec(
    const ProcessIdentity& identity) const {
    if (!valid_process_identity(identity)) return std::nullopt;
    const auto found = current_exec_by_process_.find(canonical_process_key(identity));
    if (found == current_exec_by_process_.end()) return std::nullopt;
    return CurrentExecRef{found->first, found->second.immutable_revision_id,
                          found->second.revision_time_ns};
}

ExecProjectionLookupStatus CausalDagEngine::lookup_exec_revision(
    const ProcessIdentity& identity, const NodeId& immutable_revision_id,
    CurrentExecRef& out) const {
    out = {};
    if (!valid_process_identity(identity))
        return ExecProjectionLookupStatus::kNoCurrentExecution;
    const auto found = current_exec_by_process_.find(canonical_process_key(identity));
    if (found == current_exec_by_process_.end())
        return ExecProjectionLookupStatus::kNoCurrentExecution;
    if (found->second.immutable_revision_id != immutable_revision_id)
        return ExecProjectionLookupStatus::kNotMaterialized;
    out = {found->first, found->second.immutable_revision_id,
           found->second.revision_time_ns};
    return ExecProjectionLookupStatus::kCurrent;
}

ProjectionRetirementStatus CausalDagEngine::retire_archived_exit(
    const ProcessIdentity& identity, uint64_t expected_verified_exit_ns,
    CanonicalHistoryGuard canonical_history_guard, void* guard_context) {
    if (pending_projection_) return ProjectionRetirementStatus::kBusy;
    if (!valid_process_identity(identity) || expected_verified_exit_ns == 0 ||
        expected_verified_exit_ns < identity.birth_boottime_ns)
        return ProjectionRetirementStatus::kInvalidCausality;
    if (!canonical_history_guard) return ProjectionRetirementStatus::kIncomplete;

    auto entity = nodes_.end();
    for (auto it = nodes_.begin(); it != nodes_.end(); ++it) {
        if (!same_process_identity(it->second, identity)) continue;
        if (entity != nodes_.end()) return ProjectionRetirementStatus::kInvalidCausality;
        entity = it;
    }
    if (entity == nodes_.end()) return ProjectionRetirementStatus::kNotFound;
    if (!canonical_key_matches(entity->first, identity) ||
        entity->second.exit_time_ns != expected_verified_exit_ns)
        return ProjectionRetirementStatus::kInvalidCausality;
    if (entity->second.is_critical_service)
        return ProjectionRetirementStatus::kPinnedOrDependent;

    const auto& entity_id = entity->first;
    for (const auto& [id, node] : nodes_) {
        if (id != entity_id && node.parent_node_id == entity_id)
            return ProjectionRetirementStatus::kPinnedOrDependent;
    }
    const DagNode* ancestor = &entity->second;
    for (std::size_t depth = 0; !ancestor->parent_node_id.empty(); ++depth) {
        if (depth >= MAX_NODE_CAPACITY) return ProjectionRetirementStatus::kPinnedOrDependent;
        const auto parent = nodes_.find(ancestor->parent_node_id);
        if (parent == nodes_.end()) break;
        if (parent->second.is_critical_service)
            return ProjectionRetirementStatus::kPinnedOrDependent;
        ancestor = &parent->second;
    }

    const auto reclaimable_resource = [&](const NodeId& id) {
        const auto resource = nodes_.find(id);
        if (resource == nodes_.end() || resource->second.is_critical_service ||
            !(std::string_view(id).starts_with("file:") ||
              std::string_view(id).starts_with("endpoint:")) ||
            current_exec_by_process_.find(id) != current_exec_by_process_.end() ||
            process_revision_ids_.find(id) != process_revision_ids_.end() ||
            socket_connects_.find(id) != socket_connects_.end() ||
            file_opens_.find(id) != file_opens_.end() ||
            lifecycles_.find(id) != lifecycles_.end())
            return false;
        const auto incoming = rev_adj_.find(id);
        const auto outgoing = adj_.find(id);
        return incoming != rev_adj_.end() && incoming->second.size() == 1 &&
            incoming->second.front() == entity_id && outgoing != adj_.end() &&
            outgoing->second.empty();
    };
    for (const auto& edge : edges_) {
        if (edge.target == entity_id) {
            if (edge.edge_type != EdgeType::Lineage)
                return ProjectionRetirementStatus::kPinnedOrDependent;
            const auto parent = nodes_.find(edge.source);
            if (parent == nodes_.end()) return ProjectionRetirementStatus::kInvalidCausality;
            if (parent->second.is_critical_service)
                return ProjectionRetirementStatus::kPinnedOrDependent;
        }
        if (edge.source != entity_id) continue;
        if (edge.edge_type != EdgeType::ServiceDependence)
            return ProjectionRetirementStatus::kPinnedOrDependent;
        const auto resource = nodes_.find(edge.target);
        if (resource == nodes_.end() || resource->second.is_critical_service ||
            !(std::string_view(edge.target).starts_with("file:") ||
              std::string_view(edge.target).starts_with("endpoint:")))
            return ProjectionRetirementStatus::kPinnedOrDependent;
    }

    for (const auto& edge : edges_) {
        if (edge.source != entity_id && edge.target != entity_id) continue;
        const auto source = adj_.find(edge.source);
        const auto target = rev_adj_.find(edge.target);
        const auto target_outgoing = adj_.find(edge.target);
        const auto degree = in_degree_.find(edge.target);
        if (source == adj_.end() ||
            std::find(source->second.begin(), source->second.end(), edge.target) == source->second.end() ||
            target == rev_adj_.end() ||
            std::find(target->second.begin(), target->second.end(), edge.source) == target->second.end() ||
            target_outgoing == adj_.end() ||
            degree == in_degree_.end() || degree->second == 0)
            return ProjectionRetirementStatus::kInvalidCausality;
    }
    if (adj_.find(entity_id) == adj_.end() || rev_adj_.find(entity_id) == rev_adj_.end() ||
        in_degree_.find(entity_id) == in_degree_.end())
        return ProjectionRetirementStatus::kInvalidCausality;

    bool history_complete = false;
    try {
        history_complete = canonical_history_guard(
            guard_context, identity, expected_verified_exit_ns);
    } catch (...) {
        return ProjectionRetirementStatus::kIncomplete;
    }
    if (!history_complete) return ProjectionRetirementStatus::kIncomplete;

    const auto erase_node_id = [](std::vector<NodeId>& values, const NodeId& value) {
        values.erase(std::remove(values.begin(), values.end(), value), values.end());
    };
    for (std::size_t edge_index = 0; edge_index < edges_.size();) {
        const auto& edge = edges_[edge_index];
        if (edge.source != entity_id && edge.target != entity_id) {
            ++edge_index;
            continue;
        }
        const bool reclaim_resource = edge.source == entity_id &&
            edge.edge_type == EdgeType::ServiceDependence &&
            reclaimable_resource(edge.target);
        auto resource = reclaim_resource ? nodes_.find(edge.target) : nodes_.end();
        if (edge.source != entity_id) {
            auto source = adj_.find(edge.source);
            erase_node_id(source->second, edge.target);
        }
        if (edge.target != entity_id) {
            auto target = rev_adj_.find(edge.target);
            erase_node_id(target->second, edge.source);
            --in_degree_.find(edge.target)->second;
        }
        edges_.erase(edges_.begin() + static_cast<std::ptrdiff_t>(edge_index));
        if (reclaim_resource) {
            const auto& resource_id = resource->first;
            adj_.erase(resource_id);
            rev_adj_.erase(resource_id);
            in_degree_.erase(resource_id);
            nodes_.erase(resource);
        }
    }
    current_exec_by_process_.erase(entity_id);
    process_revision_ids_.erase(entity_id);
    socket_connects_.erase(entity_id);
    file_opens_.erase(entity_id);
    lifecycles_.erase(entity_id);
    adj_.erase(entity_id);
    rev_adj_.erase(entity_id);
    in_degree_.erase(entity_id);
    nodes_.erase(entity);
    projected_history_incomplete_ = true;
    return ProjectionRetirementStatus::kRetired;
}

ExecProjectionStatus CausalDagEngine::prepare_observation_plan(
    ObservationProjectionPlan&& plan, ExecProjectionReservation& reservation) {
    reservation = {};
    if (pending_projection_) return ExecProjectionStatus::kResourceLimit;
    if (plan.node_count == 0 || plan.node_count > plan.nodes.size())
        return ExecProjectionStatus::kInvalidCausality;
    if (next_projection_token_ == 0) return ExecProjectionStatus::kResourceLimit;

    std::size_t new_nodes = 0;
    std::size_t new_process_nodes = 0;
    std::array<bool, 2> is_new{};
    for (std::size_t i = 0; i < plan.node_count; ++i) {
        const auto& candidate = plan.nodes[i];
        if (candidate.id.empty() || candidate.id.size() > MAX_EXEC_BINARY_PATH_BYTES ||
            candidate.label.size() > MAX_EXEC_LABEL_BYTES ||
            candidate.binary_path.size() > MAX_EXEC_BINARY_PATH_BYTES ||
            candidate.parent_node_id.size() > MAX_EXEC_PARENT_ID_BYTES)
            return ExecProjectionStatus::kResourceLimit;
        if (plan.process_nodes[i]) {
            const ProcessIdentity identity{candidate.host_boot_uuid, candidate.cgroup_uuid,
                candidate.birth_boottime_ns, candidate.host_pid, candidate.mnt_ns_id};
            if (!valid_process_identity(identity)) return ExecProjectionStatus::kInvalidCausality;
        }
        for (std::size_t prior = 0; prior < i; ++prior)
            if (plan.nodes[prior].id == candidate.id)
                return ExecProjectionStatus::kInvalidCausality;
        const auto found = nodes_.find(candidate.id);
        if (found == nodes_.end()) {
            is_new[i] = true;
            ++new_nodes;
            if (plan.process_nodes[i]) ++new_process_nodes;
        } else {
            if (plan.process_nodes[i] && !same_process_identity(found->second,
                    ProcessIdentity{candidate.host_boot_uuid, candidate.cgroup_uuid,
                        candidate.birth_boottime_ns, candidate.host_pid, candidate.mnt_ns_id}))
                return ExecProjectionStatus::kConflict;
            if (found->second.exit_time_ns != 0) return ExecProjectionStatus::kExited;
        }
    }
    if (new_nodes > MAX_NODE_CAPACITY - std::min(nodes_.size(), MAX_NODE_CAPACITY))
        return ExecProjectionStatus::kResourceLimit;

    bool add_edge = plan.has_edge;
    if (plan.has_edge) {
        if (plan.edge.source.empty() || plan.edge.target.empty() ||
            plan.edge.source == plan.edge.target) return ExecProjectionStatus::kInvalidCausality;
        bool source_known = nodes_.find(plan.edge.source) != nodes_.end();
        bool target_known = nodes_.find(plan.edge.target) != nodes_.end();
        for (std::size_t i = 0; i < plan.node_count; ++i) {
            source_known = source_known || plan.nodes[i].id == plan.edge.source;
            target_known = target_known || plan.nodes[i].id == plan.edge.target;
        }
        if (!source_known || !target_known) return ExecProjectionStatus::kInvalidCausality;
        const auto source_edges = adj_.find(plan.edge.source);
        if (source_edges != adj_.end() && std::find(source_edges->second.begin(),
                source_edges->second.end(), plan.edge.target) != source_edges->second.end())
            add_edge = false;
        if (nodes_.find(plan.edge.source) != nodes_.end() &&
            nodes_.find(plan.edge.target) != nodes_.end() &&
            is_ancestor(plan.edge.target, plan.edge.source))
            return ExecProjectionStatus::kInvalidCausality;
    }

    pending_projection_.emplace();
    auto& pending = *pending_projection_;
    pending.mark_projected_history_incomplete = true;
    pending.set_exit_time = plan.set_exit_time;
    pending.set_uid = plan.set_uid;
    pending.set_parent_node_id = plan.set_parent_node_id;
    pending.lifecycle_exit_time = plan.exit_time;
    pending.lifecycle_uid = plan.uid;
    pending.lifecycle_parent_node_id = std::move(plan.parent_node_id);
    pending.update_lifecycle_fields = plan.set_exit_time || plan.set_uid || plan.set_parent_node_id;
    if (pending.update_lifecycle_fields)
        pending.lifecycle_node_id = plan.set_parent_node_id ? plan.nodes[1].id : plan.nodes[0].id;
    pending.result = new_nodes != 0 ? ExecProjectionStatus::kAdded
                                    : ExecProjectionStatus::kUpdated;
    std::size_t new_revision_keys = 0;
    for (std::size_t i = 0; i < plan.node_count; ++i)
        if (is_new[i] && plan.process_nodes[i] &&
            process_revision_ids_.find(plan.nodes[i].id) == process_revision_ids_.end())
            ++new_revision_keys;

    for (std::size_t i = 0; i < plan.node_count; ++i) {
        if (!is_new[i]) continue;
        auto node = std::move(plan.nodes[i]);
        if (pending.update_lifecycle_fields && node.id == pending.lifecycle_node_id) {
            if (pending.set_exit_time) node.exit_time_ns = pending.lifecycle_exit_time;
            if (pending.set_uid) node.uid = pending.lifecycle_uid;
            if (pending.set_parent_node_id)
                node.parent_node_id.swap(pending.lifecycle_parent_node_id);
        }
        const auto id = node.id;
        pending.nodes.emplace(id, std::move(node));
        pending.adj.emplace(id, std::vector<NodeId>{});
        pending.rev_adj.emplace(id, std::vector<NodeId>{});
        pending.in_degree.emplace(id, 0);
        if (plan.process_nodes[i]) {
            const auto existing_revisions = process_revision_ids_.find(id);
            if (existing_revisions == process_revision_ids_.end()) {
                std::vector<NodeId> revisions;
                revisions.push_back(id);
                pending.revisions.emplace(id, std::move(revisions));
            } else {
                existing_revisions->second.reserve(existing_revisions->second.size() + 1);
                const auto append = pending.revision_append_count++;
                pending.revision_append_keys[append] = id;
                pending.revision_append_ids[append] = id;
            }
        }
    }

    nodes_.reserve(nodes_.size() + new_nodes);
    adj_.reserve(adj_.size() + new_nodes);
    rev_adj_.reserve(rev_adj_.size() + new_nodes);
    in_degree_.reserve(in_degree_.size() + new_nodes);
    process_revision_ids_.reserve(process_revision_ids_.size() + new_revision_keys);
    if (add_edge) {
        edges_.reserve(edges_.size() + 1);
        auto source = adj_.find(plan.edge.source);
        if (source != adj_.end()) source->second.reserve(source->second.size() + 1);
        else pending.adj.find(plan.edge.source)->second.reserve(1);
        auto target = rev_adj_.find(plan.edge.target);
        if (target != rev_adj_.end()) target->second.reserve(target->second.size() + 1);
        else pending.rev_adj.find(plan.edge.target)->second.reserve(1);
        pending.adjacency_target = plan.edge.target;
        pending.reverse_adjacency_source = plan.edge.source;
        pending.edge = std::move(plan.edge);
        pending.add_parent_edge = true;
    }
    pending.reservation.token = next_projection_token_++;
    reservation = pending.reservation;
    return pending.result;
}

ExecProjectionStatus CausalDagEngine::prepare_observation(
    const ParsedSocketConnect& observation, uint64_t trusted_now_boottime_ns,
    ExecProjectionReservation& reservation) {
    reservation = {};
    if (pending_projection_) return ExecProjectionStatus::kResourceLimit;
    try {
        const ProcessIdentity identity{observation.host_boot_uuid, observation.cgroup_uuid,
            observation.birth_time_ns, observation.host_pid, observation.mnt_ns_id};
        if (!valid_process_identity(identity) || trusted_now_boottime_ns == 0 ||
            observation.event_time_ns < observation.birth_time_ns ||
            observation.event_time_ns > observation.observed_time_ns ||
            observation.observed_time_ns > observation.receive_time_ns ||
            observation.receive_time_ns > observation.process_time_ns ||
            observation.process_time_ns > trusted_now_boottime_ns ||
            trusted_now_boottime_ns >= observation.validity_time_ns)
            return ExecProjectionStatus::kInvalidCausality;
        ObservationProjectionPlan plan;
        auto& process = plan.nodes[0];
        process.id = canonical_process_key(identity);
        process.label = observation.comm.empty()
            ? "pid:" + std::to_string(observation.host_pid) : observation.comm;
        process.birth_boottime_ns = observation.birth_time_ns;
        process.host_pid = observation.host_pid;
        process.uid = observation.uid;
        process.host_boot_uuid = observation.host_boot_uuid;
        process.cgroup_uuid = observation.cgroup_uuid;
        process.mnt_ns_id = observation.mnt_ns_id;
        plan.process_nodes[0] = true;
        plan.node_count = 1;
        const auto endpoint = socket_endpoint_key(observation);
        if (!endpoint.empty()) {
            auto& resource = plan.nodes[1];
            resource.id = endpoint;
            resource.label = !observation.unix_path.empty() ? observation.unix_path
                : !observation.remote_ip.empty()
                    ? observation.remote_ip + ":" + std::to_string(observation.remote_port)
                    : "family_" + std::to_string(observation.family);
            plan.process_nodes[1] = false;
            plan.node_count = 2;
            plan.has_edge = true;
            plan.edge = DagEdge{process.id, endpoint, 1.0, EdgeType::ServiceDependence};
        }
        return prepare_observation_plan(std::move(plan), reservation);
    } catch (const std::bad_alloc&) {
        pending_projection_.reset();
        reservation = {};
        return ExecProjectionStatus::kResourceLimit;
    }
}

ExecProjectionStatus CausalDagEngine::prepare_observation(
    const ParsedFileOpen& observation, uint64_t trusted_now_boottime_ns,
    ExecProjectionReservation& reservation) {
    reservation = {};
    if (pending_projection_) return ExecProjectionStatus::kResourceLimit;
    try {
        const ProcessIdentity identity{observation.host_boot_uuid, observation.cgroup_uuid,
            observation.birth_time_ns, observation.host_pid, observation.mnt_ns_id};
        if (!valid_process_identity(identity) || trusted_now_boottime_ns == 0 ||
            observation.event_time_ns < observation.birth_time_ns ||
            observation.event_time_ns > observation.observed_time_ns ||
            observation.observed_time_ns > observation.receive_time_ns ||
            observation.receive_time_ns > observation.process_time_ns ||
            observation.process_time_ns > trusted_now_boottime_ns ||
            trusted_now_boottime_ns >= observation.validity_time_ns)
            return ExecProjectionStatus::kInvalidCausality;
        ObservationProjectionPlan plan;
        auto& process = plan.nodes[0];
        process.id = canonical_process_key(identity);
        process.label = observation.comm.empty()
            ? "pid:" + std::to_string(observation.host_pid) : observation.comm;
        process.birth_boottime_ns = observation.birth_time_ns;
        process.host_pid = observation.host_pid;
        process.uid = observation.uid;
        process.host_boot_uuid = observation.host_boot_uuid;
        process.cgroup_uuid = observation.cgroup_uuid;
        process.mnt_ns_id = observation.mnt_ns_id;
        plan.process_nodes[0] = true;
        plan.node_count = 1;
        auto& resource = plan.nodes[1];
        resource.id = file_resource_key(observation);
        resource.label = observation.inode != 0
            ? (observation.file_path.empty() ? "inode:" + std::to_string(observation.inode)
                                             : observation.file_path)
            : !observation.file_path.empty() ? observation.file_path
                                             : "dev_" + std::to_string(observation.device_id);
        plan.node_count = 2;
        plan.has_edge = true;
        plan.edge = DagEdge{process.id, resource.id, 1.0, EdgeType::ServiceDependence};
        return prepare_observation_plan(std::move(plan), reservation);
    } catch (const std::bad_alloc&) {
        pending_projection_.reset();
        reservation = {};
        return ExecProjectionStatus::kResourceLimit;
    }
}

ExecProjectionStatus CausalDagEngine::prepare_observation(
    const ParsedLifecycle& observation, uint64_t trusted_now_boottime_ns,
    bool actual_exit_verified, ExecProjectionReservation& reservation) {
    reservation = {};
    if (pending_projection_) return ExecProjectionStatus::kResourceLimit;
    try {
        const ProcessIdentity identity{observation.host_boot_uuid, observation.cgroup_uuid,
            observation.birth_time_ns, observation.host_pid, observation.mnt_ns_id};
        if (!valid_process_identity(identity) || trusted_now_boottime_ns == 0 ||
            observation.event_time_ns < observation.birth_time_ns ||
            observation.event_time_ns > observation.observed_time_ns ||
            observation.observed_time_ns > observation.receive_time_ns ||
            observation.receive_time_ns > observation.process_time_ns ||
            observation.process_time_ns > trusted_now_boottime_ns ||
            trusted_now_boottime_ns >= observation.validity_time_ns)
            return ExecProjectionStatus::kInvalidCausality;
        ObservationProjectionPlan plan;
        auto& process = plan.nodes[0];
        process.id = canonical_process_key(identity);
        process.label = observation.comm.empty()
            ? "pid:" + std::to_string(observation.host_pid) : observation.comm;
        process.birth_boottime_ns = observation.birth_time_ns;
        process.host_pid = observation.host_pid;
        process.uid = observation.uid;
        process.host_boot_uuid = observation.host_boot_uuid;
        process.cgroup_uuid = observation.cgroup_uuid;
        process.mnt_ns_id = observation.mnt_ns_id;
        plan.process_nodes[0] = true;
        plan.node_count = 1;
        if (observation.is_exit()) {
            if (!actual_exit_verified) return ExecProjectionStatus::kInvalidCausality;
            plan.set_exit_time = true;
            plan.exit_time = observation.event_time_ns;
        } else if (observation.is_cred()) {
            plan.set_uid = true;
            plan.uid = observation.new_uid;
        } else if (observation.is_fork()) {
            if (!observation.has_child_anchor || observation.child_pid == 0 ||
                observation.child_pid != observation.child_host_pid ||
                observation.child_host_pid == observation.host_pid ||
                observation.child_birth_time_ns < observation.birth_time_ns ||
                observation.child_birth_time_ns > observation.event_time_ns ||
                observation.child_birth_time_ns > trusted_now_boottime_ns ||
                observation.child_host_boot_uuid != observation.host_boot_uuid ||
                observation.child_mnt_ns_id == 0)
                return ExecProjectionStatus::kInvalidCausality;
            ProcessIdentity child_identity{observation.child_host_boot_uuid,
                observation.child_cgroup_uuid, observation.child_birth_time_ns,
                observation.child_host_pid, observation.child_mnt_ns_id};
            if (!valid_process_identity(child_identity)) return ExecProjectionStatus::kInvalidCausality;
            const auto existing_child = nodes_.find(canonical_process_key(child_identity));
            if (existing_child != nodes_.end() &&
                ((!existing_child->second.parent_node_id.empty() &&
                  existing_child->second.parent_node_id != process.id) ||
                 (get_lineage_parent(existing_child->first).has_value() &&
                  *get_lineage_parent(existing_child->first) != process.id)))
                return ExecProjectionStatus::kInvalidCausality;
            if (existing_child != nodes_.end() && existing_child->second.parent_node_id.empty()) {
                const auto lineage_parent = get_lineage_parent(existing_child->first);
                if (!lineage_parent.has_value()) {
                    plan.set_parent_node_id = true;
                    plan.parent_node_id = process.id;
                }
            }
            auto& child = plan.nodes[1];
            child.id = canonical_process_key(child_identity);
            child.label = "pid:" + std::to_string(observation.child_host_pid);
            child.birth_boottime_ns = observation.child_birth_time_ns;
            child.host_pid = observation.child_host_pid;
            child.parent_pid = observation.host_pid;
            child.parent_node_id = process.id;
            child.uid = observation.new_uid ? observation.new_uid : observation.uid;
            child.host_boot_uuid = observation.child_host_boot_uuid;
            child.cgroup_uuid = observation.child_cgroup_uuid;
            child.mnt_ns_id = observation.child_mnt_ns_id;
            plan.process_nodes[1] = true;
            plan.node_count = 2;
            plan.has_edge = true;
            plan.edge = DagEdge{process.id, child.id, 1.0, EdgeType::Lineage};
        } else {
            return ExecProjectionStatus::kInvalidCausality;
        }
        const auto current = current_exec_by_process_.find(process.id);
        if (current != current_exec_by_process_.end() &&
            observation.event_time_ns < current->second.revision_time_ns)
            return ExecProjectionStatus::kInvalidCausality;
        return prepare_observation_plan(std::move(plan), reservation);
    } catch (const std::bad_alloc&) {
        pending_projection_.reset();
        reservation = {};
        return ExecProjectionStatus::kResourceLimit;
    }
}

bool CausalDagEngine::is_ancestor(const NodeId& ancestor, const NodeId& descendant) const {
    if (ancestor == descendant) return true;
    std::unordered_set<NodeId> visited;
    std::queue<NodeId> q;
    q.push(descendant);
    visited.insert(descendant);

    while (!q.empty()) {
        NodeId curr = q.front();
        q.pop();

        auto it = rev_adj_.find(curr);
        if (it != rev_adj_.end()) {
            for (const auto& parent : it->second) {
                if (parent == ancestor) return true;
                if (visited.find(parent) == visited.end()) {
                    visited.insert(parent);
                    q.push(parent);
                }
            }
        }
    }
    return false;
}

bool CausalDagEngine::add_edge(const NodeId& from, const NodeId& to, double weight, EdgeType edge_type) {
    if (pending_projection_) return false;
    if (from == to) return false; // Self-cycles rejected (P4.2)
    if (nodes_.find(from) == nodes_.end() || nodes_.find(to) == nodes_.end()) return false;

    const auto& outgoing = adj_[from];
    if (std::find(outgoing.begin(), outgoing.end(), to) != outgoing.end()) {
        return false; // Duplicate edge
    }

    // Fast-path O(D) ancestor check: adding from -> to causes cycle if 'to' is already ancestor of 'from'
    if (is_ancestor(to, from)) {
        return false; // Cycle prevented!
    }

    edges_.push_back(DagEdge{from, to, weight, edge_type});
    adj_[from].push_back(to);
    rev_adj_[to].push_back(from);
    in_degree_[to]++;
    return true;
}

bool CausalDagEngine::has_node(const NodeId& id) const {
    return nodes_.find(id) != nodes_.end();
}

bool CausalDagEngine::has_cycle() const {
    if (nodes_.empty()) return false;
    const auto sorted = topological_sort();
    return sorted.size() != nodes_.size();
}

std::vector<NodeId> CausalDagEngine::topological_sort() const {
    if (nodes_.empty()) return {};

    std::unordered_map<NodeId, size_t> temp_in_degree = in_degree_;
    std::queue<NodeId> zero_deg_queue;

    for (const auto& [id, deg] : temp_in_degree) {
        if (deg == 0) zero_deg_queue.push(id);
    }

    std::vector<NodeId> result;
    result.reserve(nodes_.size());

    while (!zero_deg_queue.empty()) {
        NodeId curr = zero_deg_queue.front();
        zero_deg_queue.pop();
        result.push_back(curr);

        auto it = adj_.find(curr);
        if (it != adj_.end()) {
            for (const auto& neighbor : it->second) {
                if (--temp_in_degree[neighbor] == 0) {
                    zero_deg_queue.push(neighbor);
                }
            }
        }
    }

    if (result.size() != nodes_.size()) return {};
    return result;
}

std::vector<NodeId> CausalDagEngine::simulate_consequence_containment(const NodeId& target_node) const {
    if (nodes_.find(target_node) == nodes_.end()) return {};

    std::vector<NodeId> blast_radius;
    std::unordered_set<NodeId> visited;
    std::queue<NodeId> q;

    q.push(target_node);
    visited.insert(target_node);
    blast_radius.push_back(target_node);

    while (!q.empty()) {
        NodeId curr = q.front();
        q.pop();

        auto it = adj_.find(curr);
        if (it != adj_.end()) {
            for (const auto& neighbor : it->second) {
                if (visited.find(neighbor) == visited.end()) {
                    visited.insert(neighbor);
                    blast_radius.push_back(neighbor);
                    q.push(neighbor);
                }
            }
        }
    }

    return blast_radius;
}

bool CausalDagEngine::contains_critical_service(const std::vector<NodeId>& blast_radius) const {
    for (const auto& id : blast_radius) {
        auto it = nodes_.find(id);
        if (it != nodes_.end() && it->second.is_critical_service) {
            return true;
        }
    }
    return false;
}

size_t CausalDagEngine::prune_expired_nodes(uint64_t now_ns, uint64_t retention_ns) {
    if (pending_projection_) return 0;
    std::vector<NodeId> to_prune;
    for (const auto& [id, node] : nodes_) {
        if (node.exit_time_ns > 0 && now_ns > node.exit_time_ns && now_ns - node.exit_time_ns > retention_ns) {
            // Only prune leaf nodes with no active children
            if (adj_[id].empty()) {
                to_prune.push_back(id);
            }
        }
    }

    for (const auto& id : to_prune) {
        for (const auto& parent : rev_adj_[id]) {
            auto& out = adj_[parent];
            out.erase(std::remove(out.begin(), out.end(), id), out.end());
        }
        const auto node_it = nodes_.find(id);
        if (node_it != nodes_.end()) {
            const auto key = process_key(node_it->second);
            auto revisions = process_revision_ids_.find(key);
            if (revisions != process_revision_ids_.end()) {
                auto& ids = revisions->second;
                ids.erase(std::remove(ids.begin(), ids.end(), id), ids.end());
                if (ids.empty()) process_revision_ids_.erase(revisions);
            }
        }
        const auto current = current_exec_by_process_.find(id);
        if (current != current_exec_by_process_.end()) {
            current_exec_by_process_.erase(current);
        }
        nodes_.erase(id);
        adj_.erase(id);
        rev_adj_.erase(id);
        in_degree_.erase(id);
        // Reclaim associated observations with the expired entity. Leaving these
        // indexes behind defeats bounded retention and exposes orphaned history.
        socket_connects_.erase(id);
        file_opens_.erase(id);
        lifecycles_.erase(id);
    }

    if (!to_prune.empty()) {
        std::unordered_set<NodeId> pruned_set(to_prune.begin(), to_prune.end());
        edges_.erase(
            std::remove_if(edges_.begin(), edges_.end(), [&](const DagEdge& e) {
                return pruned_set.count(e.source) > 0 || pruned_set.count(e.target) > 0;
            }),
            edges_.end()
        );
    }

    return to_prune.size();
}

std::vector<NodeId> CausalDagEngine::get_parents(const NodeId& id) const {
    auto it = rev_adj_.find(id);
    if (it != rev_adj_.end()) return it->second;
    return {};
}

std::vector<NodeId> CausalDagEngine::get_children(const NodeId& id) const {
    auto it = adj_.find(id);
    if (it != adj_.end()) return it->second;
    return {};
}

std::vector<DagEdge> CausalDagEngine::get_incoming_edges(const NodeId& id) const {
    std::vector<DagEdge> incoming;
    for (const auto& edge : edges_) {
        if (edge.target == id) {
            incoming.push_back(edge);
        }
    }
    return incoming;
}

std::optional<NodeId> CausalDagEngine::get_lineage_parent(const NodeId& id) const {
    for (const auto& edge : edges_) {
        if (edge.target == id && edge.edge_type == EdgeType::Lineage) {
            return edge.source;
        }
    }
    return std::nullopt;
}

std::vector<NodeId> CausalDagEngine::get_lineage_children(const NodeId& id) const {
    std::vector<NodeId> children;
    for (const auto& edge : edges_) {
        if (edge.source == id && edge.edge_type == EdgeType::Lineage) {
            children.push_back(edge.target);
        }
    }
    return children;
}

bool CausalDagEngine::add_service_dependency(const NodeId& client, const NodeId& service, double weight) {
    if (pending_projection_) return false;
    // Service dependency represents logical client -> service call
    // Architectural invariant (C04-B03): Must be explicitly established; NEVER inferred from PPID!
    return add_edge(client, service, weight, EdgeType::ServiceDependence);
}

bool CausalDagEngine::has_service_dependency(const NodeId& client, const NodeId& service) const {
    for (const auto& edge : edges_) {
        if (edge.source == client && edge.target == service && edge.edge_type == EdgeType::ServiceDependence) {
            return true;
        }
    }
    return false;
}

std::vector<NodeId> CausalDagEngine::get_service_dependencies(const NodeId& id) const {
    std::vector<NodeId> services;
    for (const auto& edge : edges_) {
        if (edge.source == id && edge.edge_type == EdgeType::ServiceDependence) {
            services.push_back(edge.target);
        }
    }
    return services;
}

std::vector<DagEdge> CausalDagEngine::get_edges_by_type(EdgeType type) const {
    std::vector<DagEdge> filtered;
    for (const auto& edge : edges_) {
        if (edge.edge_type == type) {
            filtered.push_back(edge);
        }
    }
    return filtered;
}

std::optional<DagNode> CausalDagEngine::get_node(const NodeId& id) const {
    auto it = nodes_.find(id);
    if (it != nodes_.end()) return it->second;
    return std::nullopt;
}

bool CausalDagEngine::record_socket_connect(const ParsedSocketConnect& conn) {
    if (pending_projection_) return false;
    last_observation_failure_ = ObservationAdmissionFailure::None;
    NodeId proc_id = observation_process_key(conn);

    const NodeId required_endpoint = socket_endpoint_key(conn);
    if (!has_capacity_for_entities(proc_id, required_endpoint)) {
        last_observation_failure_ = ObservationAdmissionFailure::ResourceLimit;
        return false;
    }

    // If the calling process node does not yet exist in the DAG, insert it as unassessed/clean
    if (!has_node(proc_id)) {
        DagNode proc_node;
        proc_node.id = proc_id;
        proc_node.label = conn.comm.empty() ? ("pid:" + std::to_string(conn.host_pid)) : conn.comm;
        proc_node.birth_boottime_ns = conn.birth_time_ns;
        proc_node.host_pid = conn.host_pid;
        proc_node.uid = conn.uid;
        proc_node.host_boot_uuid = conn.host_boot_uuid;
        proc_node.cgroup_uuid = conn.cgroup_uuid;
        proc_node.mnt_ns_id = conn.mnt_ns_id;
        if (!add_node(proc_node)) {
            last_observation_failure_ = ObservationAdmissionFailure::ResourceLimit;
            return false;
        }
    }

    // Do NOT invent zero endpoints as actual destinations (C05-B02 requirement)
    if (!conn.is_zero_endpoint) {
        const NodeId endpoint_id = required_endpoint;
        std::string endpoint_label;
        if (!conn.unix_path.empty()) {
            endpoint_label = conn.unix_path;
        } else if (!conn.remote_ip.empty()) {
            endpoint_label = conn.remote_ip + ":" + std::to_string(conn.remote_port);
        } else {
            endpoint_label = "family_" + std::to_string(conn.family);
        }

        if (!has_node(endpoint_id)) {
            DagNode endpoint_node;
            endpoint_node.id = endpoint_id;
            endpoint_node.label = endpoint_label;
            endpoint_node.risk_state = StateRisk::Clean;
            if (!add_node(endpoint_node)) {
            last_observation_failure_ = ObservationAdmissionFailure::ResourceLimit;
            return false;
        }
        }

        // Add explicit ServiceDependence edge (G_svc view, client -> endpoint)
        if (!has_service_dependency(proc_id, endpoint_id) &&
            !add_edge(proc_id, endpoint_id, 1.0, EdgeType::ServiceDependence)) {
            last_observation_failure_ = ObservationAdmissionFailure::InvalidCausality;
            return false;
        }
    }

    // Record the verified observation
    socket_connects_[proc_id].push_back(conn);
    return true;
}

std::vector<ParsedSocketConnect> CausalDagEngine::get_socket_connects(const NodeId& id) const {
    auto it = socket_connects_.find(id);
    if (it != socket_connects_.end()) {
        return it->second;
    }
    return {};
}

std::vector<ParsedSocketConnect> CausalDagEngine::query_socket_connects(
    const std::optional<std::string>& remote_ip,
    const std::optional<uint32_t>& remote_port,
    bool include_zero_endpoints) const {
    std::vector<ParsedSocketConnect> results;
    for (const auto& [_, list] : socket_connects_) {
        for (const auto& conn : list) {
            if (!include_zero_endpoints && conn.is_zero_endpoint) {
                continue;
            }
            if (remote_ip.has_value() && conn.remote_ip != *remote_ip) {
                continue;
            }
            if (remote_port.has_value() && conn.remote_port != *remote_port) {
                continue;
            }
            results.push_back(conn);
        }
    }
    return results;
}

bool CausalDagEngine::record_file_open(const ParsedFileOpen& file) {
    if (pending_projection_) return false;
    last_observation_failure_ = ObservationAdmissionFailure::None;
    NodeId proc_id = observation_process_key(file);

    // Canonical file resource node identifier: "file:v1:<dev>:<inode>" or "file:path:<path>"
    const NodeId file_id = file_resource_key(file);
    std::string file_label;
    if (file.inode != 0) {
        file_label = file.file_path.empty() ? ("inode:" + std::to_string(file.inode)) : file.file_path;
    } else if (!file.file_path.empty()) {
        file_label = file.file_path;
    } else {
        file_label = "dev_" + std::to_string(file.device_id);
    }

    if (!has_capacity_for_entities(proc_id, file_id)) {
        last_observation_failure_ = ObservationAdmissionFailure::ResourceLimit;
        return false;
    }

    // If the calling process node does not yet exist in the DAG, insert it as unassessed/clean
    if (!has_node(proc_id)) {
        DagNode proc_node;
        proc_node.id = proc_id;
        proc_node.label = file.comm.empty() ? ("pid:" + std::to_string(file.host_pid)) : file.comm;
        proc_node.birth_boottime_ns = file.birth_time_ns;
        proc_node.host_pid = file.host_pid;
        proc_node.uid = file.uid;
        proc_node.host_boot_uuid = file.host_boot_uuid;
        proc_node.cgroup_uuid = file.cgroup_uuid;
        proc_node.mnt_ns_id = file.mnt_ns_id;
        if (!add_node(proc_node)) {
            last_observation_failure_ = ObservationAdmissionFailure::ResourceLimit;
            return false;
        }
    }

    if (!has_node(file_id)) {
        DagNode file_node;
        file_node.id = file_id;
        file_node.label = file_label;
        file_node.risk_state = StateRisk::Clean;
        if (!add_node(file_node)) {
            last_observation_failure_ = ObservationAdmissionFailure::ResourceLimit;
            return false;
        }
    }

    // Add ServiceDependence / Resource edge from process to file resource (G_svc view)
    if (!has_service_dependency(proc_id, file_id) &&
        !add_edge(proc_id, file_id, 1.0, EdgeType::ServiceDependence)) {
            last_observation_failure_ = ObservationAdmissionFailure::InvalidCausality;
            return false;
        }

    // Record verified file open observation
    file_opens_[proc_id].push_back(file);
    return true;
}

std::vector<ParsedFileOpen> CausalDagEngine::get_file_opens(const NodeId& id) const {
    auto it = file_opens_.find(id);
    if (it != file_opens_.end()) {
        return it->second;
    }
    return {};
}

std::vector<ParsedFileOpen> CausalDagEngine::query_file_opens(
    const std::optional<std::string>& file_path,
    bool write_intent_only) const {
    std::vector<ParsedFileOpen> results;
    for (const auto& [_, list] : file_opens_) {
        for (const auto& f : list) {
            if (write_intent_only && !f.is_write_intent) {
                continue;
            }
            if (file_path.has_value() && f.file_path != *file_path) {
                continue;
            }
            results.push_back(f);
        }
    }
    return results;
}

bool CausalDagEngine::record_lifecycle(const ParsedLifecycle& lifecycle) {
    if (pending_projection_) return false;
    last_observation_failure_ = ObservationAdmissionFailure::None;
    NodeId proc_id = observation_process_key(lifecycle);

    if (lifecycle.is_exit() && lifecycle.event_time_ns < lifecycle.birth_time_ns) {
        last_observation_failure_ = ObservationAdmissionFailure::InvalidCausality;
        return false;
    }
    const NodeId required_child = lifecycle_child_key(lifecycle);
    if (!required_child.empty()) {
        if (required_child == proc_id || is_ancestor(required_child, proc_id)) {
            last_observation_failure_ = ObservationAdmissionFailure::InvalidCausality;
            return false;
        }
    }
    if (!has_capacity_for_entities(proc_id, required_child)) {
        last_observation_failure_ = ObservationAdmissionFailure::ResourceLimit;
        return false;
    }

    // If the process node does not yet exist in the DAG, insert it
    if (!has_node(proc_id)) {
        DagNode proc_node;
        proc_node.id = proc_id;
        proc_node.label = lifecycle.comm.empty() ? ("pid:" + std::to_string(lifecycle.host_pid)) : lifecycle.comm;
        proc_node.birth_boottime_ns = lifecycle.birth_time_ns;
        proc_node.host_pid = lifecycle.host_pid;
        proc_node.uid = lifecycle.uid;
        proc_node.host_boot_uuid = lifecycle.host_boot_uuid;
        proc_node.cgroup_uuid = lifecycle.cgroup_uuid;
        proc_node.mnt_ns_id = lifecycle.mnt_ns_id;
        if (!add_node(proc_node)) {
            last_observation_failure_ = ObservationAdmissionFailure::ResourceLimit;
            return false;
        }
    }

    if (lifecycle.is_fork() && lifecycle.has_child_anchor) {
        const NodeId child_id = required_child;

        if (!has_node(child_id)) {
            DagNode child_node;
            child_node.id = child_id;
            child_node.label = "pid:" + std::to_string(lifecycle.child_host_pid);
            child_node.birth_boottime_ns = lifecycle.child_birth_time_ns;
            child_node.host_pid = lifecycle.child_host_pid;
            child_node.parent_pid = lifecycle.host_pid;
            child_node.parent_node_id = proc_id;
            child_node.uid = lifecycle.new_uid ? lifecycle.new_uid : lifecycle.uid;
            child_node.host_boot_uuid = lifecycle.child_host_boot_uuid;
            child_node.cgroup_uuid = lifecycle.child_cgroup_uuid;
            child_node.mnt_ns_id = lifecycle.child_mnt_ns_id;
            if (!add_node(child_node)) {
            last_observation_failure_ = ObservationAdmissionFailure::ResourceLimit;
            return false;
        }
        }

        // Add explicit Lineage edge (G_lin view, parent -> child)
        const auto children = get_lineage_children(proc_id);
        if (std::find(children.begin(), children.end(), child_id) == children.end() &&
            !add_edge(proc_id, child_id, 1.0, EdgeType::Lineage)) {
            last_observation_failure_ = ObservationAdmissionFailure::InvalidCausality;
            return false;
        }
    } else if (lifecycle.is_exit()) {
        // An execution revision and its process entity share the exact lifetime
        // anchor. Retire every revision of that lifetime, never a reused PID.
        const auto revisions = process_revision_ids_.find(proc_id);
        if (revisions != process_revision_ids_.end()) {
            for (const auto& id : revisions->second) {
                auto node = nodes_.find(id);
                if (node != nodes_.end() && node->second.exit_time_ns == 0)
                    node->second.exit_time_ns = lifecycle.event_time_ns;
            }
        }
    }

    lifecycles_[proc_id].push_back(lifecycle);
    return true;
}

std::vector<ParsedLifecycle> CausalDagEngine::get_lifecycles(const NodeId& id) const {
    auto it = lifecycles_.find(id);
    if (it != lifecycles_.end()) {
        return it->second;
    }
    return {};
}

std::vector<ParsedLifecycle> CausalDagEngine::query_lifecycles(std::optional<uint32_t> subtype) const {
    std::vector<ParsedLifecycle> results;
    for (const auto& [_, list] : lifecycles_) {
        for (const auto& l : list) {
            if (subtype.has_value() && l.lifecycle_subtype != *subtype) {
                continue;
            }
            results.push_back(l);
        }
    }
    return results;
}

void CausalDagEngine::clear() noexcept {
    if (pending_projection_) return;
    process_revision_ids_.clear();
    current_exec_by_process_.clear();
    last_observation_failure_=ObservationAdmissionFailure::None;
    nodes_.clear();
    edges_.clear();
    adj_.clear();
    rev_adj_.clear();
    in_degree_.clear();
    socket_connects_.clear();
    file_opens_.clear();
    lifecycles_.clear();
    projected_history_incomplete_ = false;
}

// ============================================================================
// Phase ENG-07: Declarative DAG Execution Engine & SCM Intervention
// ============================================================================

void ExecutionContext::initialize(
    const IncrementalEvidenceGraph& graph,
    const std::optional<InterventionOverlay>& overlay) {
    in_degrees.clear();
    execution_order.clear();
    cycles_isolated.clear();

    const size_t total_slots = graph.total_node_count();
    for (uint32_t i = 0; i < total_slots; ++i) {
        auto h_opt = graph.get_active_handle(i);
        if (!h_opt) continue;
        NodeHandle h = *h_opt;
        const auto* slot = graph.get_node(h);
        if (!slot || slot->is_tombstone) continue;

        uint32_t count = 0;
        uint32_t curr = slot->head_incoming_edge;
        while (curr != UINT32_MAX && curr < graph.edge_count()) {
            const auto* edge = graph.get_edge(curr);
            if (edge) {
                const auto* src = graph.get_node(edge->source);
                if (src && !src->is_tombstone) {
                    bool severed = false;
                    if (overlay.has_value() && h == overlay->intervened_node) {
                        if (overlay->severed_incoming_edges.count(curr) > 0) {
                            severed = true; // SCM do(A) discount (ADR-0023)
                        }
                    }
                    if (!severed) {
                        count++;
                    }
                }
                curr = edge->next_rev_edge_idx;
            } else {
                curr = UINT32_MAX;
            }
        }
        in_degrees[i].store(count, std::memory_order_relaxed);
    }
}

DeclarativeDAGEngine::DeclarativeDAGEngine(size_t worker_threads, size_t min_parallel_level_size)
    : worker_threads_(std::clamp(worker_threads, size_t{1}, MAX_WORKER_THREADS)),
      min_parallel_level_size_(min_parallel_level_size) {}

DAGExecutionResult DeclarativeDAGEngine::execute_graph(
    const IncrementalEvidenceGraph& graph,
    const std::vector<NodeHandle>& roots) {
    return execute_graph_internal(graph, roots, std::nullopt);
}

DAGExecutionResult DeclarativeDAGEngine::simulate_intervention(
    const IncrementalEvidenceGraph& graph,
    NodeHandle target_action,
    const std::string& intervened_state) {
    InterventionOverlay overlay;
    overlay.intervened_node = target_action;
    overlay.forced_state = intervened_state;

    // Collect all incoming edge indices to target_action for non-destructive severance
    const auto* target_slot = graph.get_node(target_action);
    if (target_slot) {
        uint32_t curr = target_slot->head_incoming_edge;
        while (curr != UINT32_MAX && curr < graph.edge_count()) {
            overlay.severed_incoming_edges.insert(curr);
            const auto* edge = graph.get_edge(curr);
            curr = edge ? edge->next_rev_edge_idx : UINT32_MAX;
        }
    }

    return execute_graph_internal(graph, {}, overlay);
}

DAGExecutionResult DeclarativeDAGEngine::execute_graph_internal(
    const IncrementalEvidenceGraph& graph,
    const std::vector<NodeHandle>& roots,
    const std::optional<InterventionOverlay>& overlay) {
    const auto start_time = std::chrono::steady_clock::now();

    ExecutionContext ctx;
    ctx.initialize(graph, overlay);

    std::vector<NodeHandle> current_level;

    if (!roots.empty()) {
        for (const auto& r : roots) {
            auto it = ctx.in_degrees.find(r.slot_index);
            if (it != ctx.in_degrees.end() && it->second.load(std::memory_order_relaxed) == 0) {
                current_level.push_back(r);
            }
        }
    } else {
        const size_t total_slots = graph.total_node_count();
        for (uint32_t i = 0; i < total_slots; ++i) {
            auto h_opt = graph.get_active_handle(i);
            if (!h_opt) continue;
            NodeHandle h = *h_opt;
            const auto* slot = graph.get_node(h);
            if (!slot || slot->is_tombstone) continue;

            auto it = ctx.in_degrees.find(i);
            if (it != ctx.in_degrees.end() && it->second.load(std::memory_order_relaxed) == 0) {
                current_level.push_back(h);
            }
        }
    }

    size_t max_parallel_workers_utilized = 0;

    // Parallel Level-Based Topological BFS (FIX-006, ADR-0014)
    while (!current_level.empty()) {
        const size_t level_size = current_level.size();
        // Avoid creating a short-lived thread set for narrow/deep attacker- or
        // input-controlled DAGs. The graph has a hard node ceiling and worker
        // count is independently clamped by the constructor.
        const size_t active_workers = level_size >= min_parallel_level_size_
            ? std::min(worker_threads_, level_size)
            : size_t{1};
        max_parallel_workers_utilized = std::max(max_parallel_workers_utilized, active_workers);

        for (const auto& h : current_level) {
            ctx.execution_order.push_back(h);
        }

        std::vector<NodeHandle> next_level;
        std::mutex next_level_mutex;

        auto process_node = [&](const NodeHandle& curr) {
            const auto* slot = graph.get_node(curr);
            if (!slot) return;

            uint32_t edge_idx = slot->head_outgoing_edge;
            while (edge_idx != UINT32_MAX && edge_idx < graph.edge_count()) {
                const auto* edge = graph.get_edge(edge_idx);
                if (edge) {
                    bool severed = false;
                    if (overlay.has_value() && edge->target == overlay->intervened_node) {
                        if (overlay->severed_incoming_edges.count(edge_idx) > 0) {
                            severed = true;
                        }
                    }

                    if (!severed) {
                        const auto* tgt = graph.get_node(edge->target);
                        if (tgt && !tgt->is_tombstone) {
                            auto it = ctx.in_degrees.find(edge->target.slot_index);
                            if (it != ctx.in_degrees.end()) {
                                uint32_t prev = it->second.fetch_sub(1, std::memory_order_acq_rel);
                                if (prev == 1) {
                                    std::lock_guard<std::mutex> lock(next_level_mutex);
                                    next_level.push_back(edge->target);
                                }
                            }
                        }
                    }
                    edge_idx = edge->next_edge_idx;
                } else {
                    edge_idx = UINT32_MAX;
                }
            }
        };

        if (active_workers > 1 && level_size > 1) {
            std::vector<std::thread> workers;
            workers.reserve(active_workers);
            const size_t chunk_size = (level_size + active_workers - 1) / active_workers;

            for (size_t w = 0; w < active_workers; ++w) {
                const size_t start_idx = w * chunk_size;
                if (start_idx >= level_size) break;
                const size_t end_idx = std::min(start_idx + chunk_size, level_size);

                workers.emplace_back([&, start_idx, end_idx]() {
                    for (size_t i = start_idx; i < end_idx; ++i) {
                        process_node(current_level[i]);
                    }
                });
            }

            for (auto& t : workers) {
                if (t.joinable()) {
                    t.join();
                }
            }
        } else {
            for (const auto& curr : current_level) {
                process_node(curr);
            }
        }

        current_level = std::move(next_level);
    }

    // Check P6.9-05: Strict Sibling Bound (max 16 conflicting hypotheses)
    bool saturated = false;
    graph.for_each_active_node([&](const EvidenceNodeSlot& slot) {
        if (saturated) return;
        size_t contradicts_count = 0;
        graph.for_each_outgoing_edge(slot.handle, [&](const EdgeEntry& e) {
            if (e.relation == EdgeRelation::CONTRADICTS) {
                contradicts_count++;
            }
        });
        graph.for_each_incoming_edge(slot.handle, [&](const EdgeEntry& e) {
            if (e.relation == EdgeRelation::CONTRADICTS) {
                contradicts_count++;
            }
        });
        if (contradicts_count > 16) {
            saturated = true;
        }
    });

    DAGExecutionResult result;
    if (saturated) {
        result.status = DAGStatus::SATURATED_SIBLINGS;
        const auto end_time = std::chrono::steady_clock::now();
        const auto count = std::chrono::duration_cast<std::chrono::nanoseconds>(end_time - start_time).count();
        result.duration_ns = static_cast<uint64_t>(std::max<int64_t>(0, count));
        return result;
    }

    size_t expected_nodes = 0;
    if (roots.empty()) {
        expected_nodes = graph.active_node_count();
    } else {
        std::unordered_set<uint32_t> reachable;
        std::queue<NodeHandle> rq;
        for (const auto& r : roots) {
            const auto* s = graph.get_node(r);
            if (s && !s->is_tombstone && reachable.insert(r.slot_index).second) {
                rq.push(r);
            }
        }
        while (!rq.empty()) {
            auto curr_h = rq.front();
            rq.pop();
            const auto* curr_slot = graph.get_node(curr_h);
            if (!curr_slot) continue;
            uint32_t edge_idx = curr_slot->head_outgoing_edge;
            while (edge_idx != UINT32_MAX && edge_idx < graph.edge_count()) {
                const auto* edge = graph.get_edge(edge_idx);
                if (edge) {
                    bool severed = false;
                    if (overlay.has_value() && edge->target == overlay->intervened_node) {
                        if (overlay->severed_incoming_edges.count(edge_idx) > 0) {
                            severed = true;
                        }
                    }
                    if (!severed) {
                        const auto* tgt = graph.get_node(edge->target);
                        if (tgt && !tgt->is_tombstone && reachable.insert(edge->target.slot_index).second) {
                            rq.push(edge->target);
                        }
                    }
                    edge_idx = edge->next_edge_idx;
                } else {
                    edge_idx = UINT32_MAX;
                }
            }
        }
        expected_nodes = reachable.size();
    }

    result.execution_order = std::move(ctx.execution_order);
    result.parallel_branches_executed = max_parallel_workers_utilized;

    if (result.execution_order.size() < expected_nodes) {
        result.status = DAGStatus::CYCLE_DETECTED;
        result.cycles_isolated = isolate_cycles(graph);
    } else {
        result.status = DAGStatus::SUCCESS;
    }

    const auto end_time = std::chrono::steady_clock::now();
    const auto count = std::chrono::duration_cast<std::chrono::nanoseconds>(end_time - start_time).count();
    result.duration_ns = static_cast<uint64_t>(std::max<int64_t>(0, count));

    return result;
}

std::vector<std::vector<NodeHandle>> DeclarativeDAGEngine::isolate_cycles(
    const IncrementalEvidenceGraph& graph) {
    const size_t total_slots = graph.total_node_count();
    std::vector<uint32_t> dfn(total_slots, 0);
    std::vector<uint32_t> low(total_slots, 0);
    std::vector<bool> in_stack(total_slots, false);
    std::vector<NodeHandle> scc_stack;
    std::vector<TarjanFrame> call_stack;
    std::vector<std::vector<NodeHandle>> cycles;
    uint32_t timer = 0;

    for (uint32_t i = 0; i < total_slots; ++i) {
        auto h_opt = graph.get_active_handle(i);
        if (!h_opt) continue;
        NodeHandle h = *h_opt;
        const auto* root_slot = graph.get_node(h);
        if (!root_slot || root_slot->is_tombstone || dfn[i] != 0) continue;

        call_stack.push_back(TarjanFrame{
            h,
            root_slot->head_outgoing_edge,
            UINT32_MAX,
            {},
            TarjanStep::START_NODE
        });

            while (!call_stack.empty()) {
                auto& top = call_stack.back();
                const uint32_t u = top.node.slot_index;

                if (top.step == TarjanStep::START_NODE) {
                    dfn[u] = low[u] = ++timer;
                    scc_stack.push_back(top.node);
                    in_stack[u] = true;
                    top.step = TarjanStep::PROCESS_EDGE;
                } else if (top.step == TarjanStep::CHILD_COMPLETED) {
                    const uint32_t child_u = top.child_node.slot_index;
                    low[u] = std::min(low[u], low[child_u]);
                    top.current_edge_idx = top.child_edge_idx;
                    top.step = TarjanStep::PROCESS_EDGE;
                }

                if (top.step == TarjanStep::PROCESS_EDGE) {
                    if (top.current_edge_idx == UINT32_MAX) {
                        // Check if u is root of an SCC
                        if (low[u] == dfn[u]) {
                            std::vector<NodeHandle> scc;
                            while (!scc_stack.empty()) {
                                auto v = scc_stack.back();
                                scc_stack.pop_back();
                                in_stack[v.slot_index] = false;
                                scc.push_back(v);
                                if (v == top.node) break;
                            }
                            if (scc.size() > 1) {
                                cycles.push_back(std::move(scc));
                            } else if (scc.size() == 1) {
                                // Self-loop check (FM-07-01)
                                const auto* slot_u = graph.get_node(top.node);
                                if (slot_u) {
                                    uint32_t p = slot_u->head_outgoing_edge;
                                    while (p != UINT32_MAX && p < graph.edge_count()) {
                                        const auto* pe = graph.get_edge(p);
                                        if (pe && pe->target == top.node) {
                                            cycles.push_back(std::move(scc));
                                            break;
                                        }
                                        p = pe ? pe->next_edge_idx : UINT32_MAX;
                                    }
                                }
                            }
                        }
                        call_stack.pop_back();
                        continue;
                    }

                    const auto* e = graph.get_edge(top.current_edge_idx);
                    if (!e) {
                        top.current_edge_idx = UINT32_MAX;
                        continue;
                    }

                    const uint32_t next_edge = e->next_edge_idx;
                    const NodeHandle target = e->target;
                    const auto* target_slot = graph.get_node(target);

                    if (!target_slot || target_slot->is_tombstone) {
                        top.current_edge_idx = next_edge;
                        continue;
                    }

                    // Self loop check
                    if (target == top.node) {
                        low[u] = std::min(low[u], dfn[u]);
                        top.current_edge_idx = next_edge;
                        continue;
                    }

                    const uint32_t v = target.slot_index;
                    if (dfn[v] == 0) {
                        top.child_node = target;
                        top.child_edge_idx = next_edge;
                        top.step = TarjanStep::CHILD_COMPLETED;

                        call_stack.push_back(TarjanFrame{
                            target,
                            target_slot->head_outgoing_edge,
                            UINT32_MAX,
                            {},
                            TarjanStep::START_NODE
                        });
                        continue;
                    } else if (in_stack[v]) {
                        low[u] = std::min(low[u], dfn[v]);
                        top.current_edge_idx = next_edge;
                    } else {
                        top.current_edge_idx = next_edge;
                    }
                }
            }
        }

        return cycles;
    }
} // namespace kargus::assess

