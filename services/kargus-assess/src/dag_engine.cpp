#include "kargus/assess/dag_engine.hpp"
#include "blake3.h"
#include <unordered_set>
#include <algorithm>
#include <charconv>
#include <ctime>
#include <cstring>
#include <thread>
#include <mutex>
#include <new>
#include <limits>
#include <bit>
#include <cmath>
#include <stdexcept>

namespace kargus::assess {

namespace {
NodeId canonical_process_key(const std::string& host_boot_uuid,
                             const std::string& cgroup_uuid,
                             uint64_t birth_time_ns, uint32_t host_pid,
                             uint64_t mnt_ns_id) {
    NodeId key;
    constexpr std::size_t overhead = 8 + 4 + 3 * 20;
    if (host_boot_uuid.size() > key.max_size() - overhead ||
        cgroup_uuid.size() > key.max_size() - overhead - host_boot_uuid.size())
        throw std::length_error("process identity key exceeds string capacity");
    key.reserve(overhead + host_boot_uuid.size() + cgroup_uuid.size());
    key.append("proc:v1:").append(host_boot_uuid).push_back(':');
    key.append(cgroup_uuid);
    std::array<char, 20> digits{};
    for (const auto value : {birth_time_ns, static_cast<uint64_t>(host_pid), mnt_ns_id}) {
        key.push_back(':');
        const auto converted = std::to_chars(digits.data(), digits.data() + digits.size(), value);
        key.append(digits.data(), static_cast<std::size_t>(converted.ptr - digits.data()));
    }
    return key;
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
        if (length != 0) std::memcpy(bytes.data() + offset, data, length);
        offset += length;
        return true;
    };
    const auto append_u64 = [&](uint64_t value) {
        if (sizeof(value) > bytes.size() - offset) return false;
        for (std::size_t i = 0; i < sizeof(value); ++i)
            bytes[offset + i] = static_cast<uint8_t>(value >> (i * 8));
        offset += sizeof(value);
        return true;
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
    if (conn.is_zero_endpoint || conn.is_truncated) return {};
    if (!conn.unix_path.empty()) return "endpoint:unix:" + conn.unix_path;
    if (conn.remote_ip.empty() || conn.remote_ip == "0.0.0.0" || conn.remote_ip == "::" ||
        conn.remote_port == 0 || conn.remote_port > 65535) return {};
    return "endpoint:net:" + conn.remote_ip + ":" + std::to_string(conn.remote_port);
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

void account_add(uint64_t& total, uint64_t value, bool& overflow) noexcept {
    if (value > std::numeric_limits<uint64_t>::max() - total) {
        total = std::numeric_limits<uint64_t>::max();
        overflow = true;
        return;
    }
    total += value;
}

uint64_t account_product(uint64_t count, uint64_t width, bool& overflow) noexcept {
    if (width != 0 && count > std::numeric_limits<uint64_t>::max() / width) {
        overflow = true;
        return std::numeric_limits<uint64_t>::max();
    }
    return count * width;
}

void account_string(StorageCategoryAccounting& category, const std::string& value,
                    bool& overflow) noexcept {
    account_add(category.string_payload_bytes, static_cast<uint64_t>(value.size()), overflow);
    const auto capacity = static_cast<uint64_t>(value.capacity());
    account_add(category.string_reported_capacity_bytes, capacity, overflow);
    account_add(category.string_reported_capacity_bytes, 1, overflow);
}

template <typename T>
void account_vector(StorageCategoryAccounting& category, const std::vector<T>& value,
                    bool& overflow) noexcept {
    account_add(category.vector_size_bytes,
        account_product(static_cast<uint64_t>(value.size()), sizeof(T), overflow), overflow);
    account_add(category.vector_reported_capacity_bytes,
        account_product(static_cast<uint64_t>(value.capacity()), sizeof(T), overflow), overflow);
}

template <typename Map>
void account_map(StorageCategoryAccounting& category, const Map& value,
                 StorageAccounting& total) noexcept {
    const auto entries = static_cast<uint64_t>(value.size());
    const auto buckets = static_cast<uint64_t>(value.bucket_count());
    account_add(category.map_entries, entries, total.overflow);
    account_add(category.map_bucket_count, buckets, total.overflow);
    account_add(category.map_value_object_bytes,
        account_product(entries, sizeof(typename Map::value_type), total.overflow), total.overflow);
    account_add(total.estimated_bucket_pointer_bytes,
        account_product(buckets, sizeof(void*), total.overflow), total.overflow);
    account_add(total.estimated_map_link_bytes,
        account_product(entries, sizeof(void*), total.overflow), total.overflow);
}

void account_node_strings(StorageCategoryAccounting& category, const DagNode& node,
                          bool& overflow) noexcept {
    account_string(category, node.id, overflow);
    account_string(category, node.label, overflow);
    account_string(category, node.binary_path, overflow);
    account_string(category, node.parent_node_id, overflow);
    account_string(category, node.host_boot_uuid, overflow);
    account_string(category, node.cgroup_uuid, overflow);
}

void account_socket_strings(StorageCategoryAccounting& category,
                            const ParsedSocketConnect& event, bool& overflow) noexcept {
    account_string(category, event.event_id, overflow);
    account_string(category, event.host_boot_uuid, overflow);
    account_string(category, event.cgroup_uuid, overflow);
    account_string(category, event.comm, overflow);
    account_string(category, event.remote_ip, overflow);
    account_string(category, event.unix_path, overflow);
}

void account_file_strings(StorageCategoryAccounting& category,
                          const ParsedFileOpen& event, bool& overflow) noexcept {
    account_string(category, event.event_id, overflow);
    account_string(category, event.host_boot_uuid, overflow);
    account_string(category, event.cgroup_uuid, overflow);
    account_string(category, event.comm, overflow);
    account_string(category, event.file_path, overflow);
}

void account_lifecycle_strings(StorageCategoryAccounting& category,
                               const ParsedLifecycle& event, bool& overflow) noexcept {
    account_string(category, event.event_id, overflow);
    account_string(category, event.host_boot_uuid, overflow);
    account_string(category, event.cgroup_uuid, overflow);
    account_string(category, event.comm, overflow);
    account_string(category, event.child_host_boot_uuid, overflow);
    account_string(category, event.child_cgroup_uuid, overflow);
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

bool CausalDagEngine::has_node_capacity_for(const ParsedMmap& mmap) const {
    return has_capacity_for_entities(observation_process_key(mmap), {});
}

bool CausalDagEngine::has_node_capacity_for(const ParsedLifecycle& lifecycle) const {
    return has_capacity_for_entities(observation_process_key(lifecycle), lifecycle_child_key(lifecycle));
}

bool CausalDagEngine::has_observation_projection(const ParsedSocketConnect& connect) const {
    return socket_endpoint_key(connect).empty() ? has_node(observation_process_key(connect))
                                                : !socket_observation_target(connect).empty();
}

bool CausalDagEngine::has_observation_projection(const ParsedFileOpen& file) const {
    return !file_observation_target(file).empty();
}

NodeId CausalDagEngine::socket_observation_target(const ParsedSocketConnect& connect) const {
    const auto process = observation_process_key(connect);
    auto resource = socket_endpoint_key(connect);
    if (resource.empty() || !has_node(process) || !has_node(resource)) return {};
    for (const auto& edge : edges_)
        if (edge.source == process && edge.target == resource && edge.edge_type == EdgeType::SocketObservation)
            return resource;
    return {};
}

NodeId CausalDagEngine::file_observation_target(const ParsedFileOpen& file) const {
    const auto process = observation_process_key(file);
    auto resource = file_resource_key(file);
    if (!has_node(process) || !has_node(resource)) return {};
    for (const auto& edge : edges_)
        if (edge.source == process && edge.target == resource && edge.edge_type == EdgeType::FileObservation)
            return resource;
    return {};
}

bool CausalDagEngine::add_node(const DagNode& node) {
    if (pending_projection_) return false;
    if (std::string_view(node.id).starts_with(EXEC_REVISION_ID_PREFIX)) return false;
    if (node.id.empty() || node.id.size() > MAX_EXEC_BINARY_PATH_BYTES ||
        node.label.size() > MAX_EXEC_LABEL_BYTES ||
        node.binary_path.size() > MAX_EXEC_BINARY_PATH_BYTES ||
        node.parent_node_id.size() > MAX_EXEC_PARENT_ID_BYTES) {
        last_observation_failure_ = ObservationAdmissionFailure::ResourceLimit;
        return false;
    }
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
            last_observation_failure_ = ObservationAdmissionFailure::ResourceLimit;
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

    if (add_parent_edge && edges_.size() >= MAX_EDGE_CAPACITY)
        return ExecProjectionStatus::kResourceLimit;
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

StorageAccounting CausalDagEngine::storage_accounting() const noexcept {
    StorageAccounting result{};
    result.fixed_engine_bytes = static_cast<uint64_t>(sizeof(*this));
    result.fixed_metadata_scratch_bytes =
        static_cast<uint64_t>(sizeof(projection_digest_hasher_) + sizeof(projection_digest_bytes_));

    const auto add_key = [&](StorageCategoryAccounting& category, const NodeId& key) {
        account_string(category, key, result.overflow);
    };
    const auto add_node_map = [&](const auto& nodes, StorageCategoryAccounting& category) {
        account_map(category, nodes, result);
        for (const auto& [key, node] : nodes) {
            add_key(category, key);
            account_node_strings(category, node, result.overflow);
        }
    };
    const auto add_id_vector_map = [&](const auto& values, StorageCategoryAccounting& category) {
        account_map(category, values, result);
        for (const auto& [key, ids] : values) {
            add_key(category, key);
            account_vector(category, ids, result.overflow);
            for (const auto& id : ids) account_string(category, id, result.overflow);
        }
    };

    account_map(result.process_state, current_exec_by_process_, result);
    account_add(result.process_state.item_count,
        static_cast<uint64_t>(current_exec_by_process_.size()), result.overflow);
    for (const auto& [key, state] : current_exec_by_process_) {
        add_key(result.process_state, key);
        account_string(result.process_state, state.immutable_revision_id, result.overflow);
    }
    add_id_vector_map(process_revision_ids_, result.process_state);
    account_add(result.process_state.item_count,
        static_cast<uint64_t>(process_revision_ids_.size()), result.overflow);

    add_node_map(nodes_, result.nodes);
    result.nodes.item_count = static_cast<uint64_t>(nodes_.size());

    account_vector(result.edges, edges_, result.overflow);
    result.edges.item_count = static_cast<uint64_t>(edges_.size());
    for (const auto& edge : edges_) {
        account_string(result.edges, edge.source, result.overflow);
        account_string(result.edges, edge.target, result.overflow);
    }

    add_id_vector_map(adj_, result.adjacency);
    add_id_vector_map(rev_adj_, result.adjacency);
    account_map(result.adjacency, in_degree_, result);
    result.adjacency.item_count = result.adjacency.map_entries;
    for (const auto& [key, unused] : in_degree_) {
        (void)unused;
        add_key(result.adjacency, key);
    }

    const auto account_history_map = [&](const auto& values, const auto& account_event) {
        account_map(result.legacy_history, values, result);
        for (const auto& [key, events] : values) {
            add_key(result.legacy_history, key);
            account_vector(result.legacy_history, events, result.overflow);
            account_add(result.legacy_history.item_count,
                static_cast<uint64_t>(events.size()), result.overflow);
            for (const auto& event : events)
                account_event(result.legacy_history, event, result.overflow);
        }
    };
    account_history_map(socket_connects_, account_socket_strings);
    account_history_map(file_opens_, account_file_strings);
    account_history_map(lifecycles_, account_lifecycle_strings);
    account_history_map(mmaps_, [](auto& category, const ParsedMmap& event, bool& overflow) {
        for (const auto* value : {&event.event_id, &event.host_boot_uuid, &event.cgroup_uuid, &event.comm, &event.backing_path})
            account_string(category, *value, overflow);
    });

    if (pending_projection_) {
        const auto& pending = *pending_projection_;
        result.pending.item_count = 1;
        account_string(result.pending, pending.entity_id, result.overflow);
        account_node_strings(result.pending, pending.replacement_node, result.overflow);
        account_string(result.pending, pending.updated_label, result.overflow);
        account_string(result.pending, pending.updated_binary_path, result.overflow);
        account_string(result.pending, pending.updated_parent_node_id, result.overflow);
        account_string(result.pending, pending.current_state.immutable_revision_id, result.overflow);
        account_string(result.pending, pending.edge.source, result.overflow);
        account_string(result.pending, pending.edge.target, result.overflow);
        account_string(result.pending, pending.adjacency_target, result.overflow);
        account_string(result.pending, pending.reverse_adjacency_source, result.overflow);
        account_string(result.pending, pending.lifecycle_node_id, result.overflow);
        account_string(result.pending, pending.lifecycle_parent_node_id, result.overflow);
        for (const auto& key : pending.revision_append_keys)
            account_string(result.pending, key, result.overflow);
        for (const auto& id : pending.revision_append_ids)
            account_string(result.pending, id, result.overflow);

        add_node_map(pending.nodes, result.pending);
        account_map(result.pending, pending.current, result);
        for (const auto& [key, state] : pending.current) {
            add_key(result.pending, key);
            account_string(result.pending, state.immutable_revision_id, result.overflow);
        }
        add_id_vector_map(pending.revisions, result.pending);
        add_id_vector_map(pending.adj, result.pending);
        add_id_vector_map(pending.rev_adj, result.pending);
        account_map(result.pending, pending.in_degree, result);
        for (const auto& [key, unused] : pending.in_degree) {
            (void)unused;
            add_key(result.pending, key);
        }
    }
    return result;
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
            lifecycles_.find(id) != lifecycles_.end() || mmaps_.find(id) != mmaps_.end())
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
        if (!is_dependency_edge(edge.edge_type))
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
            is_dependency_edge(edge.edge_type) &&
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
    const std::string parent_to_recheck = entity->second.parent_node_id;
    current_exec_by_process_.erase(entity_id);
    process_revision_ids_.erase(entity_id);
    socket_connects_.erase(entity_id);
    file_opens_.erase(entity_id);
    lifecycles_.erase(entity_id);
    if (const auto history = mmaps_.find(entity_id); history != mmaps_.end()) {
        mmap_count_ -= history->second.size();
        mmaps_.erase(history);
    }
    adj_.erase(entity_id);
    rev_adj_.erase(entity_id);
    in_degree_.erase(entity_id);
    nodes_.erase(entity);
    projected_history_incomplete_ = true;

    if (!parent_to_recheck.empty()) {
        (void)retire_archived_exit_by_id(parent_to_recheck, canonical_history_guard, guard_context);
    }
    return ProjectionRetirementStatus::kRetired;
}

ProjectionRetirementStatus CausalDagEngine::retire_archived_exit_by_id(
    const NodeId& entity_id,
    CanonicalHistoryGuard canonical_history_guard,
    void* guard_context) {
    if (pending_projection_) return ProjectionRetirementStatus::kBusy;
    const auto it = nodes_.find(entity_id);
    if (it == nodes_.end()) return ProjectionRetirementStatus::kInvalidCausality;
    if (it->second.exit_time_ns == 0) return ProjectionRetirementStatus::kPinnedOrDependent;

    const ProcessIdentity identity{
        it->second.host_boot_uuid,
        it->second.cgroup_uuid,
        it->second.birth_boottime_ns,
        it->second.host_pid,
        it->second.mnt_ns_id
    };
    return retire_archived_exit(identity, it->second.exit_time_ns, canonical_history_guard, guard_context);
}

ExecProjectionStatus CausalDagEngine::prepare_observation_plan(
    ObservationProjectionPlan&& plan, ExecProjectionReservation& reservation) {
    reservation = {};
    if (pending_projection_) return ExecProjectionStatus::kResourceLimit;
    if (plan.node_count == 0 || plan.node_count > plan.nodes.size())
        return ExecProjectionStatus::kInvalidCausality;
    if (next_projection_token_ == 0) return ExecProjectionStatus::kResourceLimit;

    std::size_t new_nodes = 0;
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

    if (add_edge && edges_.size() >= MAX_EDGE_CAPACITY)
        return ExecProjectionStatus::kResourceLimit;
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
            plan.edge = DagEdge{process.id, endpoint, 1.0, EdgeType::SocketObservation};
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
        plan.edge = DagEdge{process.id, resource.id, 1.0, EdgeType::FileObservation};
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
    if (from == to || edges_.size() >= MAX_EDGE_CAPACITY) return false; // Self-cycles rejected (P4.2)
    // Observed resource identities cannot be relabeled as declared application
    // services, including through callers bypassing add_service_dependency().
    if (edge_type == EdgeType::ServiceDependence &&
        (from.starts_with("file:") || from.starts_with("endpoint:") ||
         to.starts_with("file:") || to.starts_with("endpoint:"))) return false;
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

namespace {

template <typename StringType, typename OutSpan, typename MapType, typename AdjMapType, typename InDegMapType>
bool query_topological_sort_impl(
    const MapType& nodes,
    const AdjMapType& adj,
    const InDegMapType& in_degree,
    OutSpan out_order,
    size_t& out_count,
    std::span<StringType> queue_scratch,
    std::span<std::pair<StringType, size_t>> in_degree_scratch,
    size_t* out_needed) {
    const size_t total_nodes = nodes.size();
    if (out_needed) {
        *out_needed = total_nodes;
    }
    if (total_nodes == 0) {
        out_count = 0;
        return true;
    }
    if (out_order.size() < total_nodes ||
        queue_scratch.size() < total_nodes ||
        in_degree_scratch.size() < total_nodes) {
        out_count = 0;
        return false; // Insufficient buffer capacity
    }

    // Step 1: Copy in-degree mappings into caller scratch buffer
    size_t in_deg_count = 0;
    for (const auto& [id, deg] : in_degree) {
        if constexpr (std::is_same_v<StringType, std::string_view>) {
            in_degree_scratch[in_deg_count++] = {std::string_view{id}, deg};
        } else {
            in_degree_scratch[in_deg_count].first = id;
            in_degree_scratch[in_deg_count].second = deg;
            ++in_deg_count;
        }
    }
    // Sort scratch array in-place by NodeId/string_view for O(log N) lookup without heap allocation
    std::sort(in_degree_scratch.begin(), in_degree_scratch.begin() + in_deg_count,
              [](const std::pair<StringType, size_t>& a, const std::pair<StringType, size_t>& b) noexcept {
                  return a.first < b.first;
              });

    // Step 2: Push zero in-degree nodes into queue_scratch
    size_t q_head = 0;
    size_t q_tail = 0;
    for (size_t i = 0; i < in_deg_count; ++i) {
        if (in_degree_scratch[i].second == 0) {
            queue_scratch[q_tail++] = in_degree_scratch[i].first;
        }
    }

    // Step 3: Kahn's BFS loop
    out_count = 0;
    while (q_head < q_tail) {
        const auto& curr = queue_scratch[q_head++];
        out_order[out_count++] = curr;

        const auto it = adj.find(curr);
        if (it != adj.end()) {
            for (const auto& neighbor : it->second) {
                // Binary search lookup in in_degree_scratch
                auto entry_it = std::lower_bound(
                    in_degree_scratch.begin(),
                    in_degree_scratch.begin() + in_deg_count,
                    neighbor,
                    [](const std::pair<StringType, size_t>& item, const auto& val) noexcept {
                        return item.first < val;
                    });
                if (entry_it != in_degree_scratch.begin() + in_deg_count &&
                    entry_it->first == neighbor) {
                    if (--entry_it->second == 0) {
                        queue_scratch[q_tail++] = entry_it->first;
                    }
                }
            }
        }
    }

    if (out_count != total_nodes) {
        out_count = 0;
        return false; // Cycle detected
    }
    return true;
}

template <typename StringType, typename OutSpan, typename MapType, typename AdjMapType>
bool query_consequence_containment_impl(
    const MapType& nodes,
    const AdjMapType& adj,
    std::string_view target_node,
    OutSpan out_blast_radius,
    size_t& out_count,
    std::span<StringType> queue_scratch,
    std::span<std::pair<StringType, size_t>> in_degree_scratch,
    std::span<StringType> visited_scratch,
    size_t* out_needed) {
    if (nodes.find(target_node) == nodes.end()) {
        out_count = 0;
        if (out_needed) *out_needed = 0;
        return true;
    }
    const size_t total_nodes = nodes.size();
    if (queue_scratch.size() < total_nodes ||
        in_degree_scratch.size() < total_nodes ||
        visited_scratch.size() < total_nodes) {
        out_count = 0;
        return false; // Insufficient scratch arena
    }

    // Initialize visited tracker in in_degree_scratch: (node_id, 0 = unvisited)
    size_t node_idx = 0;
    for (const auto& [id, _] : nodes) {
        if constexpr (std::is_same_v<StringType, std::string_view>) {
            in_degree_scratch[node_idx++] = {std::string_view{id}, 0};
        } else {
            in_degree_scratch[node_idx].first = id;
            in_degree_scratch[node_idx].second = 0;
            ++node_idx;
        }
    }
    std::sort(in_degree_scratch.begin(), in_degree_scratch.begin() + node_idx,
              [](const std::pair<StringType, size_t>& a, const std::pair<StringType, size_t>& b) noexcept {
                  return a.first < b.first;
              });

    auto mark_visited = [&](auto&& id) noexcept -> bool {
        auto entry_it = std::lower_bound(
            in_degree_scratch.begin(),
            in_degree_scratch.begin() + node_idx,
            id,
            [](const std::pair<StringType, size_t>& item, const auto& val) noexcept {
                return item.first < val;
            });
        if (entry_it != in_degree_scratch.begin() + node_idx && entry_it->first == id) {
            if (entry_it->second == 0) {
                entry_it->second = 1;
                return true; // Newly visited
            }
            return false; // Already visited
        }
        return false;
    };

    size_t q_head = 0;
    size_t q_tail = 0;
    size_t total_reachable = 0;

    mark_visited(target_node);
    if constexpr (std::is_same_v<StringType, std::string_view>) {
        queue_scratch[q_tail++] = target_node;
        visited_scratch[total_reachable++] = target_node;
    } else {
        queue_scratch[q_tail++] = std::string(target_node);
        visited_scratch[total_reachable++] = std::string(target_node);
    }

    while (q_head < q_tail) {
        const auto& curr = queue_scratch[q_head++];
        const auto it = adj.find(curr);
        if (it != adj.end()) {
            for (const auto& neighbor : it->second) {
                if (mark_visited(neighbor)) {
                    if constexpr (std::is_same_v<StringType, std::string_view>) {
                        visited_scratch[total_reachable++] = std::string_view{neighbor};
                        queue_scratch[q_tail++] = std::string_view{neighbor};
                    } else {
                        visited_scratch[total_reachable++] = neighbor;
                        queue_scratch[q_tail++] = neighbor;
                    }
                }
            }
        }
    }

    if (out_needed) {
        *out_needed = total_reachable;
    }
    if (out_blast_radius.size() < total_reachable) {
        out_count = out_blast_radius.size();
        for (size_t i = 0; i < out_count; ++i) {
            out_blast_radius[i] = visited_scratch[i];
        }
        return false; // Explicit insufficient-space refusal
    }

    for (size_t i = 0; i < total_reachable; ++i) {
        out_blast_radius[i] = visited_scratch[i];
    }
    out_count = total_reachable;
    return true;
}

} // namespace

bool CausalDagEngine::query_topological_sort(
    std::span<std::string_view> out_order,
    size_t& out_count,
    const TraversalScratchArena& scratch,
    size_t* out_needed) const {
    if (!scratch.queue_scratch.empty() || !scratch.in_degree_scratch.empty() || nodes_.empty()) {
        return query_topological_sort_impl<std::string_view>(
            nodes_, adj_, in_degree_, out_order, out_count,
            scratch.queue_scratch, scratch.in_degree_scratch, out_needed);
    }
    return query_topological_sort_impl<NodeId>(
        nodes_, adj_, in_degree_, out_order, out_count,
        scratch.node_queue_scratch, scratch.node_in_degree_scratch, out_needed);
}

bool CausalDagEngine::query_topological_sort(
    std::span<NodeId> out_order,
    size_t& out_count,
    const TraversalScratchArena& scratch,
    size_t* out_needed) const {
    if (!scratch.queue_scratch.empty() || !scratch.in_degree_scratch.empty() || nodes_.empty()) {
        return query_topological_sort_impl<std::string_view>(
            nodes_, adj_, in_degree_, out_order, out_count,
            scratch.queue_scratch, scratch.in_degree_scratch, out_needed);
    }
    return query_topological_sort_impl<NodeId>(
        nodes_, adj_, in_degree_, out_order, out_count,
        scratch.node_queue_scratch, scratch.node_in_degree_scratch, out_needed);
}

bool CausalDagEngine::query_topological_sort(
    std::span<NodeId> out_order,
    size_t& out_count,
    size_t* out_needed) const {
    const size_t total_nodes = nodes_.size();
    if (out_needed) {
        *out_needed = total_nodes;
    }
    if (total_nodes == 0) {
        out_count = 0;
        return true;
    }
    if (out_order.size() < total_nodes) {
        out_count = 0;
        return false;
    }
    std::vector<std::string_view> queue_buf(total_nodes);
    std::vector<std::pair<std::string_view, size_t>> in_deg_buf(total_nodes);
    TraversalScratchArena scratch(queue_buf, in_deg_buf);
    return query_topological_sort(out_order, out_count, scratch, out_needed);
}

bool CausalDagEngine::query_topological_sort(
    std::span<std::string_view> out_order,
    size_t& out_count,
    size_t* out_needed) const {
    const size_t total_nodes = nodes_.size();
    if (out_needed) {
        *out_needed = total_nodes;
    }
    if (total_nodes == 0) {
        out_count = 0;
        return true;
    }
    if (out_order.size() < total_nodes) {
        out_count = 0;
        return false;
    }
    std::vector<std::string_view> queue_buf(total_nodes);
    std::vector<std::pair<std::string_view, size_t>> in_deg_buf(total_nodes);
    TraversalScratchArena scratch(queue_buf, in_deg_buf);
    return query_topological_sort(out_order, out_count, scratch, out_needed);
}

std::vector<NodeId> CausalDagEngine::topological_sort() const {
    if (nodes_.empty()) return {};
    std::vector<NodeId> result(nodes_.size());
    size_t out_count = 0;
    if (!query_topological_sort(std::span<NodeId>{result}, out_count)) {
        return {};
    }
    result.resize(out_count);
    return result;
}

bool CausalDagEngine::query_consequence_containment(
    std::string_view target_node,
    std::span<std::string_view> out_blast_radius,
    size_t& out_count,
    const TraversalScratchArena& scratch,
    size_t* out_needed) const {
    if (!scratch.queue_scratch.empty() || !scratch.in_degree_scratch.empty() || nodes_.empty()) {
        return query_consequence_containment_impl<std::string_view>(
            nodes_, adj_, target_node, out_blast_radius, out_count,
            scratch.queue_scratch, scratch.in_degree_scratch, scratch.visited_scratch, out_needed);
    }
    return query_consequence_containment_impl<NodeId>(
        nodes_, adj_, target_node, out_blast_radius, out_count,
        scratch.node_queue_scratch, scratch.node_in_degree_scratch, scratch.node_visited_scratch, out_needed);
}

bool CausalDagEngine::query_consequence_containment(
    std::string_view target_node,
    std::span<NodeId> out_blast_radius,
    size_t& out_count,
    const TraversalScratchArena& scratch,
    size_t* out_needed) const {
    if (!scratch.queue_scratch.empty() || !scratch.in_degree_scratch.empty() || nodes_.empty()) {
        return query_consequence_containment_impl<std::string_view>(
            nodes_, adj_, target_node, out_blast_radius, out_count,
            scratch.queue_scratch, scratch.in_degree_scratch, scratch.visited_scratch, out_needed);
    }
    return query_consequence_containment_impl<NodeId>(
        nodes_, adj_, target_node, out_blast_radius, out_count,
        scratch.node_queue_scratch, scratch.node_in_degree_scratch, scratch.node_visited_scratch, out_needed);
}

bool CausalDagEngine::query_consequence_containment(
    std::string_view target_node,
    std::span<NodeId> out_blast_radius,
    size_t& out_count,
    size_t* out_needed) const {
    if (nodes_.find(target_node) == nodes_.end()) {
        out_count = 0;
        if (out_needed) *out_needed = 0;
        return true;
    }
    const size_t total_nodes = nodes_.size();
    std::vector<std::string_view> queue_buf(total_nodes);
    std::vector<std::pair<std::string_view, size_t>> in_deg_buf(total_nodes);
    std::vector<std::string_view> visited_buf(total_nodes);
    TraversalScratchArena scratch(queue_buf, in_deg_buf, visited_buf);
    return query_consequence_containment(target_node, out_blast_radius, out_count, scratch, out_needed);
}

bool CausalDagEngine::query_consequence_containment(
    std::string_view target_node,
    std::span<std::string_view> out_blast_radius,
    size_t& out_count,
    size_t* out_needed) const {
    if (nodes_.find(target_node) == nodes_.end()) {
        out_count = 0;
        if (out_needed) *out_needed = 0;
        return true;
    }
    const size_t total_nodes = nodes_.size();
    std::vector<std::string_view> queue_buf(total_nodes);
    std::vector<std::pair<std::string_view, size_t>> in_deg_buf(total_nodes);
    std::vector<std::string_view> visited_buf(total_nodes);
    TraversalScratchArena scratch(queue_buf, in_deg_buf, visited_buf);
    return query_consequence_containment(target_node, out_blast_radius, out_count, scratch, out_needed);
}

std::vector<NodeId> CausalDagEngine::simulate_consequence_containment(const NodeId& target_node) const {
    size_t count = 0;
    size_t needed = 0;
    query_consequence_containment(target_node, std::span<NodeId>{}, count, &needed);
    if (needed == 0) return {};
    std::vector<NodeId> result(needed);
    query_consequence_containment(target_node, std::span<NodeId>{result}, count);
    result.resize(count);
    return result;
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
        if (const auto history = mmaps_.find(id); history != mmaps_.end()) {
            mmap_count_ -= history->second.size();
            mmaps_.erase(history);
        }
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

ExecProjectionStatus CausalDagEngine::resolve_pending_lineage(const NodeId& parent_id) {
    if (pending_projection_) return ExecProjectionStatus::kResourceLimit;
    const auto parent = nodes_.find(parent_id);
    if (parent == nodes_.end()) return ExecProjectionStatus::kInvalidCausality;
    try {
        struct Staged { DagEdge edge; NodeId outgoing; NodeId incoming; bool exists{}; };
        std::vector<Staged> staged;
        std::unordered_map<std::string_view, size_t> candidates;
        for (const auto& [id, child] : nodes_) {
            if (child.parent_node_id != parent_id) continue;
            if (id == parent_id || child.host_boot_uuid != parent->second.host_boot_uuid ||
                child.parent_pid != parent->second.host_pid ||
                parent->second.birth_boottime_ns > child.birth_boottime_ns ||
                (parent->second.exit_time_ns != 0 && parent->second.exit_time_ns < child.birth_boottime_ns))
                return ExecProjectionStatus::kInvalidCausality;
            candidates.emplace(id, staged.size());
            staged.push_back({DagEdge{parent_id,id,1.0,EdgeType::Lineage},id,parent_id,false});
        }
        if (staged.empty()) return ExecProjectionStatus::kDuplicate;
        for (const auto& edge : edges_) {
            const auto candidate = candidates.find(edge.target);
            if (candidate == candidates.end()) continue;
            if (edge.edge_type == EdgeType::Lineage && edge.source != parent_id)
                return ExecProjectionStatus::kConflict;
            if (edge.source == parent_id) {
                if (edge.edge_type != EdgeType::Lineage) return ExecProjectionStatus::kConflict;
                staged[candidate->second].exists = true;
            }
        }
        // One bounded reverse traversal detects every proposed cycle, avoiding
        // a separate graph search per pending child.
        std::unordered_set<std::string_view> ancestors;
        std::vector<std::string_view> queue;
        ancestors.reserve(nodes_.size());queue.reserve(nodes_.size());
        ancestors.emplace(parent_id);queue.push_back(parent_id);
        for (size_t at=0;at<queue.size();++at) {
            const auto incoming=rev_adj_.find(queue[at]);
            if(incoming==rev_adj_.end()) return ExecProjectionStatus::kInvalidCausality;
            for(const auto& source:incoming->second)
                if(ancestors.emplace(source).second) queue.push_back(source);
            if(queue.size()>MAX_NODE_CAPACITY) return ExecProjectionStatus::kResourceLimit;
        }
        size_t added=0;
        for(const auto& item:staged) {
            if(item.exists) continue;
            if(ancestors.contains(item.outgoing)) return ExecProjectionStatus::kInvalidCausality;
            ++added;
        }
        if(added>MAX_EDGE_CAPACITY || edges_.size()>MAX_EDGE_CAPACITY-added)
            return ExecProjectionStatus::kResourceLimit;
        auto outgoing=adj_.find(parent_id);
        if(outgoing==adj_.end()) return ExecProjectionStatus::kInvalidCausality;
        edges_.reserve(edges_.size()+added);outgoing->second.reserve(outgoing->second.size()+added);
        for(const auto& item:staged) if(!item.exists) {
            auto incoming=rev_adj_.find(item.outgoing);
            if(incoming==rev_adj_.end() || !in_degree_.contains(item.outgoing))
                return ExecProjectionStatus::kInvalidCausality;
            incoming->second.reserve(incoming->second.size()+1);
        }
        // All strings and vector slots are owned before publication. Preserve
        // conservative uncertainty: resolving lineage alone is not risk proof.
        for(auto& item:staged) if(!item.exists) {
            auto incoming=rev_adj_.find(item.outgoing);
            ++in_degree_.find(item.outgoing)->second;
            outgoing->second.push_back(std::move(item.outgoing));
            incoming->second.push_back(std::move(item.incoming));
            edges_.push_back(std::move(item.edge));
        }
        return added ? ExecProjectionStatus::kUpdated : ExecProjectionStatus::kDuplicate;
    } catch(const std::bad_alloc&) { return ExecProjectionStatus::kResourceLimit; }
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
        if (edge.source == client && edge.target == service && is_dependency_edge(edge.edge_type)) {
            return true;
        }
    }
    return false;
}

std::vector<NodeId> CausalDagEngine::get_service_dependencies(const NodeId& id) const {
    std::vector<NodeId> services;
    for (const auto& edge : edges_) {
        if (edge.source == id && is_dependency_edge(edge.edge_type)) {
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

    // Do NOT invent zero or incomplete endpoints as actual destinations.
    if (!required_endpoint.empty()) {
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

        // Preserve observed endpoint attribution separately from declared service causation.
        if (!has_observation_projection(conn) &&
            !add_edge(proc_id, endpoint_id, 1.0, EdgeType::SocketObservation)) {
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

bool CausalDagEngine::record_mmap(const ParsedMmap& mmap) {
    if (pending_projection_) return false;
    last_observation_failure_ = ObservationAdmissionFailure::InvalidCausality;
    const ProcessIdentity identity{mmap.host_boot_uuid, mmap.cgroup_uuid,
        mmap.birth_time_ns, mmap.host_pid, mmap.mnt_ns_id};
    const bool range_unavailable =
        (mmap.mmap_flags & ParsedMmap::KARGUS_MMAP_FLAG_RANGE_UNAVAILABLE) != 0;
    if (!valid_process_identity(identity) || mmap.syscall_type != 5 ||
        mmap.event_id.empty() || mmap.event_id.size() > MAX_EXEC_EVENT_ID_BYTES ||
        mmap.backing_path.size() > MAX_EXEC_BINARY_PATH_BYTES || mmap.comm.size() > 16 ||
        !mmap.kernel_sequence ||
        (range_unavailable ? (mmap.addr != 0 || mmap.len != 0)
                           : (!mmap.len || mmap.len > UINT64_MAX - mmap.addr)) ||
        mmap.birth_time_ns > mmap.event_time_ns || mmap.event_time_ns > mmap.observed_time_ns ||
        mmap.observed_time_ns > mmap.receive_time_ns || mmap.receive_time_ns > mmap.process_time_ns ||
        mmap.process_time_ns > mmap.validity_time_ns) return false;
    for (const auto& [key, history] : mmaps_) {
        (void)key;
        for (const auto& prior : history) if (prior.event_id == mmap.event_id) return false;
    }
    const auto process = observation_process_key(mmap);
    if (mmap_count_ >= MAX_MMAP_OBSERVATIONS || !has_node_capacity_for(mmap)) {
        last_observation_failure_ = ObservationAdmissionFailure::ResourceLimit;
        return false;
    }
    if (!has_node(process)) {
        DagNode node;
        node.id = process;
        node.label = mmap.comm.empty() ? "pid:" + std::to_string(mmap.host_pid) : mmap.comm;
        node.risk_state = StateRisk::Unassessed;
        node.traversal_uncertainty = true;
        node.birth_boottime_ns = mmap.birth_time_ns;
        node.host_pid = mmap.host_pid;
        node.uid = mmap.uid;
        node.host_boot_uuid = mmap.host_boot_uuid;
        node.cgroup_uuid = mmap.cgroup_uuid;
        node.mnt_ns_id = mmap.mnt_ns_id;
        if (!add_node(node)) {
            last_observation_failure_ = ObservationAdmissionFailure::ResourceLimit;
            return false;
        }
    }
    const auto& node = nodes_.find(process)->second;
    if (!same_process_identity(node, identity) || node.exit_time_ns != 0) return false;
    mmaps_[process].push_back(mmap);
    ++mmap_count_;
    last_observation_failure_ = ObservationAdmissionFailure::None;
    return true;
}

std::vector<ParsedMmap> CausalDagEngine::get_mmaps(const NodeId& id) const {
    const auto history = mmaps_.find(id);
    return history == mmaps_.end() ? std::vector<ParsedMmap>{} : history->second;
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

    // Preserve observed file attribution separately from declared service causation.
    if (!has_observation_projection(file) &&
        !add_edge(proc_id, file_id, 1.0, EdgeType::FileObservation)) {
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
        const auto existing_parent = get_lineage_parent(required_child);
        const auto child = nodes_.find(required_child);
        const auto parent = nodes_.find(proc_id);
        // A full-anchor child has one observed birth parent. Contradictory
        // signed forks must refuse before adding nodes, edges or history.
        if ((existing_parent && *existing_parent != proc_id) ||
            (child != nodes_.end() && !child->second.parent_node_id.empty() &&
             child->second.parent_node_id != proc_id) ||
            lifecycle.child_host_boot_uuid != lifecycle.host_boot_uuid ||
            lifecycle.child_birth_time_ns < lifecycle.birth_time_ns ||
            lifecycle.child_birth_time_ns > lifecycle.event_time_ns ||
            (parent != nodes_.end() && parent->second.exit_time_ns != 0 &&
             parent->second.exit_time_ns < lifecycle.event_time_ns) ||
            required_child == proc_id || is_ancestor(required_child, proc_id)) {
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
        auto& child = nodes_.at(child_id);
        auto parent_reference = proc_id;
        const auto children = get_lineage_children(proc_id);
        if (std::find(children.begin(), children.end(), child_id) == children.end() &&
            !add_edge(proc_id, child_id, 1.0, EdgeType::Lineage)) {
            last_observation_failure_ = ObservationAdmissionFailure::InvalidCausality;
            return false;
        }
        child.parent_node_id.swap(parent_reference);
        child.parent_pid = lifecycle.host_pid;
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


namespace {
constexpr std::array<uint8_t,8> kGraphCheckpointMagic{'K','A','R','G','G','0','0','1'};
constexpr uint64_t kGraphCheckpointBase=98; // 66-byte header and 32-byte digest.
struct GraphCheckpointWriter {
    CausalDagEngine::CheckpointWrite callback;void* context;blake3_hasher hasher{};
    GraphCheckpointWriter(CausalDagEngine::CheckpointWrite cb,void* ctx):callback(cb),context(ctx){blake3_hasher_init(&hasher);}
    bool raw(std::span<const uint8_t> bytes){
        try{if(!callback(context,bytes))return false;}catch(...){return false;}
        blake3_hasher_update(&hasher,bytes.data(),bytes.size());return true;
    }
    bool u8(uint8_t value){return raw(std::span(&value,1));}
    bool u64(uint64_t value){std::array<uint8_t,8> bytes{};for(size_t i=0;i<8;++i)bytes[i]=uint8_t(value>>(8*i));return raw(bytes);}
    bool string(const std::string& value){return u64(value.size()) && raw(std::span(reinterpret_cast<const uint8_t*>(value.data()),value.size()));}
    bool finish(){std::array<uint8_t,32> hash{};blake3_hasher_finalize(&hasher,hash.data(),hash.size());try{return callback(context,hash);}catch(...){return false;}}
};
struct GraphCheckpointReader {
    CausalDagEngine::CheckpointRead callback;void* context;uint64_t end,position{};blake3_hasher hasher{};
    GraphCheckpointReader(CausalDagEngine::CheckpointRead cb,void* ctx,uint64_t length):callback(cb),context(ctx),end(length-32){blake3_hasher_init(&hasher);}
    bool raw(std::span<uint8_t> bytes){
        if(position>end || bytes.size()>end-position)return false;
        try{if(!callback(context,bytes))return false;}catch(...){return false;}
        position+=bytes.size();blake3_hasher_update(&hasher,bytes.data(),bytes.size());return true;
    }
    bool u8(uint8_t& value){return raw(std::span(&value,1));}
    bool flag(bool& value){uint8_t encoded{};if(!u8(encoded)||encoded>1)return false;value=encoded!=0;return true;}
    bool u64(uint64_t& value){std::array<uint8_t,8> bytes{};if(!raw(bytes))return false;value=0;for(size_t i=0;i<8;++i)value|=uint64_t(bytes[i])<<(8*i);return true;}
    bool u32(uint32_t& value){uint64_t wide{};if(!u64(wide)||wide>UINT32_MAX)return false;value=static_cast<uint32_t>(wide);return true;}
    bool string(std::string& value){uint64_t length{};if(!u64(length)||position>end||length>end-position||length>std::numeric_limits<size_t>::max())return false;value.resize(static_cast<size_t>(length));return raw(std::span(reinterpret_cast<uint8_t*>(value.data()),value.size()));}
    bool finish(){
        if(position!=end)return false;
        std::array<uint8_t,32> expected{},actual{};
        try{if(!callback(context,expected))return false;}catch(...){return false;}
        blake3_hasher_finalize(&hasher,actual.data(),actual.size());return actual==expected;
    }
};
template<typename Map> auto graph_checkpoint_ordered(const Map& map){
    std::vector<const typename Map::value_type*> rows;rows.reserve(map.size());
    for(const auto& row:map)rows.push_back(&row);
    std::sort(rows.begin(),rows.end(),[](auto* a,auto* b){return a->first<b->first;});return rows;
}
bool graph_checkpoint_add(uint64_t& total,uint64_t value,uint64_t limit){
    if(total>limit||value>limit-total)return false;
    total+=value;
    return true;
}
} // namespace

CausalDagEngine::CheckpointStatus CausalDagEngine::checkpoint_bytes(uint64_t limit,uint64_t& bytes) const noexcept {
    bytes=0;
    if(pending_projection_)return CheckpointStatus::kBusy;
    if(!socket_connects_.empty()||!file_opens_.empty()||!lifecycles_.empty()||!mmaps_.empty()||mmap_count_!=0)return CheckpointStatus::kUnsupportedHistory;
    if(nodes_.size()>MAX_NODE_CAPACITY || edges_.size()>MAX_EDGE_CAPACITY || current_exec_by_process_.size()>nodes_.size() || process_revision_ids_.size()>nodes_.size() || !next_projection_token_)
        return CheckpointStatus::kInvalid;
    uint64_t total=kGraphCheckpointBase;
    if(total>limit)return CheckpointStatus::kResourceLimit;
    auto add=[&](uint64_t value){return graph_checkpoint_add(total,value,limit);};
    auto string=[&](const std::string& value){return add(8)&&add(value.size());};
    for(const auto& [key,node]:nodes_){
        if(key!=node.id || node.id.empty() || std::string_view(node.id).starts_with(EXEC_REVISION_ID_PREFIX))return CheckpointStatus::kInvalid;
        if(!add(51)||!string(node.id)||!string(node.label)||!string(node.binary_path)||!string(node.parent_node_id)||!string(node.host_boot_uuid)||!string(node.cgroup_uuid))return CheckpointStatus::kResourceLimit;
    }
    for(const auto& edge:edges_)
        if(!add(9)||!string(edge.source)||!string(edge.target))return CheckpointStatus::kResourceLimit;
    for(const auto& [key,state]:current_exec_by_process_)
        if(!add(40)||!string(key)||!string(state.immutable_revision_id))return CheckpointStatus::kResourceLimit;
    uint64_t references{};
    for(const auto& [key,ids]:process_revision_ids_){
        if(ids.empty()||ids.size()>nodes_.size()-references)return CheckpointStatus::kInvalid;
        references+=ids.size();
        if(!string(key)||!add(8))return CheckpointStatus::kResourceLimit;
        for(const auto& id:ids)if(!string(id))return CheckpointStatus::kResourceLimit;
    }
    bytes=total;return CheckpointStatus::kOk;
}

CausalDagEngine::CheckpointStatus CausalDagEngine::write_checkpoint(CheckpointWrite callback,void* context,uint64_t limit) const {
    if(!callback)return CheckpointStatus::kInvalid;
    uint64_t bytes{};const auto sized=checkpoint_bytes(limit,bytes);if(sized!=CheckpointStatus::kOk)return sized;
    try {
        const auto nodes=graph_checkpoint_ordered(nodes_);
        const auto current=graph_checkpoint_ordered(current_exec_by_process_);
        const auto revisions=graph_checkpoint_ordered(process_revision_ids_);
        GraphCheckpointWriter writer(callback,context);
        if(!writer.raw(kGraphCheckpointMagic)||!writer.u64(2)||!writer.u64(bytes)||!writer.u64(nodes.size())||!writer.u64(edges_.size())||!writer.u64(current.size())||!writer.u64(revisions.size())||!writer.u64(next_projection_token_)||!writer.u8(projected_history_incomplete_)||!writer.u8(static_cast<uint8_t>(last_observation_failure_)))return CheckpointStatus::kCorrupt;
        for(const auto* row:nodes){const auto& node=row->second;
            if(!writer.string(node.id)||!writer.string(node.label)||!writer.string(node.binary_path)||!writer.string(node.parent_node_id)||!writer.string(node.host_boot_uuid)||!writer.string(node.cgroup_uuid)||!writer.u64(node.birth_boottime_ns)||!writer.u64(node.exit_time_ns)||!writer.u64(node.host_pid)||!writer.u64(node.uid)||!writer.u64(node.parent_pid)||!writer.u64(node.mnt_ns_id)||!writer.u8(static_cast<uint8_t>(node.risk_state))||!writer.u8(node.is_critical_service)||!writer.u8(node.traversal_uncertainty))return CheckpointStatus::kCorrupt;
        }
        for(const auto& edge:edges_)
            if(!writer.string(edge.source)||!writer.string(edge.target)||!writer.u64(std::bit_cast<uint64_t>(edge.weight))||!writer.u8(static_cast<uint8_t>(edge.edge_type)))return CheckpointStatus::kCorrupt;
        for(const auto* row:current)
            if(!writer.string(row->first)||!writer.string(row->second.immutable_revision_id)||!writer.u64(row->second.revision_time_ns)||!writer.raw(row->second.source_metadata_digest))return CheckpointStatus::kCorrupt;
        for(const auto* row:revisions){
            if(!writer.string(row->first)||!writer.u64(row->second.size()))return CheckpointStatus::kCorrupt;
            for(const auto& id:row->second)if(!writer.string(id))return CheckpointStatus::kCorrupt;
        }
        return writer.finish()?CheckpointStatus::kOk:CheckpointStatus::kCorrupt;
    }catch(const std::bad_alloc&){return CheckpointStatus::kAllocationFailure;}
}

CausalDagEngine::CheckpointStatus CausalDagEngine::restore_checkpoint(CheckpointRead callback,void* context,uint64_t bytes,uint64_t now) {
    if(pending_projection_)return CheckpointStatus::kBusy;
    if(!callback||bytes<kGraphCheckpointBase||bytes>std::numeric_limits<size_t>::max()||!now||!nodes_.empty()||!edges_.empty()||!current_exec_by_process_.empty()||!process_revision_ids_.empty()||!adj_.empty()||!rev_adj_.empty()||!in_degree_.empty()||!socket_connects_.empty()||!file_opens_.empty()||!lifecycles_.empty()||!mmaps_.empty()||mmap_count_!=0||next_projection_token_!=1||projected_history_incomplete_||last_observation_failure_!=ObservationAdmissionFailure::None)return CheckpointStatus::kInvalid;
    auto fail=[&](CheckpointStatus status){clear();next_projection_token_=1;return status;};
    try {
        GraphCheckpointReader reader(callback,context,bytes);
        std::array<uint8_t,8> magic{};uint64_t version{},declared{},node_count{},edge_count{},current_count{},revision_count{},token{};uint8_t failure{};
        if(!reader.raw(magic)||!reader.u64(version)||!reader.u64(declared)||!reader.u64(node_count)||!reader.u64(edge_count)||!reader.u64(current_count)||!reader.u64(revision_count)||!reader.u64(token)||!reader.flag(projected_history_incomplete_)||!reader.u8(failure))return fail(CheckpointStatus::kCorrupt);
        if(magic!=kGraphCheckpointMagic||(version!=1&&version!=2)||declared!=bytes||node_count>MAX_NODE_CAPACITY||current_count>node_count||revision_count>node_count||(version==2&&edge_count>MAX_EDGE_CAPACITY)||edge_count>(bytes-kGraphCheckpointBase)/25||node_count>(bytes-kGraphCheckpointBase)/99||!token||failure>static_cast<uint8_t>(ObservationAdmissionFailure::InvalidCausality))return fail(CheckpointStatus::kCorrupt);
        // These are encoded bounds, not an allocator/RSS ceiling. Destination
        // state remains unpublished, and allocation failure discards the import.
        nodes_.reserve(static_cast<size_t>(node_count));current_exec_by_process_.reserve(static_cast<size_t>(current_count));process_revision_ids_.reserve(static_cast<size_t>(revision_count));edges_.reserve(static_cast<size_t>(edge_count));
        next_projection_token_=token;last_observation_failure_=static_cast<ObservationAdmissionFailure>(failure);
        for(uint64_t i=0;i<node_count;++i){
            DagNode node;uint8_t risk{};
            if(!reader.string(node.id)||!reader.string(node.label)||!reader.string(node.binary_path)||!reader.string(node.parent_node_id)||!reader.string(node.host_boot_uuid)||!reader.string(node.cgroup_uuid)||!reader.u64(node.birth_boottime_ns)||!reader.u64(node.exit_time_ns)||!reader.u32(node.host_pid)||!reader.u32(node.uid)||!reader.u32(node.parent_pid)||!reader.u64(node.mnt_ns_id)||!reader.u8(risk)||!reader.flag(node.is_critical_service)||!reader.flag(node.traversal_uncertainty)||risk>static_cast<uint8_t>(StateRisk::Unassessed))return fail(CheckpointStatus::kCorrupt);
            node.risk_state=static_cast<StateRisk>(risk);
            if(node.id.empty()||std::string_view(node.id).starts_with(EXEC_REVISION_ID_PREFIX)||node.parent_node_id==node.id)return fail(CheckpointStatus::kCorrupt);
            const bool process=!node.host_boot_uuid.empty()||!node.cgroup_uuid.empty()||node.birth_boottime_ns||node.host_pid||node.mnt_ns_id;
            if(process){const ProcessIdentity identity{node.host_boot_uuid,node.cgroup_uuid,node.birth_boottime_ns,node.host_pid,node.mnt_ns_id};
                if(!valid_process_identity(identity)||!canonical_key_matches(node.id,identity)||node.birth_boottime_ns>now||node.exit_time_ns>now||(node.exit_time_ns&&node.exit_time_ns<node.birth_boottime_ns))return fail(CheckpointStatus::kCorrupt);
            }
            const auto key=node.id;if(!nodes_.emplace(key,std::move(node)).second)return fail(CheckpointStatus::kCorrupt);
            adj_.try_emplace(key);rev_adj_.try_emplace(key);in_degree_.emplace(key,0);
        }
        for(uint64_t i=0;i<edge_count;++i){
            DagEdge edge;uint64_t weight{};uint8_t type{};
            if(!reader.string(edge.source)||!reader.string(edge.target)||!reader.u64(weight)||!reader.u8(type)||type>static_cast<uint8_t>(version==1?EdgeType::Assurance:EdgeType::FileObservation))return fail(CheckpointStatus::kCorrupt);
            edge.weight=std::bit_cast<double>(weight);edge.edge_type=static_cast<EdgeType>(type);
            if(!std::isfinite(edge.weight)||edge.source==edge.target||!nodes_.contains(edge.source)||!nodes_.contains(edge.target))return fail(CheckpointStatus::kCorrupt);
            // Old checkpoints used ServiceDependence for observed resources.
            // Migrate only the reserved observation IDs, never attest a model.
            if(version==1 && edge.edge_type==EdgeType::ServiceDependence){
                if(edge.target.starts_with("file:")||edge.target.starts_with("endpoint:")) {
                    // Only an actual anchored process could have produced the
                    // old observation form. Resources never observe resources.
                    const auto& source=nodes_.at(edge.source);
                    if(!source.host_pid||source.host_boot_uuid.empty()||source.cgroup_uuid.empty()||
                       !source.birth_boottime_ns||!source.mnt_ns_id)return fail(CheckpointStatus::kCorrupt);
                }
                if(edge.target.starts_with("file:"))edge.edge_type=EdgeType::FileObservation;
                else if(edge.target.starts_with("endpoint:"))edge.edge_type=EdgeType::SocketObservation;
            }
            if(edge.edge_type==EdgeType::ServiceDependence &&
               (edge.source.starts_with("file:")||edge.source.starts_with("endpoint:")||
                edge.target.starts_with("file:")||edge.target.starts_with("endpoint:")))
                return fail(CheckpointStatus::kCorrupt);
            if(edge.edge_type==EdgeType::Lineage){
                const auto& parent=nodes_.at(edge.source);const auto& child=nodes_.at(edge.target);
                if(child.parent_node_id!=edge.source||!parent.host_pid||!child.host_pid||parent.host_boot_uuid!=child.host_boot_uuid||parent.birth_boottime_ns>child.birth_boottime_ns||(child.parent_pid&&child.parent_pid!=parent.host_pid))return fail(CheckpointStatus::kCorrupt);
                for(const auto& earlier:edges_)if(earlier.target==edge.target&&earlier.edge_type==EdgeType::Lineage)return fail(CheckpointStatus::kCorrupt);
            }
            adj_.at(edge.source).push_back(edge.target);rev_adj_.at(edge.target).push_back(edge.source);++in_degree_.at(edge.target);edges_.push_back(std::move(edge));
        }
        for(uint64_t i=0;i<current_count;++i){
            std::string key;CurrentExecState state;
            if(!reader.string(key)||!reader.string(state.immutable_revision_id)||!reader.u64(state.revision_time_ns)||!reader.raw(state.source_metadata_digest))return fail(CheckpointStatus::kCorrupt);
            const auto node=nodes_.find(key);
            if(node==nodes_.end()||node->second.host_boot_uuid.empty()||process_key(node->second)!=key||state.immutable_revision_id.size()<=EXEC_REVISION_ID_PREFIX.size()||state.immutable_revision_id.size()>MAX_EXEC_REVISION_ID_BYTES||!std::string_view(state.immutable_revision_id).starts_with(EXEC_REVISION_ID_PREFIX)||state.revision_time_ns<node->second.birth_boottime_ns||state.revision_time_ns>now||(node->second.exit_time_ns&&state.revision_time_ns>node->second.exit_time_ns)||!current_exec_by_process_.emplace(key,std::move(state)).second)return fail(CheckpointStatus::kCorrupt);
        }
        uint64_t indexed{};
        for(uint64_t i=0;i<revision_count;++i){
            std::string key;uint64_t count{};
            if(!reader.string(key)||!reader.u64(count)||!count||count>node_count-indexed||!process_revision_ids_.try_emplace(key).second)return fail(CheckpointStatus::kCorrupt);
            indexed+=count;auto& ids=process_revision_ids_.at(key);ids.reserve(static_cast<size_t>(count));
            for(uint64_t j=0;j<count;++j){std::string id;if(!reader.string(id))return fail(CheckpointStatus::kCorrupt);const auto node=nodes_.find(id);
                if(node==nodes_.end()||process_key(node->second)!=key||std::find(ids.begin(),ids.end(),id)!=ids.end())return fail(CheckpointStatus::kCorrupt);
                ids.push_back(std::move(id));
            }
        }
        if(!reader.finish()||topological_sort().size()!=nodes_.size())return fail(CheckpointStatus::kCorrupt);
        for(const auto& [key,node]:nodes_){
            const auto process=process_key(node);
            if(!process.empty()){
                const auto index=process_revision_ids_.find(process);
                if(index==process_revision_ids_.end()||std::find(index->second.begin(),index->second.end(),key)==index->second.end())return fail(CheckpointStatus::kCorrupt);
            }
            if(!node.parent_node_id.empty()&&!nodes_.contains(node.parent_node_id)&&!node.traversal_uncertainty)return fail(CheckpointStatus::kCorrupt);
        }
        return CheckpointStatus::kOk;
    }catch(const std::bad_alloc&){return fail(CheckpointStatus::kAllocationFailure);}
    catch(...){return fail(CheckpointStatus::kCorrupt);}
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
    mmaps_.clear();
    mmap_count_ = 0;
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

