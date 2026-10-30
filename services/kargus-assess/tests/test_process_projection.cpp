#include "kargus/assess/dag_engine.hpp"
#include "blake3.h"

#include <cassert>
#include <atomic>
#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <new>
#include <limits>
#include <stdexcept>
#include <string>

namespace {
std::atomic<bool> allocation_tracking{false};
std::atomic<std::size_t> allocation_count{0};
std::atomic<long> allocation_failure_countdown{-1};
}

void* operator new(std::size_t size) {
    if (allocation_tracking.load(std::memory_order_relaxed))
        allocation_count.fetch_add(1, std::memory_order_relaxed);
    long remaining = allocation_failure_countdown.load(std::memory_order_relaxed);
    if (remaining >= 0) {
        if (remaining == 0) {
            allocation_failure_countdown.store(-1, std::memory_order_relaxed);
            throw std::bad_alloc();
        }
        allocation_failure_countdown.store(remaining - 1, std::memory_order_relaxed);
    }
    if (void* memory = std::malloc(size == 0 ? 1 : size)) return memory;
    throw std::bad_alloc();
}

void operator delete(void* memory) noexcept { std::free(memory); }
void operator delete(void* memory, std::size_t) noexcept { std::free(memory); }

using namespace kargus::assess;

namespace kargus::assess {
struct CausalDagEngineMetadataTestAccess {
    static std::array<uint8_t, 32> digest(CausalDagEngine& engine,
        const ProcessIdentity& identity, const DagNode& node) {
        std::array<uint8_t, 32> result{};
        assert(engine.projection_metadata_digest(identity, node, result));
        return result;
    }
};
}  // namespace kargus::assess

namespace {

ProcessIdentity identity(std::uint32_t pid = 41, std::uint64_t birth = 100,
                         std::uint64_t mnt = 7) {
    return {"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "7001", birth, pid, mnt};
}

NodeId local_revision_id(const NodeId& signed_event_id) {
    return std::string(CausalDagEngine::EXEC_REVISION_ID_PREFIX) + signed_event_id;
}

std::array<uint8_t, 32> legacy_streaming_metadata_digest(
    const ProcessIdentity& identity, const DagNode& node) {
    blake3_hasher hasher{};
    blake3_hasher_init(&hasher);
    static constexpr char domain[] = "kargus.current-exec-metadata.v1";
    blake3_hasher_update(&hasher, domain, sizeof(domain));
    const auto add_u64 = [&](uint64_t value) {
        std::array<uint8_t, sizeof(value)> bytes{};
        for (std::size_t i = 0; i < bytes.size(); ++i)
            bytes[i] = static_cast<uint8_t>(value >> (i * 8));
        blake3_hasher_update(&hasher, bytes.data(), bytes.size());
    };
    const auto add_string = [&](std::string_view value) {
        add_u64(value.size());
        blake3_hasher_update(&hasher, value.data(), value.size());
    };
    add_string(node.id);
    add_string(identity.host_boot_uuid);
    add_string(identity.cgroup_uuid);
    add_u64(identity.birth_boottime_ns);
    add_u64(identity.host_pid);
    add_u64(identity.mount_namespace_id);
    add_string(node.label);
    add_string(node.binary_path);
    add_string(node.parent_node_id);
    add_u64(static_cast<uint8_t>(node.risk_state));
    add_u64(node.uid);
    add_u64(node.parent_pid);
    add_u64(node.is_critical_service ? 1 : 0);
    add_u64(node.traversal_uncertainty ? 1 : 0);
    std::array<uint8_t, 32> digest{};
    blake3_hasher_finalize(&hasher, digest.data(), digest.size());
    return digest;
}

void assert_metadata_digest_matches_legacy(const ProcessIdentity& identity,
    const DagNode& node, const std::array<uint8_t, 32>& baseline) {
    CausalDagEngine engine;
    const auto packed = CausalDagEngineMetadataTestAccess::digest(engine, identity, node);
    assert(packed == legacy_streaming_metadata_digest(identity, node));
    assert(packed != baseline);
}

DagNode execution(const ProcessIdentity& process, std::string event_id,
                  std::string binary, std::uint64_t event_time,
                  std::uint32_t uid = 1000) {
    DagNode node;
    node.id = std::move(event_id);
    node.label = "exec";
    node.birth_boottime_ns = process.birth_boottime_ns;
    node.host_pid = process.host_pid;
    node.uid = uid;
    node.binary_path = std::move(binary);
    node.parent_pid = 11;
    node.parent_node_id = "parent-revision-from-archive";
    node.host_boot_uuid = process.host_boot_uuid;
    node.cgroup_uuid = process.cgroup_uuid;
    node.mnt_ns_id = process.mount_namespace_id;
    node.traversal_uncertainty = event_time == 333;
    return node;
}

struct RetirementGuardFixture {
    bool allow{true};
    ProcessIdentity expected_identity;
    uint64_t expected_exit_ns{};
    std::size_t calls{};
};

bool canonical_history_guard(void* opaque, const ProcessIdentity& identity,
    uint64_t expected_exit_ns) {
    auto& fixture = *static_cast<RetirementGuardFixture*>(opaque);
    ++fixture.calls;
    return fixture.allow && fixture.expected_identity == identity &&
        fixture.expected_exit_ns == expected_exit_ns;
}

void project_process(CausalDagEngine& dag, const ProcessIdentity& process,
    const std::string& event_id, uint64_t event_time_ns, uint64_t trusted_now_ns,
    bool critical = false, std::string parent_node_id = {}, uint32_t parent_pid = 0) {
    auto event = execution(process, event_id, "/bin/retirement-fixture", event_time_ns);
    event.is_critical_service = critical;
    event.parent_node_id = std::move(parent_node_id);
    event.parent_pid = parent_pid;
    assert(dag.project_current_exec(process, event, local_revision_id(event.id),
        event_time_ns, trusted_now_ns) == ExecProjectionStatus::kAdded);
}

void record_verified_exit(CausalDagEngine& dag, const ProcessIdentity& process,
    uint64_t exit_time_ns) {
    ParsedLifecycle exit;
    exit.host_boot_uuid = process.host_boot_uuid;
    exit.cgroup_uuid = process.cgroup_uuid;
    exit.birth_time_ns = process.birth_boottime_ns;
    exit.host_pid = process.host_pid;
    exit.mnt_ns_id = process.mount_namespace_id;
    exit.event_time_ns = exit_time_ns;
    exit.observed_time_ns = exit_time_ns + 1;
    exit.receive_time_ns = exit_time_ns + 2;
    exit.process_time_ns = exit_time_ns + 3;
    exit.validity_time_ns = exit_time_ns + 20;
    exit.lifecycle_subtype = KARGUS_LIFECYCLE_EXIT;
    ExecProjectionReservation reservation;
    assert(dag.prepare_observation(exit, exit_time_ns + 10, true, reservation) ==
           ExecProjectionStatus::kUpdated);
    assert(dag.commit_observation(reservation) == ExecProjectionStatus::kUpdated);
}

void project_and_exit(CausalDagEngine& dag, const ProcessIdentity& process,
    const std::string& event_id, uint64_t exit_time_ns, bool critical = false,
    std::string parent_node_id = {}, uint32_t parent_pid = 0) {
    project_process(dag, process, event_id, exit_time_ns - 1, exit_time_ns + 10,
        critical, std::move(parent_node_id), parent_pid);
    record_verified_exit(dag, process, exit_time_ns);
}

void test_reexec_updates_one_entity_without_redirecting_history() {
    CausalDagEngine dag;
    const auto process = identity();
    constexpr std::uint64_t count = 60'001;
    auto event = execution(process, "", "", 200);
    event.id.reserve(64);
    event.binary_path.reserve(64);
    auto local_id = std::string(CausalDagEngine::EXEC_REVISION_ID_PREFIX);
    local_id.reserve(CausalDagEngine::EXEC_REVISION_ID_PREFIX.size() + 64);
    std::array<char, 32> digits{};
    for (std::uint64_t i = 1; i <= count; ++i) {
        const auto converted = std::to_chars(digits.data(), digits.data() + digits.size(), i);
        assert(converted.ec == std::errc{});
        const std::string_view suffix(digits.data(),
            static_cast<std::size_t>(converted.ptr - digits.data()));
        event.id.assign("exec-event-");
        event.id.append(suffix);
        event.binary_path.assign("/bin/v");
        event.binary_path.append(suffix);
        event.traversal_uncertainty = 200 + i == 333;
        local_id.assign(CausalDagEngine::EXEC_REVISION_ID_PREFIX);
        local_id.append(event.id);
        const auto status = dag.project_current_exec(
            process, event, local_id, 200 + i, 1'000'000);
        assert(status == (i == 1 ? ExecProjectionStatus::kAdded
                                : ExecProjectionStatus::kUpdated));
    }

    const auto current = dag.get_current_exec(process);
    assert(current.has_value());
    assert(current->process_entity_id == "proc:v1:aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee:7001:100:41:7");
    assert(current->immutable_revision_id == local_revision_id("exec-event-60001"));
    assert(current->revision_time_ns == 60'201);
    assert(dag.node_count() == 1);
    assert(!dag.get_node("exec-event-1").has_value());
    assert(!dag.get_node("exec-event-60000").has_value());
    assert(!dag.get_node(current->immutable_revision_id).has_value());
    DagNode historical_alias;
    historical_alias.id = local_revision_id("exec-event-1");
    assert(!dag.add_node(historical_alias));
    DagNode current_alias;
    current_alias.id = current->immutable_revision_id;
    assert(!dag.add_node(current_alias));
    const auto node = dag.get_node(current->process_entity_id);
    assert(node.has_value() && node->binary_path == "/bin/v60001");
    assert(node->traversal_uncertainty);

    CurrentExecRef out{"stale-process", "stale-revision", 999};
    assert(dag.lookup_exec_revision(process, local_revision_id("exec-event-1"), out) ==
           ExecProjectionLookupStatus::kNotMaterialized);
    assert(out.process_entity_id.empty() && out.immutable_revision_id.empty() &&
           out.revision_time_ns == 0);
    assert(dag.lookup_exec_revision(process, current->immutable_revision_id, out) ==
           ExecProjectionLookupStatus::kCurrent);
    assert(out.immutable_revision_id == local_revision_id("exec-event-60001"));
}

void test_packed_metadata_digest_matches_legacy_streaming_transcript() {
    auto process = identity();
    process.cgroup_uuid = "18446744073709551615";
    DagNode node;
    node.id.assign(CausalDagEngine::MAX_EXEC_EVENT_ID_BYTES, 'e');
    node.label.assign(CausalDagEngine::MAX_EXEC_LABEL_BYTES, 'l');
    node.binary_path.assign(CausalDagEngine::MAX_EXEC_BINARY_PATH_BYTES, 'b');
    node.parent_node_id.assign(CausalDagEngine::MAX_EXEC_PARENT_ID_BYTES, 'p');
    node.risk_state = StateRisk::Suspicious;
    node.uid = 0xffff'ffffU;
    node.parent_pid = 0xffff'ffffU;
    node.is_critical_service = true;
    node.traversal_uncertainty = true;

    CausalDagEngine engine;
    const auto baseline = CausalDagEngineMetadataTestAccess::digest(engine, process, node);
    assert(baseline == legacy_streaming_metadata_digest(process, node));

    auto changed_identity = process;
    changed_identity.host_boot_uuid[0] = 'b';
    assert_metadata_digest_matches_legacy(changed_identity, node, baseline);
    changed_identity = process;
    changed_identity.cgroup_uuid.back() = '4';
    assert_metadata_digest_matches_legacy(changed_identity, node, baseline);
    changed_identity = process;
    ++changed_identity.birth_boottime_ns;
    assert_metadata_digest_matches_legacy(changed_identity, node, baseline);
    changed_identity = process;
    ++changed_identity.host_pid;
    assert_metadata_digest_matches_legacy(changed_identity, node, baseline);
    changed_identity = process;
    ++changed_identity.mount_namespace_id;
    assert_metadata_digest_matches_legacy(changed_identity, node, baseline);

    auto changed_node = node;
    changed_node.id[0] = 'f';
    assert_metadata_digest_matches_legacy(process, changed_node, baseline);
    changed_node = node;
    changed_node.label[0] = 'm';
    assert_metadata_digest_matches_legacy(process, changed_node, baseline);
    changed_node = node;
    changed_node.binary_path[0] = 'c';
    assert_metadata_digest_matches_legacy(process, changed_node, baseline);
    changed_node = node;
    changed_node.parent_node_id[0] = 'q';
    assert_metadata_digest_matches_legacy(process, changed_node, baseline);
    changed_node = node;
    changed_node.risk_state = StateRisk::Unassessed;
    assert_metadata_digest_matches_legacy(process, changed_node, baseline);
    changed_node = node;
    --changed_node.uid;
    assert_metadata_digest_matches_legacy(process, changed_node, baseline);
    changed_node = node;
    --changed_node.parent_pid;
    assert_metadata_digest_matches_legacy(process, changed_node, baseline);
    changed_node = node;
    changed_node.is_critical_service = false;
    assert_metadata_digest_matches_legacy(process, changed_node, baseline);
    changed_node = node;
    changed_node.traversal_uncertainty = false;
    assert_metadata_digest_matches_legacy(process, changed_node, baseline);
    for (unsigned bit = 0; bit < 64; ++bit) {
        auto full_width = process;
        full_width.birth_boottime_ns = uint64_t{1} << bit;
        full_width.mount_namespace_id = ~full_width.birth_boottime_ns;
        const auto packed = CausalDagEngineMetadataTestAccess::digest(engine, full_width, node);
        assert(packed == legacy_streaming_metadata_digest(full_width, node));
    }
}

void test_projection_duplicate_conflict_and_time_validation() {
    CausalDagEngine dag;
    const auto process = identity();
    auto event = execution(process, "exec-one", "/bin/first", 200);
    assert(dag.project_current_exec(process, event, local_revision_id(event.id), 200, 250) ==
           ExecProjectionStatus::kAdded);
    assert(dag.project_current_exec(process, event, local_revision_id(event.id), 200, 250) ==
           ExecProjectionStatus::kDuplicate);

    auto conflict = event;
    conflict.binary_path = "/bin/forged-same-id";
    assert(dag.project_current_exec(process, conflict, local_revision_id(event.id), 200, 250) ==
           ExecProjectionStatus::kConflict);
    assert(dag.get_current_exec(process)->immutable_revision_id == local_revision_id("exec-one"));

    auto future = execution(process, "exec-future", "/bin/future", 300);
    assert(dag.project_current_exec(process, future, local_revision_id(future.id), 300, 250) ==
           ExecProjectionStatus::kInvalidCausality);
    auto before_birth = execution(process, "exec-before-birth", "/bin/early", 99);
    assert(dag.project_current_exec(process, before_birth, local_revision_id(before_birth.id), 99, 250) ==
           ExecProjectionStatus::kInvalidCausality);
    auto older = execution(process, "exec-older", "/bin/older", 199);
    assert(dag.project_current_exec(process, older, local_revision_id(older.id), 199, 250) ==
           ExecProjectionStatus::kInvalidCausality);
    assert(dag.get_node("exec-one") == std::nullopt);

    auto invalid_identity = process;
    invalid_identity.cgroup_uuid = "07001";
    auto invalid_event = execution(invalid_identity, "exec-invalid-anchor", "/bin/no", 210);
    assert(dag.project_current_exec(invalid_identity, invalid_event, local_revision_id(invalid_event.id), 210, 250) ==
           ExecProjectionStatus::kInvalidCausality);
    auto oversized = execution(process, "exec-oversized", std::string(4097, 'p'), 220);
    assert(dag.project_current_exec(process, oversized, local_revision_id(oversized.id), 220, 250) ==
           ExecProjectionStatus::kResourceLimit);
}

void test_projection_preserves_shared_entity_edges_critical_and_uncertainty() {
    CausalDagEngine dag;
    const auto process = identity();
    auto initial = execution(process, "exec-initial", "/usr/sbin/critical", 200);
    initial.is_critical_service = true;
    initial.traversal_uncertainty = true;
    assert(dag.project_current_exec(process, initial, local_revision_id(initial.id), 200, 250) ==
           ExecProjectionStatus::kAdded);
    const auto current = *dag.get_current_exec(process);

    DagNode child;
    child.id = "child-process";
    child.host_boot_uuid = process.host_boot_uuid;
    child.cgroup_uuid = "7002";
    child.birth_boottime_ns = 150;
    child.host_pid = 42;
    child.mnt_ns_id = process.mount_namespace_id;
    assert(dag.add_node(child));
    assert(dag.add_edge(current.process_entity_id, child.id, 1.0, EdgeType::Lineage));

    auto reexec = execution(process, "exec-next", "/usr/bin/next", 220);
    assert(dag.project_current_exec(process, reexec, local_revision_id(reexec.id), 220, 250) ==
           ExecProjectionStatus::kUpdated);
    auto entity = dag.get_node(current.process_entity_id);
    assert(entity.has_value());
    assert(entity->binary_path == "/usr/bin/next");
    assert(entity->is_critical_service);
    assert(entity->traversal_uncertainty);
    const auto blast_radius = dag.simulate_consequence_containment(current.process_entity_id);
    assert(blast_radius.size() == 2);
    assert(dag.contains_critical_service(blast_radius));

    ParsedSocketConnect connection;
    connection.host_boot_uuid = process.host_boot_uuid;
    connection.cgroup_uuid = process.cgroup_uuid;
    connection.birth_time_ns = process.birth_boottime_ns;
    connection.host_pid = process.host_pid;
    connection.mnt_ns_id = process.mount_namespace_id;
    connection.remote_ip = "192.0.2.1";
    connection.remote_port = 443;
    assert(dag.record_socket_connect(connection));
    entity = dag.get_node(current.process_entity_id);
    assert(entity.has_value() && entity->binary_path == "/usr/bin/next");

    ParsedFileOpen file;
    file.host_boot_uuid = process.host_boot_uuid;
    file.cgroup_uuid = process.cgroup_uuid;
    file.birth_time_ns = process.birth_boottime_ns;
    file.host_pid = process.host_pid;
    file.mnt_ns_id = process.mount_namespace_id;
    file.file_path = "/etc/shadow";
    file.device_id = 1;
    file.inode = 99;
    assert(dag.record_file_open(file));
    entity = dag.get_node(current.process_entity_id);
    assert(entity.has_value() && entity->binary_path == "/usr/bin/next");
}

void test_projection_risk_join_never_downgrades_compromise() {
    CausalDagEngine dag;
    const auto process = identity();
    auto compromised = execution(process, "exec-compromised", "/bin/known", 200);
    compromised.risk_state = StateRisk::Compromised;
    assert(dag.project_current_exec(process, compromised, local_revision_id(compromised.id), 200, 250) ==
           ExecProjectionStatus::kAdded);

    auto unassessed = execution(process, "exec-unassessed", "/bin/later", 220);
    unassessed.risk_state = StateRisk::Unassessed;
    assert(dag.project_current_exec(process, unassessed, local_revision_id(unassessed.id), 220, 250) ==
           ExecProjectionStatus::kUpdated);
    const auto current = dag.get_current_exec(process);
    assert(current.has_value());
    const auto entity = dag.get_node(current->process_entity_id);
    assert(entity.has_value());
    assert(entity->risk_state == StateRisk::Compromised);
    assert(entity->traversal_uncertainty);
}

void test_projection_rejects_revision_id_equal_to_mutable_entity_id() {
    CausalDagEngine dag;
    const auto process = identity();
    const auto entity_id = "proc:v1:" + process.host_boot_uuid + ":" +
        process.cgroup_uuid + ":" + std::to_string(process.birth_boottime_ns) + ":" +
        std::to_string(process.host_pid) + ":" + std::to_string(process.mount_namespace_id);
    auto event = execution(process, entity_id, "/bin/ambiguous", 200);
    assert(dag.project_current_exec(process, event, entity_id, 200, 250) ==
           ExecProjectionStatus::kInvalidCausality);
    assert(!dag.get_node(entity_id).has_value());
    assert(!dag.get_current_exec(process).has_value());
}

void test_projection_refuses_inconsistent_entity_at_canonical_key() {
    CausalDagEngine dag;
    const auto process = identity();
    const auto canonical_id = "proc:v1:" + process.host_boot_uuid + ":" +
        process.cgroup_uuid + ":" + std::to_string(process.birth_boottime_ns) + ":" +
        std::to_string(process.host_pid) + ":" + std::to_string(process.mount_namespace_id);
    DagNode collision;
    collision.id = canonical_id;
    collision.host_boot_uuid = process.host_boot_uuid;
    collision.cgroup_uuid = process.cgroup_uuid;
    collision.birth_boottime_ns = process.birth_boottime_ns;
    collision.host_pid = process.host_pid + 1;
    collision.mnt_ns_id = process.mount_namespace_id;
    collision.binary_path = "/bin/unrelated";
    assert(dag.add_node(collision));

    auto event = execution(process, "exec-canonical-collision", "/bin/expected", 200);
    assert(dag.project_current_exec(process, event, local_revision_id(event.id), 200, 250) ==
           ExecProjectionStatus::kConflict);
    const auto unchanged = dag.get_node(canonical_id);
    assert(unchanged.has_value());
    assert(unchanged->host_pid == process.host_pid + 1);
    assert(unchanged->binary_path == "/bin/unrelated");
    assert(!dag.get_current_exec(process).has_value());
}

void test_projection_revision_ids_cannot_alias_dag_nodes() {
    const auto process = identity();
    {
        CausalDagEngine dag;
        DagNode unrelated;
        unrelated.id = "shared-revision-id";
        unrelated.label = "unrelated legacy node";
        assert(dag.add_node(unrelated));
        auto event = execution(process, "shared-revision-id", "/bin/projected", 200);
        assert(dag.project_current_exec(process, event, local_revision_id(event.id), 200, 250) ==
               ExecProjectionStatus::kAdded);
        assert(dag.node_count() == 2 && dag.edge_count() == 0);
        assert(dag.get_node("shared-revision-id")->label == "unrelated legacy node");
        assert(dag.get_current_exec(process)->immutable_revision_id == local_revision_id(event.id));
        assert(!dag.get_node(local_revision_id(event.id)).has_value());
    }
    {
        CausalDagEngine dag;
        auto event = execution(process, "active-revision-id", "/bin/projected", 200);
        const auto first_revision = local_revision_id(event.id);
        assert(dag.project_current_exec(process, event, local_revision_id(event.id), 200, 250) ==
               ExecProjectionStatus::kAdded);
        DagNode collision;
        collision.id = first_revision;
        collision.label = "unrelated legacy node";
        assert(!dag.add_node(collision));
        assert(dag.node_count() == 1 && !dag.get_node(first_revision).has_value());
        assert(dag.get_current_exec(process)->immutable_revision_id == first_revision);

        auto reexec = execution(process, "active-revision-id-next", "/bin/projected-next", 220);
        assert(dag.project_current_exec(process, reexec, local_revision_id(reexec.id), 220, 250) ==
               ExecProjectionStatus::kUpdated);
        DagNode historical_collision;
        historical_collision.id = first_revision;
        assert(!dag.add_node(historical_collision));
        assert(!dag.get_node(first_revision).has_value());
        assert(!dag.get_node(local_revision_id(reexec.id)).has_value());
    }
    {
        CausalDagEngine dag;
        auto event = execution(process, "unprefixed-reference", "/bin/unprefixed", 200);
        assert(dag.project_current_exec(process, event, event.id, 200, 250) ==
               ExecProjectionStatus::kInvalidCausality);
        assert(dag.project_current_exec(process, event,
                   local_revision_id("different-signed-event"), 200, 250) ==
               ExecProjectionStatus::kInvalidCausality);
        assert(dag.node_count() == 0 && !dag.get_current_exec(process).has_value());
        DagNode legacy;
        legacy.id = event.id;
        assert(dag.add_node(legacy));
        assert(dag.node_count() == 1);
    }
}

void test_projection_rejects_exit_and_distinguishes_complete_anchors() {
    CausalDagEngine dag;
    const auto process = identity();
    auto event = execution(process, "exec-before-exit", "/bin/live", 200);
    assert(dag.project_current_exec(process, event, local_revision_id(event.id), 200, 250) ==
           ExecProjectionStatus::kAdded);

    ParsedLifecycle exit;
    exit.host_boot_uuid = process.host_boot_uuid;
    exit.cgroup_uuid = process.cgroup_uuid;
    exit.birth_time_ns = process.birth_boottime_ns;
    exit.host_pid = process.host_pid;
    exit.mnt_ns_id = process.mount_namespace_id;
    exit.event_time_ns = 220;
    exit.lifecycle_subtype = KARGUS_LIFECYCLE_EXIT;
    assert(dag.record_lifecycle(exit));
    auto after_exit = execution(process, "exec-after-exit", "/bin/after", 230);
    assert(dag.project_current_exec(process, after_exit, local_revision_id(after_exit.id), 230, 250) ==
           ExecProjectionStatus::kExited);

    const auto reused_pid = identity(process.host_pid, 300, process.mount_namespace_id);
    auto reused = execution(reused_pid, "exec-new-birth", "/bin/reused", 301);
    assert(dag.project_current_exec(reused_pid, reused, local_revision_id(reused.id), 301, 350) ==
           ExecProjectionStatus::kAdded);
    const auto different_mount = identity(process.host_pid, 400, process.mount_namespace_id + 1);
    auto remounted = execution(different_mount, "exec-new-mount", "/bin/mnt", 401);
    assert(dag.project_current_exec(different_mount, remounted, local_revision_id(remounted.id), 401, 450) ==
           ExecProjectionStatus::kAdded);
    assert(dag.node_count() == 3);
}

void test_projection_at_capacity_updates_existing_but_refuses_new_anchor() {
    CausalDagEngine dag;
    const auto process = identity();
    auto event = execution(process, "exec-full-first", "/bin/first", 200);
    assert(dag.project_current_exec(process, event, local_revision_id(event.id), 200, 250) ==
           ExecProjectionStatus::kAdded);
    for (std::size_t i = 1; i < CausalDagEngine::MAX_NODE_CAPACITY; ++i) {
        DagNode legacy;
        legacy.id = "legacy-" + std::to_string(i);
        assert(dag.add_node(legacy));
    }
    auto update = execution(process, "exec-full-next", "/bin/next", 220);
    assert(dag.project_current_exec(process, update, local_revision_id(update.id), 220, 250) ==
           ExecProjectionStatus::kUpdated);
    const auto other = identity(99, 500, 9);
    auto other_event = execution(other, "exec-full-reject", "/bin/other", 501);
    assert(dag.project_current_exec(other, other_event, local_revision_id(other_event.id), 501, 550) ==
           ExecProjectionStatus::kResourceLimit);
    assert(dag.node_count() == CausalDagEngine::MAX_NODE_CAPACITY);
}

void test_projection_reservation_cancel_atomic_commit_and_exclusion() {
    CausalDagEngine dag;
    DagNode parent;
    parent.id = "parent-revision-from-archive";
    parent.host_boot_uuid = identity().host_boot_uuid;
    parent.host_pid = 11;
    parent.birth_boottime_ns = 50;
    assert(dag.add_node(parent));
    const auto process = identity();
    auto first = execution(process, "reserved-exec-1", "/bin/one", 200);
    ExecProjectionReservation reservation;
    assert(dag.prepare_current_exec(process, first, local_revision_id(first.id), 200, 250, reservation) ==
           ExecProjectionStatus::kAdded);
    const auto stale_reservation = reservation;
    assert(reservation.token != 0);
    assert(dag.node_count() == 1 && dag.edge_count() == 0);
    assert(!dag.get_current_exec(process).has_value());
    DagNode blocked;
    blocked.id = "blocked-during-reservation";
    assert(!dag.add_node(blocked));
    assert(!dag.add_edge(parent.id, "missing", 1.0, EdgeType::Lineage));
    dag.cancel_current_exec(reservation);
    assert(dag.node_count() == 1 && dag.edge_count() == 0);
    assert(!dag.get_current_exec(process).has_value());

    assert(dag.prepare_current_exec(process, first, local_revision_id(first.id), 200, 250, reservation) ==
           ExecProjectionStatus::kAdded);
    assert(dag.commit_current_exec(stale_reservation) == ExecProjectionStatus::kConflict);
    assert(dag.node_count() == 1 && dag.edge_count() == 0);
    assert(!dag.get_current_exec(process).has_value());
    allocation_count.store(0, std::memory_order_relaxed);
    allocation_tracking.store(true, std::memory_order_relaxed);
    const auto committed = dag.commit_current_exec(reservation);
    allocation_tracking.store(false, std::memory_order_relaxed);
    assert(committed == ExecProjectionStatus::kAdded);
    assert(allocation_count.load(std::memory_order_relaxed) == 0);
    assert(dag.node_count() == 2 && dag.edge_count() == 1);
    auto current = dag.get_current_exec(process);
    assert(current.has_value() && current->immutable_revision_id == local_revision_id(first.id));
    assert(dag.get_edges().front().source == parent.id);

    auto second = execution(process, "reserved-exec-2", "/bin/two", 220);
    assert(dag.prepare_current_exec(process, second, local_revision_id(second.id), 220, 250, reservation) ==
           ExecProjectionStatus::kUpdated);
    assert(dag.get_current_exec(process)->immutable_revision_id == local_revision_id(first.id));
    dag.cancel_current_exec(reservation);
    assert(dag.get_current_exec(process)->immutable_revision_id == local_revision_id(first.id));
    assert(dag.prepare_current_exec(process, second, local_revision_id(second.id), 220, 250, reservation) ==
           ExecProjectionStatus::kUpdated);
    allocation_count.store(0, std::memory_order_relaxed);
    allocation_tracking.store(true, std::memory_order_relaxed);
    const auto updated = dag.commit_current_exec(reservation);
    allocation_tracking.store(false, std::memory_order_relaxed);
    assert(updated == ExecProjectionStatus::kUpdated);
    assert(allocation_count.load(std::memory_order_relaxed) == 0);
    assert(dag.get_current_exec(process)->immutable_revision_id == local_revision_id(second.id));
    assert(dag.edge_count() == 1);
}

void test_projection_prepare_allocation_failures_do_not_publish() {
    bool reached_success = false;
    for (long fail_after = 0; fail_after < 128; ++fail_after) {
        CausalDagEngine dag;
        DagNode parent;
        parent.id = "parent-revision-from-archive";
        parent.host_boot_uuid = identity().host_boot_uuid;
        parent.host_pid = 11;
        parent.birth_boottime_ns = 50;
        assert(dag.add_node(parent));
        const auto process = identity();
        auto event = execution(process, "allocation-fault-exec", "/bin/fault-test", 200);
        const auto revision_ref = local_revision_id(event.id);
        ExecProjectionReservation reservation;
        allocation_failure_countdown.store(fail_after, std::memory_order_relaxed);
        const auto status = dag.prepare_current_exec(process, event, revision_ref, 200, 250,
            reservation);
        allocation_failure_countdown.store(-1, std::memory_order_relaxed);
        if (status == ExecProjectionStatus::kAdded) {
            reached_success = true;
            dag.cancel_current_exec(reservation);
            assert(dag.node_count() == 1 && dag.edge_count() == 0);
            assert(!dag.get_current_exec(process).has_value());
            break;
        }
        assert(status == ExecProjectionStatus::kResourceLimit);
        assert(reservation.token == 0);
        assert(dag.node_count() == 1 && dag.edge_count() == 0);
        assert(!dag.get_current_exec(process).has_value());
    }
    assert(reached_success);
}

ParsedSocketConnect socket_observation(const ProcessIdentity& process) {
    ParsedSocketConnect value;
    value.event_id = "socket-event";
    value.host_boot_uuid = process.host_boot_uuid;
    value.cgroup_uuid = process.cgroup_uuid;
    value.birth_time_ns = process.birth_boottime_ns;
    value.host_pid = process.host_pid;
    value.mnt_ns_id = process.mount_namespace_id;
    value.uid = 1000;
    value.comm = "fixture";
    value.event_time_ns = 200;
    value.observed_time_ns = 201;
    value.receive_time_ns = 202;
    value.process_time_ns = 203;
    value.validity_time_ns = 1000;
    value.family = 2;
    value.remote_ip = "192.0.2.1";
    value.remote_port = 443;
    value.protocol = 6;
    return value;
}

ParsedFileOpen file_observation(const ProcessIdentity& process) {
    ParsedFileOpen value;
    value.event_id = "file-event";
    value.host_boot_uuid = process.host_boot_uuid;
    value.cgroup_uuid = process.cgroup_uuid;
    value.birth_time_ns = process.birth_boottime_ns;
    value.host_pid = process.host_pid;
    value.mnt_ns_id = process.mount_namespace_id;
    value.uid = 1000;
    value.comm = "fixture";
    value.event_time_ns = 210;
    value.observed_time_ns = 211;
    value.receive_time_ns = 212;
    value.process_time_ns = 213;
    value.validity_time_ns = 1000;
    value.file_path = "/etc/fixture";
    value.device_id = 8;
    value.inode = 99;
    return value;
}

void test_socket_file_observation_reservations_are_atomic_and_bounded_history() {
    const auto process = identity();
    {
        CausalDagEngine dag;
        auto socket = socket_observation(process);
        ExecProjectionReservation reservation;
        assert(dag.prepare_observation(socket, 250, reservation) == ExecProjectionStatus::kAdded);
        assert(reservation.token != 0 && dag.node_count() == 0 && dag.edge_count() == 0);
        dag.cancel_observation(reservation);
        assert(dag.node_count() == 0 && dag.edge_count() == 0);
        assert(dag.observation_history_status() == ObservationHistoryStatus::kLegacyMaterialized);

        assert(dag.prepare_observation(socket, 250, reservation) == ExecProjectionStatus::kAdded);
        allocation_count.store(0, std::memory_order_relaxed);
        allocation_tracking.store(true, std::memory_order_relaxed);
        const auto committed = dag.commit_observation(reservation);
        allocation_tracking.store(false, std::memory_order_relaxed);
        assert(committed == ExecProjectionStatus::kAdded);
        assert(allocation_count.load(std::memory_order_relaxed) == 0);
        const auto process_id = "proc:v1:" + process.host_boot_uuid + ":" + process.cgroup_uuid +
            ":" + std::to_string(process.birth_boottime_ns) + ":" +
            std::to_string(process.host_pid) + ":" + std::to_string(process.mount_namespace_id);
        assert(dag.node_count() == 2 && dag.edge_count() == 1);
        assert(dag.has_service_dependency(process_id, "endpoint:net:192.0.2.1:443"));
        assert(dag.observation_history_status() == ObservationHistoryStatus::kIncomplete);
        assert(dag.get_socket_connects(process_id).empty());

        auto zero = socket_observation(identity(42, 200, 8));
        zero.is_zero_endpoint = true;
        zero.remote_ip.clear();
        zero.remote_port = 0;
        assert(dag.prepare_observation(zero, 250, reservation) == ExecProjectionStatus::kAdded);
        assert(dag.node_count() == 2);
        assert(dag.commit_observation(reservation) == ExecProjectionStatus::kAdded);
        assert(dag.node_count() == 3 && dag.edge_count() == 1);
    }
    {
        CausalDagEngine dag;
        auto file = file_observation(process);
        ExecProjectionReservation reservation;
        assert(dag.prepare_observation(file, 250, reservation) == ExecProjectionStatus::kAdded);
        assert(dag.node_count() == 0 && dag.edge_count() == 0);
        assert(dag.commit_observation(reservation) == ExecProjectionStatus::kAdded);
        const auto process_id = "proc:v1:" + process.host_boot_uuid + ":" + process.cgroup_uuid +
            ":" + std::to_string(process.birth_boottime_ns) + ":" +
            std::to_string(process.host_pid) + ":" + std::to_string(process.mount_namespace_id);
        assert(dag.node_count() == 2 && dag.edge_count() == 1);
        assert(dag.has_service_dependency(process_id, "file:v1:8:99"));
        assert(dag.observation_history_status() == ObservationHistoryStatus::kIncomplete);
        assert(dag.get_file_opens(process_id).empty());
    }
}

void test_initial_fork_reserves_new_source_and_child_adjacency() {
    CausalDagEngine dag;
    const auto parent = identity();
    ParsedLifecycle fork;
    fork.host_boot_uuid = parent.host_boot_uuid;
    fork.cgroup_uuid = parent.cgroup_uuid;
    fork.birth_time_ns = parent.birth_boottime_ns;
    fork.host_pid = parent.host_pid;
    fork.mnt_ns_id = parent.mount_namespace_id;
    fork.event_time_ns = 220;
    fork.observed_time_ns = 221;
    fork.receive_time_ns = 222;
    fork.process_time_ns = 223;
    fork.validity_time_ns = 1000;
    fork.lifecycle_subtype = KARGUS_LIFECYCLE_FORK;
    fork.child_pid = 42;
    fork.has_child_anchor = true;
    fork.child_host_boot_uuid = parent.host_boot_uuid;
    fork.child_cgroup_uuid = "7002";
    fork.child_birth_time_ns = 150;
    fork.child_host_pid = 42;
    fork.child_mnt_ns_id = parent.mount_namespace_id;

    const auto parent_id = "proc:v1:" + parent.host_boot_uuid + ":" +
        parent.cgroup_uuid + ":100:41:7";
    const auto child_id = "proc:v1:" + fork.child_host_boot_uuid + ":" +
        fork.child_cgroup_uuid + ":150:42:7";
    ExecProjectionReservation reservation;
    assert(dag.prepare_observation(fork, 250, false, reservation) ==
           ExecProjectionStatus::kAdded);
    assert(dag.node_count() == 0 && dag.edge_count() == 0);

    allocation_count.store(0, std::memory_order_relaxed);
    allocation_tracking.store(true, std::memory_order_relaxed);
    const auto committed = dag.commit_observation(reservation);
    allocation_tracking.store(false, std::memory_order_relaxed);
    assert(committed == ExecProjectionStatus::kAdded);
    assert(allocation_count.load(std::memory_order_relaxed) == 0);
    assert(dag.node_count() == 2 && dag.edge_count() == 1);
    assert(dag.get_edges().front().source == parent_id);
    assert(dag.get_edges().front().target == child_id);
    assert(dag.observation_history_status() == ObservationHistoryStatus::kIncomplete);
}

void test_lifecycle_observation_fork_credential_exit_reservations() {
    CausalDagEngine dag;
    const auto process = identity();
    auto exec = execution(process, "exec-for-lifecycle", "/bin/lifecycle", 200);
    assert(dag.project_current_exec(process, exec, local_revision_id(exec.id), 200, 250) ==
           ExecProjectionStatus::kAdded);
    const auto process_id = dag.get_current_exec(process)->process_entity_id;
    ExecProjectionReservation reservation;

    ParsedLifecycle credential;
    credential.host_boot_uuid = process.host_boot_uuid;
    credential.cgroup_uuid = process.cgroup_uuid;
    credential.birth_time_ns = process.birth_boottime_ns;
    credential.host_pid = process.host_pid;
    credential.mnt_ns_id = process.mount_namespace_id;
    credential.event_time_ns = 210;
    credential.observed_time_ns = 211;
    credential.receive_time_ns = 212;
    credential.process_time_ns = 213;
    credential.validity_time_ns = 1000;
    credential.lifecycle_subtype = KARGUS_LIFECYCLE_CRED;
    credential.new_uid = 0;
    assert(dag.prepare_observation(credential, 250, false, reservation) ==
           ExecProjectionStatus::kUpdated);
    assert(dag.get_node(process_id)->uid == 1000);
    assert(dag.commit_observation(reservation) == ExecProjectionStatus::kUpdated);
    assert(dag.get_node(process_id)->uid == 0);

    ParsedLifecycle fork;
    fork.host_boot_uuid = process.host_boot_uuid;
    fork.cgroup_uuid = process.cgroup_uuid;
    fork.birth_time_ns = process.birth_boottime_ns;
    fork.host_pid = process.host_pid;
    fork.mnt_ns_id = process.mount_namespace_id;
    fork.event_time_ns = 220;
    fork.observed_time_ns = 221;
    fork.receive_time_ns = 222;
    fork.process_time_ns = 223;
    fork.validity_time_ns = 1000;
    fork.lifecycle_subtype = KARGUS_LIFECYCLE_FORK;
    fork.child_pid = 42;
    fork.has_child_anchor = true;
    fork.child_host_boot_uuid = process.host_boot_uuid;
    fork.child_cgroup_uuid = "7002";
    fork.child_birth_time_ns = 150;
    fork.child_host_pid = 42;
    fork.child_mnt_ns_id = process.mount_namespace_id;
    const auto child_id = "proc:v1:" + fork.child_host_boot_uuid + ":" +
        fork.child_cgroup_uuid + ":150:42:7";
    assert(dag.prepare_observation(fork, 250, false, reservation) == ExecProjectionStatus::kAdded);
    assert(!dag.has_node(child_id) && dag.edge_count() == 0);
    dag.cancel_observation(reservation);
    assert(!dag.has_node(child_id) && dag.edge_count() == 0);
    assert(dag.prepare_observation(fork, 250, false, reservation) == ExecProjectionStatus::kAdded);
    allocation_count.store(0, std::memory_order_relaxed);
    allocation_tracking.store(true, std::memory_order_relaxed);
    const auto fork_commit = dag.commit_observation(reservation);
    allocation_tracking.store(false, std::memory_order_relaxed);
    assert(fork_commit == ExecProjectionStatus::kAdded);
    assert(allocation_count.load(std::memory_order_relaxed) == 0);
    assert(dag.has_node(child_id) && dag.edge_count() == 1);
    assert(dag.get_edges().front().source == process_id && dag.get_edges().front().target == child_id);

    ParsedLifecycle exit;
    exit.host_boot_uuid = process.host_boot_uuid;
    exit.cgroup_uuid = process.cgroup_uuid;
    exit.birth_time_ns = process.birth_boottime_ns;
    exit.host_pid = process.host_pid;
    exit.mnt_ns_id = process.mount_namespace_id;
    exit.event_time_ns = 230;
    exit.observed_time_ns = 231;
    exit.receive_time_ns = 232;
    exit.process_time_ns = 233;
    exit.validity_time_ns = 1000;
    exit.lifecycle_subtype = KARGUS_LIFECYCLE_EXIT;
    assert(dag.prepare_observation(exit, 250, false, reservation) ==
           ExecProjectionStatus::kInvalidCausality);
    assert(dag.get_node(process_id)->exit_time_ns == 0);
    assert(dag.prepare_observation(exit, 250, true, reservation) == ExecProjectionStatus::kUpdated);
    assert(dag.get_node(process_id)->exit_time_ns == 0);
    assert(dag.commit_observation(reservation) == ExecProjectionStatus::kUpdated);
    assert(dag.get_node(process_id)->exit_time_ns == 230);
    auto after_exit = execution(process, "exec-after-lifecycle-exit", "/bin/no", 240);
    assert(dag.project_current_exec(process, after_exit,
        local_revision_id(after_exit.id), 240, 250) == ExecProjectionStatus::kExited);
    assert(dag.get_lifecycles(process_id).empty());
    assert(dag.observation_history_status() == ObservationHistoryStatus::kIncomplete);
}

void test_projection_retirement_guard_and_auxiliary_cleanup() {
    CausalDagEngine dag;
    const auto process = identity();
    project_process(dag, process, "retire-main", 200, 250);
    const auto process_id = dag.get_current_exec(process)->process_entity_id;
    assert(dag.record_socket_connect(socket_observation(process)));
    assert(dag.record_file_open(file_observation(process)));
    ParsedLifecycle credential;
    credential.host_boot_uuid = process.host_boot_uuid;
    credential.cgroup_uuid = process.cgroup_uuid;
    credential.birth_time_ns = process.birth_boottime_ns;
    credential.host_pid = process.host_pid;
    credential.mnt_ns_id = process.mount_namespace_id;
    credential.event_time_ns = 210;
    credential.lifecycle_subtype = KARGUS_LIFECYCLE_CRED;
    credential.new_uid = 0;
    assert(dag.record_lifecycle(credential));
    record_verified_exit(dag, process, 220);
    assert(dag.node_count() == 3 && dag.edge_count() == 2);
    const auto archived_revision = local_revision_id("retire-main");

    RetirementGuardFixture guard{false, process, 220, 0};
    assert(dag.retire_archived_exit(process, 220, nullptr, &guard) ==
           ProjectionRetirementStatus::kIncomplete);
    assert(guard.calls == 0 && dag.node_count() == 3 && dag.edge_count() == 2);
    assert(dag.retire_archived_exit(process, 219, canonical_history_guard, &guard) ==
           ProjectionRetirementStatus::kInvalidCausality);
    assert(guard.calls == 0);
    assert(dag.retire_archived_exit(process, 220, canonical_history_guard, &guard) ==
           ProjectionRetirementStatus::kIncomplete);
    assert(guard.calls == 1 && dag.has_node(process_id));

    const auto other_process = identity(42, 200, 7);
    auto pending_socket = socket_observation(other_process);
    ExecProjectionReservation pending;
    assert(dag.prepare_observation(pending_socket, 250, pending) == ExecProjectionStatus::kAdded);
    guard.allow = true;
    assert(dag.retire_archived_exit(process, 220, canonical_history_guard, &guard) ==
           ProjectionRetirementStatus::kBusy);
    dag.cancel_observation(pending);
    assert(dag.node_count() == 3 && dag.edge_count() == 2);

    allocation_count.store(0, std::memory_order_relaxed);
    allocation_tracking.store(true, std::memory_order_relaxed);
    const auto retired = dag.retire_archived_exit(process, 220, canonical_history_guard, &guard);
    allocation_tracking.store(false, std::memory_order_relaxed);
    assert(retired == ProjectionRetirementStatus::kRetired);
    assert(allocation_count.load(std::memory_order_relaxed) == 0);
    assert(dag.node_count() == 0 && dag.edge_count() == 0);
    assert(!dag.get_node(process_id).has_value() && !dag.get_node(archived_revision).has_value());
    assert(!dag.get_current_exec(process).has_value());
    assert(dag.get_socket_connects(process_id).empty());
    assert(dag.get_file_opens(process_id).empty());
    assert(dag.get_lifecycles(process_id).empty());
    assert(dag.observation_history_status() == ObservationHistoryStatus::kIncomplete);
}

void test_projection_retirement_refuses_dependencies_and_critical_closure() {
    {
        CausalDagEngine dag;
        const auto absent = identity();
        RetirementGuardFixture guard{true, absent, 220, 0};
        assert(dag.retire_archived_exit(absent, 220,
            canonical_history_guard, &guard) == ProjectionRetirementStatus::kNotFound);
        assert(guard.calls == 0 && dag.node_count() == 0);
    }
    {
        CausalDagEngine dag;
        const auto parent = identity();
        project_process(dag, parent, "retire-parent", 200, 250);
        const auto parent_id = dag.get_current_exec(parent)->process_entity_id;
        DagNode child;
        child.id = "live-retirement-child";
        child.label = "child";
        child.birth_boottime_ns = 150;
        child.host_pid = 42;
        child.host_boot_uuid = parent.host_boot_uuid;
        child.cgroup_uuid = "7002";
        child.mnt_ns_id = parent.mount_namespace_id;
        child.parent_node_id = parent_id;
        assert(dag.add_node(child));
        record_verified_exit(dag, parent, 220);
        RetirementGuardFixture guard{true, parent, 220, 0};
        assert(dag.retire_archived_exit(parent, 220, canonical_history_guard, &guard) ==
               ProjectionRetirementStatus::kPinnedOrDependent);
        assert(dag.has_node(parent_id) && dag.node_count() == 2);
    }
    {
        CausalDagEngine dag;
        const auto process = identity();
        project_and_exit(dag, process, "retire-service", 220);
        const auto process_id = dag.get_current_exec(process)->process_entity_id;
        DagNode client;
        client.id = "service-client";
        assert(dag.add_node(client));
        assert(dag.add_service_dependency(client.id, process_id));
        RetirementGuardFixture guard{true, process, 220, 0};
        assert(dag.retire_archived_exit(process, 220, canonical_history_guard, &guard) ==
               ProjectionRetirementStatus::kPinnedOrDependent);
        assert(dag.has_node(process_id) && dag.edge_count() == 1);
    }
    {
        CausalDagEngine dag;
        const auto critical = identity();
        project_and_exit(dag, critical, "critical-retirement", 220, true);
        const auto critical_id = dag.get_current_exec(critical)->process_entity_id;
        RetirementGuardFixture guard{true, critical, 220, 0};
        assert(dag.retire_archived_exit(critical, 220, canonical_history_guard, &guard) ==
               ProjectionRetirementStatus::kPinnedOrDependent);
        assert(dag.has_node(critical_id));
    }
    {
        CausalDagEngine dag;
        const auto parent = identity();
        DagNode critical_parent;
        critical_parent.id = "critical-ancestor";
        critical_parent.is_critical_service = true;
        critical_parent.birth_boottime_ns = parent.birth_boottime_ns;
        critical_parent.host_pid = parent.host_pid - 1;
        critical_parent.host_boot_uuid = parent.host_boot_uuid;
        critical_parent.cgroup_uuid = parent.cgroup_uuid;
        critical_parent.mnt_ns_id = parent.mount_namespace_id;
        assert(dag.add_node(critical_parent));
        const auto child_identity = identity(42, 200, 7);
        project_and_exit(dag, child_identity, "critical-closure-child", 220, false,
            critical_parent.id, critical_parent.host_pid);
        const auto child_id = dag.get_current_exec(child_identity)->process_entity_id;
        RetirementGuardFixture guard{true, child_identity, 220, 0};
        assert(dag.retire_archived_exit(child_identity, 220, canonical_history_guard, &guard) ==
               ProjectionRetirementStatus::kPinnedOrDependent);
        assert(dag.has_node(child_id));
    }
    {
        CausalDagEngine dag;
        const auto active = identity();
        project_process(dag, active, "unverified-active", 200, 250);
        RetirementGuardFixture guard{true, active, 220, 0};
        assert(dag.retire_archived_exit(active, 220, canonical_history_guard, &guard) ==
               ProjectionRetirementStatus::kInvalidCausality);
        assert(dag.node_count() == 1 && dag.get_current_exec(active).has_value());
    }
    {
        CausalDagEngine dag;
        const auto uncertain = identity();
        auto event = execution(uncertain, "uncertain-retired", "/bin/uncertain", 200);
        event.traversal_uncertainty = true;
        assert(dag.project_current_exec(uncertain, event,
            local_revision_id(event.id), 200, 250) == ExecProjectionStatus::kAdded);
        record_verified_exit(dag, uncertain, 220);
        RetirementGuardFixture guard{true, uncertain, 220, 0};
        assert(dag.retire_archived_exit(uncertain, 220,
            canonical_history_guard, &guard) == ProjectionRetirementStatus::kRetired);
        assert(guard.calls == 1 && dag.node_count() == 0);
        CurrentExecRef out{"stale-process", "stale-revision", 999};
        assert(dag.lookup_exec_revision(uncertain, local_revision_id(event.id), out) ==
               ExecProjectionLookupStatus::kNoCurrentExecution);
        assert(out.process_entity_id.empty() && out.immutable_revision_id.empty());
        assert(dag.observation_history_status() == ObservationHistoryStatus::kIncomplete);
    }
    {
        CausalDagEngine dag;
        const auto old_lifetime = identity(41, 100, 7);
        const auto new_lifetime = identity(41, 200, 7);
        project_and_exit(dag, old_lifetime, "pid-reuse-old", 220);
        project_and_exit(dag, new_lifetime, "pid-reuse-new", 230);
        const auto old_entity = dag.get_current_exec(old_lifetime)->process_entity_id;
        const auto new_entity = dag.get_current_exec(new_lifetime)->process_entity_id;
        RetirementGuardFixture guard{true, old_lifetime, 220, 0};
        assert(dag.retire_archived_exit(old_lifetime, 220,
            canonical_history_guard, &guard) == ProjectionRetirementStatus::kRetired);
        assert(!dag.get_node(old_entity).has_value() && dag.get_node(new_entity).has_value());
        assert(!dag.get_current_exec(old_lifetime).has_value());
        assert(dag.get_current_exec(new_lifetime).has_value());
    }
    {
        CausalDagEngine dag;
        const auto first = identity(41, 100, 7);
        const auto second = identity(42, 200, 7);
        project_process(dag, first, "shared-resource-first", 200, 250);
        project_process(dag, second, "shared-resource-second", 210, 260);
        auto first_file = file_observation(first);
        auto second_file = file_observation(second);
        first_file.inode = 777;
        second_file.inode = 777;
        assert(dag.record_file_open(first_file));
        assert(dag.record_file_open(second_file));
        record_verified_exit(dag, first, 220);
        record_verified_exit(dag, second, 230);
        const auto second_id = dag.get_current_exec(second)->process_entity_id;
        const auto shared_id = "file:v1:8:777";
        RetirementGuardFixture first_guard{true, first, 220, 0};
        assert(dag.retire_archived_exit(first, 220,
            canonical_history_guard, &first_guard) == ProjectionRetirementStatus::kRetired);
        assert(dag.node_count() == 2 && dag.has_node(shared_id));
        assert(dag.has_service_dependency(second_id, shared_id));
        RetirementGuardFixture second_guard{true, second, 230, 0};
        assert(dag.retire_archived_exit(second, 230,
            canonical_history_guard, &second_guard) == ProjectionRetirementStatus::kRetired);
        assert(dag.node_count() == 0 && !dag.has_node(shared_id));
    }
}

void test_projection_retirement_reuses_capacity_for_distinct_anchors() {
    CausalDagEngine dag;
    constexpr uint64_t retirements = CausalDagEngine::MAX_NODE_CAPACITY + 1;
    for (uint64_t i = 0; i < retirements; ++i) {
        const auto process = identity(static_cast<uint32_t>(i + 1), 100 + i, 7);
        const auto event_id = "retirement-sequence-" + std::to_string(i);
        const auto exit_time = process.birth_boottime_ns + 10;
        project_process(dag, process, event_id, exit_time - 1, exit_time + 10);
        auto file = file_observation(process);
        file.inode = i + 1;
        assert(dag.record_file_open(file));
        record_verified_exit(dag, process, exit_time);
        const auto process_id = dag.get_current_exec(process)->process_entity_id;
        const auto archived_revision = local_revision_id(event_id);
        RetirementGuardFixture guard{true, process, exit_time, 0};

        allocation_count.store(0, std::memory_order_relaxed);
        allocation_tracking.store(true, std::memory_order_relaxed);
        const auto retired = dag.retire_archived_exit(process, exit_time,
            canonical_history_guard, &guard);
        allocation_tracking.store(false, std::memory_order_relaxed);
        assert(retired == ProjectionRetirementStatus::kRetired);
        assert(allocation_count.load(std::memory_order_relaxed) == 0);
        assert(dag.node_count() == 0 && dag.edge_count() == 0);
        assert(!dag.get_node(process_id).has_value());
        assert(!dag.get_node(archived_revision).has_value());
        assert(!dag.get_current_exec(process).has_value());
    }
}

void test_storage_accounting_tracks_categories_and_pending_reservations() {
    CausalDagEngine dag;
    auto usage = dag.storage_accounting();
    assert(!usage.overflow);
    assert(usage.fixed_engine_bytes == sizeof(CausalDagEngine));
    assert(usage.fixed_metadata_scratch_bytes > 0);
    assert(usage.fixed_metadata_scratch_bytes <= usage.fixed_engine_bytes);
    assert(usage.pending.item_count == 0);

    const auto process = identity();
    auto event = execution(process, "storage-pending-event", "/bin/storage", 200);
    ExecProjectionReservation reservation{};
    assert(dag.prepare_current_exec(process, event, local_revision_id(event.id), 200, 250,
        reservation) == ExecProjectionStatus::kAdded);
    const auto during = dag.storage_accounting();
    assert(!during.overflow && during.pending.item_count == 1);
    assert(during.pending.string_payload_bytes > 0);
    assert(during.pending.map_entries > 0);
    assert(dag.node_count() == 0 && dag.edge_count() == 0);
    dag.cancel_current_exec(reservation);
    const auto cancelled = dag.storage_accounting();
    assert(!cancelled.overflow && cancelled.pending.item_count == 0);
    assert(cancelled.pending.string_payload_bytes == 0);
    assert(cancelled.pending.vector_reported_capacity_bytes == 0);
    assert(dag.node_count() == 0 && dag.edge_count() == 0);

    assert(dag.project_current_exec(process, event, local_revision_id(event.id), 200, 250) ==
           ExecProjectionStatus::kAdded);
    const auto first = dag.storage_accounting();
    for (std::uint64_t i = 1; i <= 256; ++i) {
        const auto event_id = "storage-reexec-" + std::to_string(i);
        auto reexec = execution(process, event_id, "/bin/storage", 200 + i);
        assert(dag.project_current_exec(process, reexec, local_revision_id(reexec.id),
            200 + i, 1000) == ExecProjectionStatus::kUpdated);
    }
    const auto after_reexec = dag.storage_accounting();
    assert(!after_reexec.overflow);
    assert(after_reexec.nodes.item_count == 1);
    assert(after_reexec.process_state.map_entries == first.process_state.map_entries);
    assert(after_reexec.process_state.vector_size_bytes == first.process_state.vector_size_bytes);
    assert(after_reexec.process_state.vector_reported_capacity_bytes ==
           first.process_state.vector_reported_capacity_bytes);

    auto large_node = DagNode{};
    large_node.id = "large-node-" + std::string(1000, 'n');
    large_node.label.assign(CausalDagEngine::MAX_EXEC_LABEL_BYTES, 'l');
    large_node.binary_path.assign(CausalDagEngine::MAX_EXEC_BINARY_PATH_BYTES, 'p');
    assert(dag.add_node(large_node));
    auto second_node = DagNode{};
    second_node.id = "second-node-" + std::string(1000, 's');
    assert(dag.add_node(second_node));
    assert(dag.add_edge(large_node.id, second_node.id, 1.0, EdgeType::Transition));

    auto file = file_observation(process);
    file.event_id = "large-file-history-1";
    file.file_path.assign(2000, 'f');
    assert(dag.record_file_open(file));
    file.event_id = "large-file-history-2";
    file.file_path.assign(3000, 'g');
    file.inode = 2;
    assert(dag.record_file_open(file));

    const auto populated = dag.storage_accounting();
    assert(!populated.overflow);
    assert(populated.nodes.string_payload_bytes >=
        large_node.id.size() * 2 + large_node.label.size() + large_node.binary_path.size());
    assert(populated.edges.item_count == dag.edge_count());
    assert(populated.edges.vector_size_bytes == dag.edge_count() * sizeof(DagEdge));
    assert(populated.edges.string_payload_bytes >= large_node.id.size() + second_node.id.size());
    assert(populated.legacy_history.item_count >= 2);
    assert(populated.legacy_history.vector_size_bytes >= 2 * sizeof(ParsedFileOpen));
    assert(populated.legacy_history.string_payload_bytes >=
        file.file_path.size() + file.event_id.size());
    assert(populated.estimated_bucket_pointer_bytes > 0);
    assert(populated.estimated_map_link_bytes > 0);
}

void test_boundary_contract_4096_byte_assertions() {
    CausalDagEngine dag;
    const auto process = identity();

    // 1. Exact 4,096-byte boundary: label and binary_path succeed at 4096
    DagNode exact_node{};
    exact_node.id = "exact-4096-node";
    exact_node.label.assign(CausalDagEngine::MAX_EXEC_LABEL_BYTES, 'L');
    exact_node.binary_path.assign(CausalDagEngine::MAX_EXEC_BINARY_PATH_BYTES, 'P');
    assert(exact_node.label.size() == 4096);
    assert(exact_node.binary_path.size() == 4096);
    assert(dag.add_node(exact_node));
    assert(dag.has_node(exact_node.id));

    // Label length 4097 rejected with ResourceLimit
    DagNode over_label_node{};
    over_label_node.id = "over-label-node";
    over_label_node.label.assign(CausalDagEngine::MAX_EXEC_LABEL_BYTES + 1, 'L');
    over_label_node.binary_path = "/bin/ls";
    assert(over_label_node.label.size() == 4097);
    assert(!dag.add_node(over_label_node));
    assert(dag.last_observation_failure() == ObservationAdmissionFailure::ResourceLimit);

    // Binary path length 4097 rejected with ResourceLimit
    DagNode over_path_node{};
    over_path_node.id = "over-path-node";
    over_path_node.label = "ls";
    over_path_node.binary_path.assign(CausalDagEngine::MAX_EXEC_BINARY_PATH_BYTES + 1, 'P');
    assert(over_path_node.binary_path.size() == 4097);
    assert(!dag.add_node(over_path_node));
    assert(dag.last_observation_failure() == ObservationAdmissionFailure::ResourceLimit);

    // Parent node ID length 4097 rejected with ResourceLimit
    DagNode over_parent_node{};
    over_parent_node.id = "over-parent-node";
    over_parent_node.parent_node_id.assign(CausalDagEngine::MAX_EXEC_PARENT_ID_BYTES + 1, 'X');
    assert(!dag.add_node(over_parent_node));
    assert(dag.last_observation_failure() == ObservationAdmissionFailure::ResourceLimit);

    // 2. prepare_current_exec exact boundary tests (4096 pass, 4097 fail with kResourceLimit)
    auto exact_event = execution(process, "prep-exact-4096", std::string(4096, 'x'), 300);
    ExecProjectionReservation res{};
    assert(dag.prepare_current_exec(process, exact_event, local_revision_id(exact_event.id), 300, 350, res) == ExecProjectionStatus::kAdded);
    dag.cancel_current_exec(res);

    auto over_event = execution(process, "prep-over-4097", std::string(4097, 'x'), 300);
    ExecProjectionReservation res_over{};
    assert(dag.prepare_current_exec(process, over_event, local_revision_id(over_event.id), 300, 350, res_over) == ExecProjectionStatus::kResourceLimit);

    // 3. project_current_exec exact boundary tests (4096 pass, 4097 fail with kResourceLimit)
    assert(dag.project_current_exec(process, exact_event, local_revision_id(exact_event.id), 300, 350) == ExecProjectionStatus::kAdded);
    assert(dag.project_current_exec(process, over_event, local_revision_id(over_event.id), 301, 350) == ExecProjectionStatus::kResourceLimit);
}

struct GraphSnapshotBuffer {
    std::vector<uint8_t> bytes;
    std::size_t position{};
    bool throw_on_transfer{};
};
bool graph_snapshot_write(void* raw, std::span<const uint8_t> bytes) {
    auto& buffer=*static_cast<GraphSnapshotBuffer*>(raw);
    if(buffer.throw_on_transfer)throw std::runtime_error("checkpoint write fault");
    buffer.bytes.insert(buffer.bytes.end(),bytes.begin(),bytes.end());return true;
}
bool graph_snapshot_read(void* raw, std::span<uint8_t> bytes) {
    auto& buffer=*static_cast<GraphSnapshotBuffer*>(raw);
    if(buffer.throw_on_transfer)throw std::runtime_error("checkpoint read fault");
    if(buffer.position>buffer.bytes.size() || bytes.size()>buffer.bytes.size()-buffer.position)return false;
    std::copy_n(buffer.bytes.begin()+static_cast<std::ptrdiff_t>(buffer.position),bytes.size(),bytes.begin());
    buffer.position+=bytes.size();return true;
}
void test_graph_checkpoint_preserves_exact_current_and_causal_context() {
    using Status=CausalDagEngine::CheckpointStatus;
    CausalDagEngine graph;
    const auto parent=identity();const auto child=identity(42,101,7);
    auto first=execution(parent,"checkpoint-parent","/bin/parent",200);
    first.parent_pid=0;first.parent_node_id.clear();first.risk_state=StateRisk::Compromised;first.is_critical_service=true;
    assert(graph.project_current_exec(parent,first,local_revision_id(first.id),200,250)==ExecProjectionStatus::kAdded);
    auto event=execution(child,"checkpoint-child","/bin/child",210);
    event.parent_pid=parent.host_pid;event.parent_node_id=graph.get_current_exec(parent)->process_entity_id;
    assert(graph.project_current_exec(child,event,local_revision_id(event.id),210,250)==ExecProjectionStatus::kAdded);
    const auto old_revision=local_revision_id(event.id);
    event.id="checkpoint-child-second";event.binary_path="/bin/changed";event.traversal_uncertainty=true;
    assert(graph.project_current_exec(child,event,local_revision_id(event.id),220,250)==ExecProjectionStatus::kUpdated);
    auto file=file_observation(child);ExecProjectionReservation reservation;
    assert(graph.prepare_observation(file,250,reservation)==ExecProjectionStatus::kAdded);
    assert(graph.commit_observation(reservation)==ExecProjectionStatus::kAdded);
    record_verified_exit(graph,child,400);
    const auto next=identity(43,102,7);auto pending=execution(next,"checkpoint-cancel","/bin/cancel",500);
    pending.parent_pid=0;pending.parent_node_id.clear();
    assert(graph.prepare_current_exec(next,pending,local_revision_id(pending.id),500,1000,reservation)==ExecProjectionStatus::kAdded);
    const auto consumed_token=reservation.token;
    GraphSnapshotBuffer blocked;
    assert(graph.write_checkpoint(graph_snapshot_write,&blocked,1<<20)==Status::kBusy && blocked.bytes.empty());
    graph.cancel_current_exec(reservation);
    uint64_t bytes{};assert(graph.checkpoint_bytes(1<<20,bytes)==Status::kOk);
    GraphSnapshotBuffer buffer;assert(graph.write_checkpoint(graph_snapshot_write,&buffer,1<<20)==Status::kOk);
    assert(buffer.bytes.size()==bytes);
    CausalDagEngine restored;
    assert(restored.restore_checkpoint(graph_snapshot_read,&buffer,bytes,1000)==Status::kOk);
    assert(restored.node_count()==graph.node_count() && restored.edge_count()==graph.edge_count());
    const auto current=restored.get_current_exec(child);assert(current);
    const auto node=restored.get_node(current->process_entity_id);assert(node);
    assert(node->binary_path=="/bin/changed" && node->exit_time_ns==400 && node->traversal_uncertainty);
    assert(node->host_pid==child.host_pid && node->birth_boottime_ns==child.birth_boottime_ns && node->mnt_ns_id==child.mount_namespace_id);
    assert(node->host_boot_uuid==child.host_boot_uuid && node->cgroup_uuid==child.cgroup_uuid);
    assert(node->parent_node_id==event.parent_node_id && node->parent_pid==parent.host_pid);
    const auto parent_node=restored.get_node(restored.get_current_exec(parent)->process_entity_id);assert(parent_node);
    assert(parent_node->risk_state==StateRisk::Compromised && parent_node->is_critical_service);
    CurrentExecRef lookup;
    assert(restored.lookup_exec_revision(child,old_revision,lookup)==ExecProjectionLookupStatus::kNotMaterialized);
    assert(!restored.get_node(old_revision) && !restored.get_node(current->immutable_revision_id));
    assert(restored.observation_history_status()==graph.observation_history_status());
    assert(restored.prepare_current_exec(next,pending,local_revision_id(pending.id),500,1000,reservation)==ExecProjectionStatus::kAdded);
    assert(reservation.token>consumed_token);restored.cancel_current_exec(reservation);
    GraphSnapshotBuffer rewritten;assert(restored.write_checkpoint(graph_snapshot_write,&rewritten,1<<20)==Status::kOk);
}
void test_graph_checkpoint_rejects_legacy_corruption_limits_and_future_state() {
    using Status=CausalDagEngine::CheckpointStatus;
    const auto process=identity();CausalDagEngine graph;
    auto event=execution(process,"checkpoint-control","/bin/control",200);event.parent_pid=0;event.parent_node_id.clear();
    assert(graph.project_current_exec(process,event,local_revision_id(event.id),200,250)==ExecProjectionStatus::kAdded);
    GraphSnapshotBuffer buffer;
    assert(graph.write_checkpoint(graph_snapshot_write,&buffer,1)==Status::kResourceLimit && buffer.bytes.empty());
    assert(graph.write_checkpoint(graph_snapshot_write,&buffer,1<<20)==Status::kOk);
    auto corrupted=buffer;corrupted.bytes[corrupted.bytes.size()-1]^=1;CausalDagEngine bad;
    assert(bad.restore_checkpoint(graph_snapshot_read,&corrupted,corrupted.bytes.size(),1000)==Status::kCorrupt);
    assert(bad.node_count()==0 && bad.edge_count()==0 && !bad.get_current_exec(process));
    assert(bad.project_current_exec(process,event,local_revision_id(event.id),200,250)==ExecProjectionStatus::kAdded);
    auto future=buffer;CausalDagEngine clock;
    assert(clock.restore_checkpoint(graph_snapshot_read,&future,future.bytes.size(),150)!=Status::kOk && clock.node_count()==0);
    auto truncated=buffer;truncated.bytes.pop_back();CausalDagEngine short_input;
    assert(short_input.restore_checkpoint(graph_snapshot_read,&truncated,truncated.bytes.size(),1000)!=Status::kOk && short_input.node_count()==0);
    auto trailing=buffer;trailing.bytes.push_back(0);CausalDagEngine extra;
    assert(extra.restore_checkpoint(graph_snapshot_read,&trailing,trailing.bytes.size(),1000)!=Status::kOk && extra.node_count()==0);
    CausalDagEngine legacy;assert(legacy.record_file_open(file_observation(process)));
    GraphSnapshotBuffer unsupported;
    assert(legacy.write_checkpoint(graph_snapshot_write,&unsupported,1<<20)==Status::kUnsupportedHistory);

    GraphSnapshotBuffer write_fault;write_fault.throw_on_transfer=true;
    assert(graph.write_checkpoint(graph_snapshot_write,&write_fault,1<<20)==Status::kCorrupt);
    auto read_fault=buffer;read_fault.throw_on_transfer=true;CausalDagEngine failed_read;
    assert(failed_read.restore_checkpoint(graph_snapshot_read,&read_fault,read_fault.bytes.size(),1000)==Status::kCorrupt);
    assert(failed_read.node_count()==0 && failed_read.edge_count()==0);
    auto allocation_fault=buffer;CausalDagEngine failed_allocation;
    allocation_failure_countdown.store(0,std::memory_order_relaxed);
    const auto allocation_status=failed_allocation.restore_checkpoint(graph_snapshot_read,&allocation_fault,allocation_fault.bytes.size(),1000);
    allocation_failure_countdown.store(-1,std::memory_order_relaxed);
    assert(allocation_status==Status::kAllocationFailure && failed_allocation.node_count()==0);
    assert(failed_allocation.project_current_exec(process,event,local_revision_id(event.id),200,250)==ExecProjectionStatus::kAdded);
}

void test_graph_checkpoint_checks_semantics_with_valid_checksum() {
    using Status=CausalDagEngine::CheckpointStatus;
    CausalDagEngine graph;
    for(const auto* id:{"graph-a","graph-b","graph-c"}){
        DagNode node;node.id=id;node.label=id;assert(graph.add_node(node));
    }
    assert(graph.add_edge("graph-a","graph-b",1.0,EdgeType::Transition));
    assert(graph.add_edge("graph-b","graph-c",1.0,EdgeType::Transition));
    GraphSnapshotBuffer original;
    assert(graph.write_checkpoint(graph_snapshot_write,&original,1<<20)==Status::kOk);
    auto read_u64=[](const auto& bytes,std::size_t at){
        assert(at+8<=bytes.size());uint64_t out{};
        for(std::size_t i=0;i<8;++i)out|=uint64_t(bytes[at+i])<<(8*i);
        return out;
    };
    auto skip_string=[&](const auto& bytes,std::size_t& at){
        const auto length=read_u64(bytes,at);at+=8;
        assert(length<=bytes.size()-at);at+=static_cast<std::size_t>(length);
    };
    auto rehash=[](auto& buffer){
        const auto body=buffer.bytes.size()-32;std::array<uint8_t,32> digest{};
        blake3_hasher hasher;blake3_hasher_init(&hasher);
        blake3_hasher_update(&hasher,buffer.bytes.data(),body);
        blake3_hasher_finalize(&hasher,digest.data(),digest.size());
        std::copy(digest.begin(),digest.end(),buffer.bytes.begin()+static_cast<std::ptrdiff_t>(body));
    };
    auto refuses=[&](auto buffer){
        rehash(buffer);CausalDagEngine target;
        assert(target.restore_checkpoint(graph_snapshot_read,&buffer,buffer.bytes.size(),1000)==Status::kCorrupt);
        assert(target.node_count()==0 && target.edge_count()==0);
        DagNode control;control.id="fresh-control";assert(target.add_node(control));
    };
    std::array<std::size_t,3> id_start{},risk_start{};
    std::size_t at=66;
    for(std::size_t i=0;i<3;++i){
        id_start[i]=at+8;
        for(std::size_t field=0;field<6;++field)skip_string(original.bytes,at);
        risk_start[i]=at+48;at+=51;
    }
    auto duplicate=original;
    std::copy_n(duplicate.bytes.begin()+static_cast<std::ptrdiff_t>(id_start[0]),7,
                duplicate.bytes.begin()+static_cast<std::ptrdiff_t>(id_start[1]));refuses(duplicate);
    auto risk=original;risk.bytes[risk_start[0]]=255;refuses(risk);
    auto flag=original;flag.bytes[risk_start[0]+1]=2;refuses(flag);
    auto length=original;
    std::fill_n(length.bytes.begin()+66,8,255);refuses(length);
    skip_string(original.bytes,at);skip_string(original.bytes,at);at+=9;
    skip_string(original.bytes,at);
    const auto second_target=at+8;
    auto cycle=original;
    std::copy_n(cycle.bytes.begin()+static_cast<std::ptrdiff_t>(id_start[0]),7,
                cycle.bytes.begin()+static_cast<std::ptrdiff_t>(second_target));refuses(cycle);
    skip_string(original.bytes,at);at+=8;
    auto lineage=original;lineage.bytes[at]=static_cast<uint8_t>(EdgeType::Lineage);refuses(lineage);
}

void test_full_width_process_key_bytes_match_existing_contract() {
    CausalDagEngine graph;
    const auto maximum=std::numeric_limits<std::uint64_t>::max();
    std::array<ProcessIdentity,3> processes{
        identity(1,1,1),
        identity(std::numeric_limits<std::uint32_t>::max(),maximum-1,maximum),
        identity(std::numeric_limits<std::uint32_t>::max(),maximum-1,maximum-1)};
    processes[1].cgroup_uuid=std::to_string(maximum);
    processes[2].cgroup_uuid=std::to_string(maximum);
    for(std::size_t i=0;i<processes.size();++i){
        const auto& process=processes[i];
        auto event=execution(process,"full-width-key-"+std::to_string(i),"/bin/key",process.birth_boottime_ns);
        event.parent_pid=0;event.parent_node_id.clear();
        const auto expected="proc:v1:"+process.host_boot_uuid+":"+process.cgroup_uuid+":"+
            std::to_string(process.birth_boottime_ns)+":"+std::to_string(process.host_pid)+":"+
            std::to_string(process.mount_namespace_id);
        assert(graph.project_current_exec(process,event,local_revision_id(event.id),process.birth_boottime_ns,maximum)==ExecProjectionStatus::kAdded);
        const auto current=graph.get_current_exec(process);assert(current && current->process_entity_id==expected);
        const auto node=graph.get_node(expected);assert(node && node->host_pid==process.host_pid && node->mnt_ns_id==process.mount_namespace_id);
    }
    assert(graph.node_count()==processes.size());
}

}  // namespace

int main(int argc, char** argv) {
    const std::string selected = argc > 1 ? argv[1] : "all";
    if (selected == "all" || selected == "reexec")
        test_reexec_updates_one_entity_without_redirecting_history();
    if (selected == "all" || selected == "digest")
        test_packed_metadata_digest_matches_legacy_streaming_transcript();
    if (selected == "all" || selected == "validation")
        test_projection_duplicate_conflict_and_time_validation();
    if (selected == "all" || selected == "edges")
        test_projection_preserves_shared_entity_edges_critical_and_uncertainty();
    if (selected == "all" || selected == "risk")
        test_projection_risk_join_never_downgrades_compromise();
    if (selected == "all" || selected == "alias")
        test_projection_rejects_revision_id_equal_to_mutable_entity_id();
    if (selected == "all" || selected == "identity")
        test_projection_refuses_inconsistent_entity_at_canonical_key();
    if (selected == "all" || selected == "identity")
        test_full_width_process_key_bytes_match_existing_contract();
    if (selected == "all" || selected == "alias")
        test_projection_revision_ids_cannot_alias_dag_nodes();
    if (selected == "all" || selected == "lifecycle")
        test_projection_rejects_exit_and_distinguishes_complete_anchors();
    if (selected == "all" || selected == "capacity")
        test_projection_at_capacity_updates_existing_but_refuses_new_anchor();
    if (selected == "all" || selected == "transaction")
        test_projection_reservation_cancel_atomic_commit_and_exclusion();
    if (selected == "all" || selected == "allocation")
        test_projection_prepare_allocation_failures_do_not_publish();
    if (selected == "all" || selected == "observations")
        test_socket_file_observation_reservations_are_atomic_and_bounded_history();
    if (selected == "all" || selected == "initial_fork")
        test_initial_fork_reserves_new_source_and_child_adjacency();
    if (selected == "all" || selected == "lifecycle_observation")
        test_lifecycle_observation_fork_credential_exit_reservations();
    if (selected == "all" || selected == "retirement")
        test_projection_retirement_guard_and_auxiliary_cleanup();
    if (selected == "all" || selected == "retirement_safety")
        test_projection_retirement_refuses_dependencies_and_critical_closure();
    if (selected == "all" || selected == "retirement_capacity")
        test_projection_retirement_reuses_capacity_for_distinct_anchors();
    if (selected == "all" || selected == "storage")
        test_storage_accounting_tracks_categories_and_pending_reservations();
    if (selected == "all" || selected == "validation" || selected == "storage" || selected == "boundary")
        test_boundary_contract_4096_byte_assertions();
    if (selected == "all" || selected == "checkpoint") {
        test_graph_checkpoint_preserves_exact_current_and_causal_context();
        test_graph_checkpoint_rejects_legacy_corruption_limits_and_future_state();
        test_graph_checkpoint_checks_semantics_with_valid_checksum();
    }
    if (selected != "all" && selected != "reexec" && selected != "digest" &&
        selected != "validation" && selected != "boundary" &&
        selected != "edges" && selected != "risk" && selected != "alias" &&
        selected != "identity" && selected != "lifecycle" && selected != "capacity" &&
        selected != "transaction" && selected != "allocation" && selected != "observations" &&
        selected != "lifecycle_observation" && selected != "initial_fork" &&
        selected != "retirement" && selected != "retirement_safety" &&
        selected != "retirement_capacity" && selected != "storage" && selected != "checkpoint") {
        std::cerr << "unknown process projection test case: " << selected << '\n';
        return 2;
    }
    std::cout << "process projection tests: PASS\n";
}
