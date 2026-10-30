#include "kargus/assess/dag_engine.hpp"
#include "kargus/assess/file_open.hpp"
#include "blake3.h"

#include <cassert>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>
#include <utility>
#include <algorithm>

using namespace kargus::assess;

namespace {

ProcessIdentity identity(std::uint32_t pid = 41, std::uint64_t birth = 100,
                         std::uint64_t mnt = 7) {
    return {"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "7001", birth, pid, mnt};
}

NodeId local_revision_id(const NodeId& signed_event_id) {
    return std::string(CausalDagEngine::EXEC_REVISION_ID_PREFIX) + signed_event_id;
}

DagNode execution(const ProcessIdentity& process, std::string event_id,
                  std::string binary, std::uint64_t event_time,
                  std::string label = "exec",
                  std::string parent_node_id = "parent-revision-from-archive",
                  std::uint32_t parent_pid = 11,
                  std::uint32_t uid = 1000) {
    DagNode node;
    node.id = std::move(event_id);
    node.label = std::move(label);
    node.birth_boottime_ns = process.birth_boottime_ns;
    node.host_pid = process.host_pid;
    node.uid = uid;
    node.binary_path = std::move(binary);
    node.parent_pid = parent_pid;
    node.parent_node_id = std::move(parent_node_id);
    node.host_boot_uuid = process.host_boot_uuid;
    node.cgroup_uuid = process.cgroup_uuid;
    node.mnt_ns_id = process.mount_namespace_id;
    node.traversal_uncertainty = false;
    return node;
}

void project_process(CausalDagEngine& dag, const ProcessIdentity& process,
    const std::string& event_id, uint64_t event_time_ns, uint64_t trusted_now_ns,
    bool critical = false, std::string parent_node_id = {}, uint32_t parent_pid = 0) {
    auto event = execution(process, event_id, "/bin/challenger-fixture", event_time_ns,
                           "exec", std::move(parent_node_id), parent_pid);
    event.is_critical_service = critical;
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

struct MultiIdentityRetirementGuard {
    std::vector<std::pair<ProcessIdentity, uint64_t>> allowed;
    std::size_t calls{0};

    bool check(const ProcessIdentity& id, uint64_t exit_ns) {
        ++calls;
        for (const auto& [allowed_id, allowed_exit] : allowed) {
            if (allowed_id == id && allowed_exit == exit_ns) {
                return true;
            }
        }
        return false;
    }
};

bool multi_identity_guard(void* raw, const ProcessIdentity& identity, uint64_t expected_exit_ns) {
    auto& guard = *static_cast<MultiIdentityRetirementGuard*>(raw);
    return guard.check(identity, expected_exit_ns);
}

struct SnapshotBuffer {
    std::vector<uint8_t> bytes;
    std::size_t position{};
};
bool snapshot_write(void* raw, std::span<const uint8_t> bytes) {
    auto& buf = *static_cast<SnapshotBuffer*>(raw);
    buf.bytes.insert(buf.bytes.end(), bytes.begin(), bytes.end());
    return true;
}
bool snapshot_read(void* raw, std::span<uint8_t> bytes) {
    auto& buf = *static_cast<SnapshotBuffer*>(raw);
    if (buf.position + bytes.size() > buf.bytes.size()) return false;
    std::copy_n(buf.bytes.data() + buf.position, bytes.size(), bytes.data());
    buf.position += bytes.size();
    return true;
}

} // namespace

// ============================================================================
// F8 CONTRACT MAXIMUMS & EXACT BOUNDARY TESTS
// ============================================================================

void test_f8_exact_4096_boundary_add_node() {
    std::cout << "Running test_f8_exact_4096_boundary_add_node...\n";
    CausalDagEngine dag;

    // Test label size exact boundaries: 0, 1, 4095, 4096
    for (size_t s : {0UL, 1UL, 4095UL, 4096UL}) {
        DagNode node;
        node.id = "exact-label-" + std::to_string(s);
        node.label.assign(s, 'A' + static_cast<char>(s % 26));
        node.binary_path = "/usr/bin/test";
        assert(dag.add_node(node));
        assert(dag.has_node(node.id));
        const auto stored = dag.get_node(node.id);
        assert(stored.has_value());
        assert(stored->label.size() == s);
        if (s == 4096) {
            // Verify byte content preservation
            for (size_t i = 0; i < 4096; ++i) {
                assert(stored->label[i] == static_cast<char>('A' + (4096 % 26)));
            }
        }
    }

    // Test binary_path size exact boundaries: 1, 4095, 4096
    for (size_t s : {1UL, 4095UL, 4096UL}) {
        DagNode node;
        node.id = "exact-path-" + std::to_string(s);
        node.label = "test-label";
        node.binary_path.assign(s, 'P');
        assert(dag.add_node(node));
        assert(dag.has_node(node.id));
        const auto stored = dag.get_node(node.id);
        assert(stored.has_value());
        assert(stored->binary_path.size() == s);
    }

    // Test both label=4096 AND binary_path=4096 on the same node
    {
        DagNode dual_node;
        dual_node.id = "dual-4096-node";
        dual_node.label.assign(4096, 'L');
        dual_node.binary_path.assign(4096, 'B');
        dual_node.parent_node_id.assign(512, 'P'); // max parent id
        assert(dag.add_node(dual_node));
        const auto stored = dag.get_node(dual_node.id);
        assert(stored.has_value());
        assert(stored->label.size() == 4096);
        assert(stored->binary_path.size() == 4096);
        assert(stored->parent_node_id.size() == 512);
    }
    std::cout << "  -> PASS\n";
}

void test_f8_4097_typed_refusal_add_node() {
    std::cout << "Running test_f8_4097_typed_refusal_add_node...\n";
    CausalDagEngine dag;

    // Label length 4097 rejected with ResourceLimit
    DagNode over_label;
    over_label.id = "over-label";
    over_label.label.assign(4097, 'X');
    over_label.binary_path = "/bin/test";
    assert(!dag.add_node(over_label));
    assert(dag.last_observation_failure() == ObservationAdmissionFailure::ResourceLimit);
    assert(!dag.has_node(over_label.id));

    // Binary path length 4097 rejected with ResourceLimit
    DagNode over_path;
    over_path.id = "over-path";
    over_path.label = "valid-label";
    over_path.binary_path.assign(4097, 'Y');
    assert(!dag.add_node(over_path));
    assert(dag.last_observation_failure() == ObservationAdmissionFailure::ResourceLimit);
    assert(!dag.has_node(over_path.id));

    // Parent node id length 513 rejected with ResourceLimit
    DagNode over_parent;
    over_parent.id = "over-parent";
    over_parent.label = "valid-label";
    over_parent.binary_path = "/bin/test";
    over_parent.parent_node_id.assign(513, 'Z');
    assert(!dag.add_node(over_parent));
    assert(dag.last_observation_failure() == ObservationAdmissionFailure::ResourceLimit);
    assert(!dag.has_node(over_parent.id));

    // Massive sizes: stress against buffer overrun or allocation failure
    for (size_t giant : {8192UL, 65536UL, 1000000UL}) {
        DagNode giant_label;
        giant_label.id = "giant-label-" + std::to_string(giant);
        giant_label.label.assign(giant, 'G');
        giant_label.binary_path = "/bin/test";
        assert(!dag.add_node(giant_label));
        assert(dag.last_observation_failure() == ObservationAdmissionFailure::ResourceLimit);

        DagNode giant_path;
        giant_path.id = "giant-path-" + std::to_string(giant);
        giant_path.label = "valid";
        giant_path.binary_path.assign(giant, 'H');
        assert(!dag.add_node(giant_path));
        assert(dag.last_observation_failure() == ObservationAdmissionFailure::ResourceLimit);
    }

    // Post-failure integrity: verify DAG accepts normal node after all rejections
    DagNode healthy;
    healthy.id = "healthy-after-rejections";
    healthy.label = "healthy";
    healthy.binary_path = "/bin/ls";
    assert(dag.add_node(healthy));
    assert(dag.has_node(healthy.id));
    std::cout << "  -> PASS\n";
}

void test_f8_prepare_and_project_current_exec_boundaries() {
    std::cout << "Running test_f8_prepare_and_project_current_exec_boundaries...\n";
    CausalDagEngine dag;
    const auto proc = identity(10, 100, 1);

    // Exact 4096 byte binary_path in prepare_current_exec: PASS
    {
        auto event = execution(proc, "exact-exec-4096", std::string(4096, 'b'), 200, "exec", "parent", 1);
        ExecProjectionReservation res{};
        assert(dag.prepare_current_exec(proc, event, local_revision_id(event.id), 200, 250, res) == ExecProjectionStatus::kAdded);
        dag.cancel_current_exec(res);
    }

    // Exact 4096 byte binary_path in project_current_exec: PASS
    {
        auto event = execution(proc, "exact-project-4096", std::string(4096, 'b'), 200, "exec", "parent", 1);
        assert(dag.project_current_exec(proc, event, local_revision_id(event.id), 200, 250) == ExecProjectionStatus::kAdded);
        const auto exec = dag.get_current_exec(proc);
        assert(exec.has_value());
    }

    // 4097 byte binary_path in prepare_current_exec: Typed refusal kResourceLimit
    {
        auto event = execution(proc, "over-exec-4097", std::string(4097, 'b'), 300, "exec", "parent", 1);
        ExecProjectionReservation res{};
        assert(dag.prepare_current_exec(proc, event, local_revision_id(event.id), 300, 350, res) == ExecProjectionStatus::kResourceLimit);
    }

    // 4097 byte binary_path in project_current_exec: Typed refusal kResourceLimit
    {
        auto event = execution(proc, "over-project-4097", std::string(4097, 'b'), 300, "exec", "parent", 1);
        assert(dag.project_current_exec(proc, event, local_revision_id(event.id), 300, 350) == ExecProjectionStatus::kResourceLimit);
    }

    // 4097 byte label in prepare_current_exec: Typed refusal kResourceLimit
    {
        auto event = execution(proc, "over-label-exec", "/bin/test", 300, std::string(4097, 'L'), "parent", 1);
        ExecProjectionReservation res{};
        assert(dag.prepare_current_exec(proc, event, local_revision_id(event.id), 300, 350, res) == ExecProjectionStatus::kResourceLimit);
    }

    // 4097 byte label in project_current_exec: Typed refusal kResourceLimit
    {
        auto event = execution(proc, "over-label-proj", "/bin/test", 300, std::string(4097, 'L'), "parent", 1);
        assert(dag.project_current_exec(proc, event, local_revision_id(event.id), 300, 350) == ExecProjectionStatus::kResourceLimit);
    }

    // 513 byte parent_node_id in project_current_exec: Typed refusal kResourceLimit
    {
        auto event = execution(proc, "over-parent-proj", "/bin/test", 300, "exec", std::string(513, 'P'), 1);
        assert(dag.project_current_exec(proc, event, local_revision_id(event.id), 300, 350) == ExecProjectionStatus::kResourceLimit);
    }

    // Giant 65536 byte binary path: Typed refusal kResourceLimit without crash
    {
        auto event = execution(proc, "giant-path-exec", std::string(65536, 'G'), 300, "exec", "parent", 1);
        assert(dag.project_current_exec(proc, event, local_revision_id(event.id), 300, 350) == ExecProjectionStatus::kResourceLimit);
    }
    std::cout << "  -> PASS\n";
}

void test_f8_file_open_observation_boundaries() {
    std::cout << "Running test_f8_file_open_observation_boundaries...\n";
    CausalDagEngine dag;
    const auto proc = identity(25, 100, 1);

    // First project the process
    project_process(dag, proc, "proc-for-file", 200, 250);

    // Exact 4096 byte file path: PASS
    {
        ParsedFileOpen fo{};
        fo.host_boot_uuid = proc.host_boot_uuid;
        fo.cgroup_uuid = proc.cgroup_uuid;
        fo.birth_time_ns = proc.birth_boottime_ns;
        fo.host_pid = proc.host_pid;
        fo.mnt_ns_id = proc.mount_namespace_id;
        fo.event_time_ns = 210;
        fo.observed_time_ns = 211;
        fo.receive_time_ns = 212;
        fo.process_time_ns = 213;
        fo.validity_time_ns = 300;
        fo.inode = 12345;
        fo.file_path.assign(4096, 'f');

        ExecProjectionReservation res{};
        assert(dag.prepare_observation(fo, 220, res) == ExecProjectionStatus::kAdded);
        assert(dag.commit_observation(res) == ExecProjectionStatus::kAdded);
    }

    // 4097 byte file path: Typed refusal kResourceLimit
    {
        ParsedFileOpen fo_over{};
        fo_over.host_boot_uuid = proc.host_boot_uuid;
        fo_over.cgroup_uuid = proc.cgroup_uuid;
        fo_over.birth_time_ns = proc.birth_boottime_ns;
        fo_over.host_pid = proc.host_pid;
        fo_over.mnt_ns_id = proc.mount_namespace_id;
        fo_over.event_time_ns = 230;
        fo_over.observed_time_ns = 231;
        fo_over.receive_time_ns = 232;
        fo_over.process_time_ns = 233;
        fo_over.validity_time_ns = 300;
        fo_over.inode = 12346;
        fo_over.file_path.assign(4097, 'f');

        ExecProjectionReservation res{};
        assert(dag.prepare_observation(fo_over, 240, res) == ExecProjectionStatus::kResourceLimit);
    }
    std::cout << "  -> PASS\n";
}

void test_f8_snapshot_serialization_4096_preservation() {
    std::cout << "Running test_f8_snapshot_serialization_4096_preservation...\n";
    using Status = CausalDagEngine::CheckpointStatus;
    CausalDagEngine dag;
    const auto proc = identity(33, 100, 1);

    auto event = execution(proc, "snap-exec", std::string(4096, 'B'), 200, std::string(4096, 'L'), "parent", 1);
    assert(dag.project_current_exec(proc, event, local_revision_id(event.id), 200, 250) == ExecProjectionStatus::kAdded);

    uint64_t bytes{};
    assert(dag.checkpoint_bytes(1 << 22, bytes) == Status::kOk);
    SnapshotBuffer buffer;
    assert(dag.write_checkpoint(snapshot_write, &buffer, 1 << 22) == Status::kOk);
    assert(buffer.bytes.size() == bytes);

    // Restore into fresh DAG
    CausalDagEngine restored_dag;
    buffer.position = 0;
    assert(restored_dag.restore_checkpoint(snapshot_read, &buffer, bytes, 250) == Status::kOk);
    const auto current = restored_dag.get_current_exec(proc);
    assert(current.has_value());
    const auto restored_node = restored_dag.get_node(current->process_entity_id);
    assert(restored_node.has_value());
    assert(restored_node->label.size() == 4096);
    assert(restored_node->binary_path.size() == 4096);
    assert(restored_node->label == std::string(4096, 'L'));
    assert(restored_node->binary_path == std::string(4096, 'B'));
    std::cout << "  -> PASS\n";
}

// ============================================================================
// F9 EXIT RETIREMENT & PARENT RE-EVALUATION TESTS
// ============================================================================

void test_f9_parent_held_while_child_active_then_retired_on_child_exit() {
    std::cout << "Running test_f9_parent_held_while_child_active_then_retired_on_child_exit...\n";
    CausalDagEngine dag;
    const auto parent = identity(100, 1000, 1);
    const auto child = identity(101, 1050, 1);

    // 1. Project parent
    project_process(dag, parent, "parent-exec", 1000, 1100);
    const auto parent_id = dag.get_current_exec(parent)->process_entity_id;
    assert(dag.has_node(parent_id));

    // 2. Project child with parent_node_id = parent_id
    project_process(dag, child, "child-exec", 1050, 1100, false, parent_id, parent.host_pid);
    const auto child_id = dag.get_current_exec(child)->process_entity_id;
    assert(dag.has_node(child_id));
    assert(dag.node_count() == 2);
    assert(dag.edge_count() >= 1);

    // 3. Record verified exit for parent at t = 1200
    record_verified_exit(dag, parent, 1200);

    // 4. Attempt to retire parent exit while child is STILL ACTIVE
    MultiIdentityRetirementGuard guard;
    guard.allowed.push_back({parent, 1200});
    guard.allowed.push_back({child, 1300});

    const auto parent_retire_status = dag.retire_archived_exit(parent, 1200, multi_identity_guard, &guard);
    // MUST be refused with kPinnedOrDependent because child is alive!
    assert(parent_retire_status == ProjectionRetirementStatus::kPinnedOrDependent);
    assert(dag.has_node(parent_id));
    assert(dag.has_node(child_id));
    assert(dag.node_count() == 2);

    // 5. Child now exits at t = 1300
    record_verified_exit(dag, child, 1300);

    // 6. Retire child exit
    const auto child_retire_status = dag.retire_archived_exit(child, 1300, multi_identity_guard, &guard);
    assert(child_retire_status == ProjectionRetirementStatus::kRetired);

    // 7. EMPIRICAL VERIFICATION:
    // Child retirement must have triggered parent re-evaluation!
    // Since child is gone and parent has no other pins/dependents, PARENT MUST BE RETIRED!
    assert(!dag.has_node(child_id));
    assert(!dag.has_node(parent_id));
    assert(dag.node_count() == 0);
    assert(!dag.get_current_exec(parent).has_value());
    assert(!dag.get_current_exec(child).has_value());
    assert(dag.edge_count() == 0);

    // Verify both guard checks were called
    assert(guard.calls >= 2);
    std::cout << "  -> PASS (Parent held while child active, immediately retired upon child exit: node_count=0)\n";
}

void test_f9_fanout_multiple_children_retires_only_when_last_child_exits() {
    std::cout << "Running test_f9_fanout_multiple_children_retires_only_when_last_child_exits...\n";
    CausalDagEngine dag;
    const auto parent = identity(200, 2000, 1);
    const auto child1 = identity(201, 2010, 1);
    const auto child2 = identity(202, 2020, 1);
    const auto child3 = identity(203, 2030, 1);

    project_process(dag, parent, "parent-fanout", 2000, 2100);
    const auto parent_id = dag.get_current_exec(parent)->process_entity_id;

    project_process(dag, child1, "child1-fanout", 2010, 2100, false, parent_id, parent.host_pid);
    project_process(dag, child2, "child2-fanout", 2020, 2100, false, parent_id, parent.host_pid);
    project_process(dag, child3, "child3-fanout", 2030, 2100, false, parent_id, parent.host_pid);

    const auto c1_id = dag.get_current_exec(child1)->process_entity_id;
    const auto c2_id = dag.get_current_exec(child2)->process_entity_id;
    const auto c3_id = dag.get_current_exec(child3)->process_entity_id;
    assert(dag.node_count() == 4);

    // Parent exits first at t = 2100
    record_verified_exit(dag, parent, 2100);

    MultiIdentityRetirementGuard guard;
    guard.allowed.push_back({parent, 2100});
    guard.allowed.push_back({child1, 2200});
    guard.allowed.push_back({child2, 2300});
    guard.allowed.push_back({child3, 2400});

    // Attempt parent retirement: refused
    assert(dag.retire_archived_exit(parent, 2100, multi_identity_guard, &guard) ==
           ProjectionRetirementStatus::kPinnedOrDependent);

    // Child 1 exits at t = 2200 and retires
    record_verified_exit(dag, child1, 2200);
    assert(dag.retire_archived_exit(child1, 2200, multi_identity_guard, &guard) ==
           ProjectionRetirementStatus::kRetired);
    // Child 1 retired, but Child 2 and Child 3 are still active!
    // Parent MUST NOT retire!
    assert(!dag.has_node(c1_id));
    assert(dag.has_node(parent_id));
    assert(dag.has_node(c2_id));
    assert(dag.has_node(c3_id));
    assert(dag.node_count() == 3);

    // Child 2 exits at t = 2300 and retires
    record_verified_exit(dag, child2, 2300);
    assert(dag.retire_archived_exit(child2, 2300, multi_identity_guard, &guard) ==
           ProjectionRetirementStatus::kRetired);
    // Child 2 retired, Child 3 still active!
    // Parent MUST NOT retire!
    assert(!dag.has_node(c2_id));
    assert(dag.has_node(parent_id));
    assert(dag.has_node(c3_id));
    assert(dag.node_count() == 2);

    // Child 3 exits at t = 2400 and retires
    record_verified_exit(dag, child3, 2400);
    assert(dag.retire_archived_exit(child3, 2400, multi_identity_guard, &guard) ==
           ProjectionRetirementStatus::kRetired);
    // Child 3 retired! Now all 3 children are gone.
    // Parent re-evaluation MUST retire parent!
    assert(!dag.has_node(c3_id));
    assert(!dag.has_node(parent_id));
    assert(dag.node_count() == 0);
    std::cout << "  -> PASS (Parent survived partial child exits, retired when last child exited)\n";
}

void test_f9_multi_generation_cascade() {
    std::cout << "Running test_f9_multi_generation_cascade...\n";
    CausalDagEngine dag;
    const auto grandparent = identity(300, 3000, 1);
    const auto parent = identity(301, 3010, 1);
    const auto child = identity(302, 3020, 1);

    project_process(dag, grandparent, "grandparent", 3000, 3100);
    const auto gp_id = dag.get_current_exec(grandparent)->process_entity_id;

    project_process(dag, parent, "parent", 3010, 3100, false, gp_id, grandparent.host_pid);
    const auto p_id = dag.get_current_exec(parent)->process_entity_id;

    project_process(dag, child, "child", 3020, 3100, false, p_id, parent.host_pid);
    const auto c_id = dag.get_current_exec(child)->process_entity_id;
    assert(dag.node_count() == 3);

    // Grandparent exits at 3100, Parent exits at 3200, Child exits at 3300
    record_verified_exit(dag, grandparent, 3100);
    record_verified_exit(dag, parent, 3200);
    record_verified_exit(dag, child, 3300);

    MultiIdentityRetirementGuard guard;
    guard.allowed.push_back({grandparent, 3100});
    guard.allowed.push_back({parent, 3200});
    guard.allowed.push_back({child, 3300});

    // Grandparent attempt: fails (Parent is child)
    assert(dag.retire_archived_exit(grandparent, 3100, multi_identity_guard, &guard) ==
           ProjectionRetirementStatus::kPinnedOrDependent);

    // Parent attempt: fails (Child is child)
    assert(dag.retire_archived_exit(parent, 3200, multi_identity_guard, &guard) ==
           ProjectionRetirementStatus::kPinnedOrDependent);

    // Retire Child:
    // Child retires -> triggers Parent re-eval -> Parent retires -> triggers Grandparent re-eval -> Grandparent retires!
    assert(dag.retire_archived_exit(child, 3300, multi_identity_guard, &guard) ==
           ProjectionRetirementStatus::kRetired);

    assert(!dag.has_node(c_id));
    assert(!dag.has_node(p_id));
    assert(!dag.has_node(gp_id));
    assert(dag.node_count() == 0);
    assert(dag.edge_count() == 0);
    std::cout << "  -> PASS (3-generation cascade G -> P -> C completely retired)\n";
}

void test_f9_parent_not_exited_when_child_exits() {
    std::cout << "Running test_f9_parent_not_exited_when_child_exits...\n";
    CausalDagEngine dag;
    const auto parent = identity(400, 4000, 1);
    const auto child = identity(401, 4010, 1);

    // Parent is running (no exit recorded!)
    project_process(dag, parent, "parent-alive", 4000, 4100);
    const auto p_id = dag.get_current_exec(parent)->process_entity_id;

    project_process(dag, child, "child-short-lived", 4010, 4100, false, p_id, parent.host_pid);
    const auto c_id = dag.get_current_exec(child)->process_entity_id;

    // Child exits at 4050
    record_verified_exit(dag, child, 4050);

    MultiIdentityRetirementGuard guard;
    guard.allowed.push_back({child, 4050});
    guard.allowed.push_back({parent, 5000});

    // Retire child:
    assert(dag.retire_archived_exit(child, 4050, multi_identity_guard, &guard) ==
           ProjectionRetirementStatus::kRetired);
    assert(!dag.has_node(c_id));

    // Parent MUST remain in DAG because parent has not exited (exit_time_ns == 0)!
    assert(dag.has_node(p_id));
    assert(dag.node_count() == 1);
    const auto p_node = dag.get_node(p_id);
    assert(p_node.has_value());
    assert(p_node->exit_time_ns == 0);

    // Later parent exits at 5000
    record_verified_exit(dag, parent, 5000);
    assert(dag.retire_archived_exit(parent, 5000, multi_identity_guard, &guard) ==
           ProjectionRetirementStatus::kRetired);
    assert(!dag.has_node(p_id));
    assert(dag.node_count() == 0);
    std::cout << "  -> PASS (Active parent safely preserved when child exits)\n";
}

void test_f9_parent_recheck_fails_history_guard() {
    std::cout << "Running test_f9_parent_recheck_fails_history_guard...\n";
    CausalDagEngine dag;
    const auto parent = identity(500, 5000, 1);
    const auto child = identity(501, 5010, 1);

    project_process(dag, parent, "parent-guard-fail", 5000, 5100);
    const auto p_id = dag.get_current_exec(parent)->process_entity_id;

    project_process(dag, child, "child-guard-ok", 5010, 5100, false, p_id, parent.host_pid);
    const auto c_id = dag.get_current_exec(child)->process_entity_id;

    record_verified_exit(dag, parent, 5200);
    record_verified_exit(dag, child, 5250);

    // Configure guard: ONLY ALLOW CHILD, REJECT PARENT
    MultiIdentityRetirementGuard guard;
    guard.allowed.push_back({child, 5250});
    // parent NOT added to allowed

    // Retire child:
    assert(dag.retire_archived_exit(child, 5250, multi_identity_guard, &guard) ==
           ProjectionRetirementStatus::kRetired);

    // Child is retired:
    assert(!dag.has_node(c_id));

    // Parent re-evaluation failed history guard -> Parent MUST REMAIN IN DAG!
    assert(dag.has_node(p_id));
    assert(dag.node_count() == 1);
    std::cout << "  -> PASS (Parent preserved when history guard fails during re-evaluation)\n";
}

void test_f9_critical_parent_never_retired_by_child() {
    std::cout << "Running test_f9_critical_parent_never_retired_by_child...\n";
    CausalDagEngine dag;
    const auto parent = identity(600, 6000, 1);
    const auto child = identity(601, 6010, 1);

    // Parent is a critical service!
    project_process(dag, parent, "critical-parent", 6000, 6100, true);
    const auto p_id = dag.get_current_exec(parent)->process_entity_id;

    project_process(dag, child, "child-of-critical", 6010, 6100, false, p_id, parent.host_pid);
    const auto c_id = dag.get_current_exec(child)->process_entity_id;

    record_verified_exit(dag, parent, 6200);
    record_verified_exit(dag, child, 6250);

    MultiIdentityRetirementGuard guard;
    guard.allowed.push_back({parent, 6200});
    guard.allowed.push_back({child, 6250});

    // Parent direct retirement fails because it's critical service
    assert(dag.retire_archived_exit(parent, 6200, multi_identity_guard, &guard) ==
           ProjectionRetirementStatus::kPinnedOrDependent);

    // Child retirement also fails with kPinnedOrDependent because parent is critical service (critical closure invariant)
    assert(dag.retire_archived_exit(child, 6250, multi_identity_guard, &guard) ==
           ProjectionRetirementStatus::kPinnedOrDependent);
    assert(dag.has_node(c_id));
    assert(dag.has_node(p_id));
    assert(dag.node_count() == 2);
    std::cout << "  -> PASS (Critical service and its child closure correctly pinned from retirement)\n";
}

void test_f9_service_client_dependency_prevents_parent_retirement() {
    std::cout << "Running test_f9_service_client_dependency_prevents_parent_retirement...\n";
    CausalDagEngine dag;
    const auto parent = identity(700, 7000, 1);
    const auto child = identity(701, 7010, 1);

    project_process(dag, parent, "service-parent", 7000, 7100);
    const auto p_id = dag.get_current_exec(parent)->process_entity_id;

    project_process(dag, child, "service-child", 7010, 7100, false, p_id, parent.host_pid);
    const auto c_id = dag.get_current_exec(child)->process_entity_id;

    // External service client depends on parent
    DagNode client;
    client.id = "external-client-700";
    client.label = "client";
    assert(dag.add_node(client));
    assert(dag.add_service_dependency(client.id, p_id));

    record_verified_exit(dag, parent, 7200);
    record_verified_exit(dag, child, 7250);

    MultiIdentityRetirementGuard guard;
    guard.allowed.push_back({parent, 7200});
    guard.allowed.push_back({child, 7250});

    // Child retires:
    assert(dag.retire_archived_exit(child, 7250, multi_identity_guard, &guard) ==
           ProjectionRetirementStatus::kRetired);
    assert(!dag.has_node(c_id));

    // Parent re-evaluated, but client still has service dependence -> Parent MUST NOT RETIRE!
    assert(dag.has_node(p_id));
    assert(dag.has_node(client.id));
    assert(dag.node_count() == 2);
    std::cout << "  -> PASS (External service client dependency blocks parent retirement)\n";
}

int main() {
    std::cout << "============================================================\n";
    std::cout << " EMPIRICAL ADVERSARIAL CHALLENGER SUITE: MILESTONE 1 (F8 & F9)\n";
    std::cout << "============================================================\n";

    // F8 Suite
    test_f8_exact_4096_boundary_add_node();
    test_f8_4097_typed_refusal_add_node();
    test_f8_prepare_and_project_current_exec_boundaries();
    test_f8_file_open_observation_boundaries();
    test_f8_snapshot_serialization_4096_preservation();

    // F9 Suite
    test_f9_parent_held_while_child_active_then_retired_on_child_exit();
    test_f9_fanout_multiple_children_retires_only_when_last_child_exits();
    test_f9_multi_generation_cascade();
    test_f9_parent_not_exited_when_child_exits();
    test_f9_parent_recheck_fails_history_guard();
    test_f9_critical_parent_never_retired_by_child();
    test_f9_service_client_dependency_prevents_parent_retirement();

    std::cout << "============================================================\n";
    std::cout << " ALL ADVERSARIAL STRESS CHALLENGES PASSED EMPIRICALLY (12/12)\n";
    std::cout << "============================================================\n";
    return 0;
}
