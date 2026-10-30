// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.
// K-ARGUS Milestone 1 Adversarial Challenger Suite 2: Full Invariant Regression (F6, F8, F9 & Cross-Cutting)

#include "kargus/assess/dag_engine.hpp"
#include "kargus/assess/crdt.hpp"
#include "kargus/assess/file_open.hpp"
#include "kargus/assess/assessment_record.hpp"
#include "blake3.h"

#include <iostream>
#include <iomanip>
#include <vector>
#include <array>
#include <string>
#include <cassert>
#include <atomic>
#include <cstdlib>
#include <new>
#include <algorithm>
#include <span>

// ============================================================================
// Global Heap Allocation Tracking Harness (Interposition)
// ============================================================================
static std::atomic<size_t> g_alloc_count{0};
static std::atomic<size_t> g_alloc_bytes{0};
static std::atomic<bool> g_track_allocs{false};

void* operator new(size_t size) {
    if (g_track_allocs.load(std::memory_order_relaxed)) {
        g_alloc_count.fetch_add(1, std::memory_order_relaxed);
        g_alloc_bytes.fetch_add(size, std::memory_order_relaxed);
    }
    void* p = std::malloc(size);
    if (!p) throw std::bad_alloc();
    return p;
}

void* operator new[](size_t size) {
    if (g_track_allocs.load(std::memory_order_relaxed)) {
        g_alloc_count.fetch_add(1, std::memory_order_relaxed);
        g_alloc_bytes.fetch_add(size, std::memory_order_relaxed);
    }
    void* p = std::malloc(size);
    if (!p) throw std::bad_alloc();
    return p;
}

void operator delete(void* p) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete(void* p, size_t) noexcept { std::free(p); }
void operator delete[](void* p, size_t) noexcept { std::free(p); }

struct AllocScope {
    AllocScope() {
        g_alloc_count.store(0, std::memory_order_relaxed);
        g_alloc_bytes.store(0, std::memory_order_relaxed);
        g_track_allocs.store(true, std::memory_order_relaxed);
    }
    ~AllocScope() {
        g_track_allocs.store(false, std::memory_order_relaxed);
    }
    [[nodiscard]] size_t count() const { return g_alloc_count.load(std::memory_order_relaxed); }
    [[nodiscard]] size_t bytes() const { return g_alloc_bytes.load(std::memory_order_relaxed); }
};

static size_t g_pass = 0;
static size_t g_fail = 0;

#define CHK_ASSERT(cond, msg) \
    do { \
        if (cond) { \
            g_pass++; \
            std::cout << "  [PASS] " << msg << "\n"; \
        } else { \
            g_fail++; \
            std::cerr << "  [FAIL] " << msg << " (line " << __LINE__ << ")\n"; \
        } \
    } while (0)

using namespace kargus::assess;

// Helper: Process identity
static ProcessIdentity identity(std::uint32_t pid = 41, std::uint64_t birth = 100,
                                std::uint64_t mnt = 7) {
    return {"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "7001", birth, pid, mnt};
}

static NodeId local_revision_id(const NodeId& signed_event_id) {
    return std::string(CausalDagEngine::EXEC_REVISION_ID_PREFIX) + signed_event_id;
}

static DagNode execution(const ProcessIdentity& process, std::string event_id,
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

static void project_process(CausalDagEngine& dag, const ProcessIdentity& process,
                            const std::string& event_id, uint64_t event_time_ns, uint64_t trusted_now_ns,
                            bool critical = false, std::string parent_node_id = {}, uint32_t parent_pid = 0) {
    auto event = execution(process, event_id, "/bin/challenger-fixture", event_time_ns,
                           "exec", std::move(parent_node_id), parent_pid);
    event.is_critical_service = critical;
    assert(dag.project_current_exec(process, event, local_revision_id(event.id),
        event_time_ns, trusted_now_ns) == ExecProjectionStatus::kAdded);
}

static void record_verified_exit(CausalDagEngine& dag, const ProcessIdentity& process,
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

static bool multi_identity_guard(void* raw, const ProcessIdentity& identity, uint64_t expected_exit_ns) {
    auto& guard = *static_cast<MultiIdentityRetirementGuard*>(raw);
    return guard.check(identity, expected_exit_ns);
}

struct SnapshotBuffer {
    std::vector<uint8_t> bytes;
    std::size_t position{0};
    bool throw_on_write{false};
    bool throw_on_read{false};
};

static bool snapshot_write(void* raw, std::span<const uint8_t> bytes) {
    auto& buffer = *static_cast<SnapshotBuffer*>(raw);
    if (buffer.throw_on_write) return false;
    buffer.bytes.insert(buffer.bytes.end(), bytes.begin(), bytes.end());
    return true;
}

static bool snapshot_read(void* raw, std::span<uint8_t> bytes) {
    auto& buffer = *static_cast<SnapshotBuffer*>(raw);
    if (buffer.throw_on_read) return false;
    if (buffer.position + bytes.size() > buffer.bytes.size()) return false;
    std::copy_n(buffer.bytes.begin() + static_cast<std::ptrdiff_t>(buffer.position),
                bytes.size(), bytes.begin());
    buffer.position += bytes.size();
    return true;
}

// ============================================================================
// SUITE 1: F6 CRDT Capacity Saturation & Epistemic Invariants
// ============================================================================
void run_f6_adversarial_suite() {
    std::cout << "\n============================================================\n";
    std::cout << " [CHALLENGE SUITE 1] F6 CRDT Capacity Saturation Invariants\n";
    std::cout << "============================================================\n";

    // 1. Vector Clock Exact 256 Capacity & Saturation
    {
        DottedVersionVector dvv;
        for (size_t i = 0; i < DottedVersionVector::MAX_VECTOR_CLOCK_ENTRIES; ++i) {
            std::string rep = "node-" + std::to_string(i);
            CRDTStatus st = dvv.add_dot({rep, 1});
            assert(st == CRDTStatus::Success);
        }
        CHK_ASSERT(dvv.vector_clock().size() == 256, "DVV clock holds exactly 256 entries");

        // 257th entry must return typed CapacityExhausted
        CRDTStatus st_over = dvv.add_dot({"node-overflow", 1});
        CHK_ASSERT(st_over == CRDTStatus::CapacityExhausted, "257th replica returns CapacityExhausted");
        CHK_ASSERT(dvv.vector_clock().size() == 256, "DVV clock size strictly preserved at 256");

        // Advance existing replicas to sequence 2
        for (size_t i = 0; i < 256; i += 16) {
            std::string rep = "node-" + std::to_string(i);
            CRDTStatus st_adv = dvv.add_dot({rep, 2});
            CHK_ASSERT(st_adv == CRDTStatus::Success, "advancing existing clock entry succeeds");
            CHK_ASSERT(dvv.vector_clock().at(rep) == 2, "advanced clock entry matches sequence 2");
        }
        CHK_ASSERT(dvv.vector_clock().size() == 256, "clock size unchanged after advances");

        // Adding another new replica still rejected
        CHK_ASSERT(dvv.add_dot({"another-rep", 1}) == CRDTStatus::CapacityExhausted,
                   "another new replica rejected with CapacityExhausted");
    }

    // 2. Detached Dots Exact 1024 Limit & Cascade Invariants
    {
        DottedVersionVector dvv_gap;
        for (size_t s = 2; s <= 1025; ++s) {
            CRDTStatus st = dvv_gap.add_dot({"rep-gap", s});
            assert(st == CRDTStatus::Success);
        }
        CHK_ASSERT(dvv_gap.detached_dots().size() == 1024, "detached dots holds exactly 1024 entries");

        // 1025th dot returns CapacityExhausted
        CRDTStatus st_gap_over = dvv_gap.add_dot({"rep-gap", 1026});
        CHK_ASSERT(st_gap_over == CRDTStatus::CapacityExhausted, "1025th detached dot returns CapacityExhausted");
        CHK_ASSERT(dvv_gap.detached_dots().size() == 1024, "detached dots count capped at 1024");

        // Now add seq 1: triggers absorption cascade
        CRDTStatus st_cascade = dvv_gap.add_dot({"rep-gap", 1});
        CHK_ASSERT(st_cascade == CRDTStatus::Success, "missing dot 1 succeeds");
        CHK_ASSERT(dvv_gap.vector_clock().at("rep-gap") == 1025, "frontier moved to 1025");
        CHK_ASSERT(dvv_gap.detached_dots().empty(), "all 1024 detached dots absorbed");

        // Capacity is freed, can accept new detached dot
        CHK_ASSERT(dvv_gap.add_dot({"rep-gap", 1027}) == CRDTStatus::Success,
                   "new detached dot accepted after absorption");
        CHK_ASSERT(dvv_gap.detached_dots().size() == 1, "detached dots size is now 1");
    }

    // 3. Register Update Saturation, Sibling Degradation & Shield
    {
        EpistemicMultiValueRegister reg;
        for (size_t i = 0; i < 256; ++i) {
            std::string rep = "replica-" + std::to_string(i);
            CRDTStatus st = reg.update("target-service", "BENIGN", 0.95, 1000 + i, rep, 1);
            assert(st == CRDTStatus::Success);
        }
        CHK_ASSERT(reg.status() == EpistemicStatus::DEGRADED_UNRESOLVED,
                   "register status is DEGRADED_UNRESOLVED due to sibling explosion");

        // 257th update on new replica returns CapacityExhausted
        CRDTStatus st_257 = reg.update("target-service", "BENIGN", 0.95, 2000, "replica-256", 1);
        CHK_ASSERT(st_257 == CRDTStatus::CapacityExhausted, "257th update returns CapacityExhausted");
        CHK_ASSERT(reg.status() == EpistemicStatus::DEGRADED_UNRESOLVED, "status remains DEGRADED_UNRESOLVED");
        CHK_ASSERT(reg.conflict_mass() == 1.0, "conflict_mass is forced to 1.0");
        CHK_ASSERT(reg.is_shield_triggered(), "fail-closed shield is triggered");
    }

    // 4. Register Join Saturation Invariants
    {
        EpistemicMultiValueRegister reg_left;
        for (size_t i = 0; i < 180; ++i) {
            reg_left.update("t", "CLEAN", 0.9, 100 + i, "left-" + std::to_string(i), 1);
        }
        EpistemicMultiValueRegister reg_right;
        for (size_t i = 0; i < 180; ++i) {
            reg_right.update("t", "CLEAN", 0.9, 500 + i, "right-" + std::to_string(i), 1);
        }

        CRDTStatus join_st = CRDTStatus::Success;
        EpistemicMultiValueRegister joined = reg_left.join(reg_right, &join_st);
        CHK_ASSERT(join_st == CRDTStatus::CapacityExhausted, "360-replica join returns CapacityExhausted");
        CHK_ASSERT(joined.status() == EpistemicStatus::DEGRADED_UNRESOLVED, "joined status is DEGRADED_UNRESOLVED");
        CHK_ASSERT(joined.conflict_mass() == 1.0, "joined conflict_mass is 1.0");
        CHK_ASSERT(joined.is_shield_triggered(), "joined triggers fail-closed shield");
    }

    // 5. Malformed Input Typed Refusals
    {
        EpistemicMultiValueRegister reg;
        CHK_ASSERT(reg.update("t", "A", 0.5, 10, "rep", 0) == CRDTStatus::MalformedDot,
                   "sequence 0 returns MalformedDot");
        CHK_ASSERT(reg.update("t", "A", 0.5, 10, "", 1) == CRDTStatus::InvalidReplicaId,
                   "empty replica ID returns InvalidReplicaId");
        std::string over_rep(129, 'x');
        CHK_ASSERT(reg.update("t", "A", 0.5, 10, over_rep, 1) == CRDTStatus::InvalidReplicaId,
                   "oversized replica ID returns InvalidReplicaId");
        std::string over_target(513, 'y');
        CHK_ASSERT(reg.update(over_target, "A", 0.5, 10, "rep", 1) == CRDTStatus::CapacityExhausted,
                   "oversized target returns CapacityExhausted");
        std::string over_assertion(257, 'z');
        CHK_ASSERT(reg.update("t", over_assertion, 0.5, 10, "rep", 1) == CRDTStatus::CapacityExhausted,
                   "oversized assertion returns CapacityExhausted");
    }
}

// ============================================================================
// SUITE 2: F8 4,096-Byte Exact Boundary & Refusal Invariants
// ============================================================================
void run_f8_adversarial_suite() {
    std::cout << "\n============================================================\n";
    std::cout << " [CHALLENGE SUITE 2] F8 4,096-Byte Exact Boundary Invariants\n";
    std::cout << "============================================================\n";

    // 1. Exact 4096-byte label and binary path on add_node
    {
        CausalDagEngine dag;
        DagNode exact_node{};
        exact_node.id = "exact-node-4096";
        exact_node.label.assign(CausalDagEngine::MAX_EXEC_LABEL_BYTES, 'L');
        exact_node.binary_path.assign(CausalDagEngine::MAX_EXEC_BINARY_PATH_BYTES, 'P');
        assert(exact_node.label.size() == 4096);
        assert(exact_node.binary_path.size() == 4096);
        CHK_ASSERT(dag.add_node(exact_node), "exact 4096-byte node added successfully");
        CHK_ASSERT(dag.has_node(exact_node.id), "exact 4096-byte node exists in graph");

        // 2. 4097-byte label refused
        DagNode over_label{};
        over_label.id = "over-label-4097";
        over_label.label.assign(CausalDagEngine::MAX_EXEC_LABEL_BYTES + 1, 'L');
        over_label.binary_path = "/bin/app";
        CHK_ASSERT(!dag.add_node(over_label), "4097-byte label refused by add_node");
        CHK_ASSERT(dag.last_observation_failure() == ObservationAdmissionFailure::ResourceLimit,
                   "4097-byte label reports ResourceLimit failure");

        // 3. 4097-byte binary path refused
        DagNode over_path{};
        over_path.id = "over-path-4097";
        over_path.label = "app";
        over_path.binary_path.assign(CausalDagEngine::MAX_EXEC_BINARY_PATH_BYTES + 1, 'P');
        CHK_ASSERT(!dag.add_node(over_path), "4097-byte binary path refused by add_node");
        CHK_ASSERT(dag.last_observation_failure() == ObservationAdmissionFailure::ResourceLimit,
                   "4097-byte binary path reports ResourceLimit failure");
    }

    // 4. prepare_current_exec and project_current_exec exact boundaries
    {
        CausalDagEngine dag;
        const auto proc = identity(501, 1000, 7);

        auto exact_event = execution(proc, "prep-exact", std::string(4096, 'e'), 2000);
        ExecProjectionReservation res_exact{};
        CHK_ASSERT(dag.prepare_current_exec(proc, exact_event, local_revision_id(exact_event.id),
                                            2000, 2050, res_exact) == ExecProjectionStatus::kAdded,
                   "prepare_current_exec succeeds with exact 4096-byte binary");
        dag.cancel_current_exec(res_exact);

        auto over_event = execution(proc, "prep-over", std::string(4097, 'e'), 2000);
        ExecProjectionReservation res_over{};
        CHK_ASSERT(dag.prepare_current_exec(proc, over_event, local_revision_id(over_event.id),
                                            2000, 2050, res_over) == ExecProjectionStatus::kResourceLimit,
                   "prepare_current_exec returns kResourceLimit for 4097-byte binary");

        CHK_ASSERT(dag.project_current_exec(proc, exact_event, local_revision_id(exact_event.id),
                                            2000, 2050) == ExecProjectionStatus::kAdded,
                   "project_current_exec succeeds with exact 4096-byte binary");
        CHK_ASSERT(dag.project_current_exec(proc, over_event, local_revision_id(over_event.id),
                                            2001, 2050) == ExecProjectionStatus::kResourceLimit,
                   "project_current_exec returns kResourceLimit for 4097-byte binary");
    }

    // 5. File open observation boundaries (4096 pass, 4097 fail)
    {
        CausalDagEngine dag;
        const auto proc = identity(502, 1000, 7);
        project_process(dag, proc, "proc-for-file", 2100, 2150);

        ParsedFileOpen exact_file{};
        exact_file.host_boot_uuid = proc.host_boot_uuid;
        exact_file.cgroup_uuid = proc.cgroup_uuid;
        exact_file.birth_time_ns = proc.birth_boottime_ns;
        exact_file.host_pid = proc.host_pid;
        exact_file.mnt_ns_id = proc.mount_namespace_id;
        exact_file.event_time_ns = 2160;
        exact_file.observed_time_ns = 2161;
        exact_file.receive_time_ns = 2162;
        exact_file.process_time_ns = 2163;
        exact_file.validity_time_ns = 2300;
        exact_file.inode = 12345;
        exact_file.file_path.assign(4096, 'f');

        ExecProjectionReservation res_file{};
        CHK_ASSERT(dag.prepare_observation(exact_file, 2170, res_file) == ExecProjectionStatus::kAdded,
                   "prepare_observation with exact 4096-byte file path succeeds");

        ParsedFileOpen over_file = exact_file;
        over_file.event_time_ns = 2164;
        over_file.file_path.assign(4097, 'f');
        ExecProjectionReservation res_over_file{};
        CHK_ASSERT(dag.prepare_observation(over_file, 2170, res_over_file) == ExecProjectionStatus::kResourceLimit,
               "prepare_observation with 4097-byte file path refused with kResourceLimit");
    }

    // 6. Snapshot serialization preservation of 4096-byte node
    {
        using Status = CausalDagEngine::CheckpointStatus;
        CausalDagEngine dag;
        const auto proc = identity(503, 100, 7);

        auto event = execution(proc, "snap-exec", std::string(4096, 'B'), 200, std::string(4096, 'L'), "parent", 1);
        assert(dag.project_current_exec(proc, event, local_revision_id(event.id), 200, 250) == ExecProjectionStatus::kAdded);

        uint64_t bytes{};
        CHK_ASSERT(dag.checkpoint_bytes(1 << 22, bytes) == Status::kOk, "checkpoint_bytes calculated");
        SnapshotBuffer snap_buf;
        CHK_ASSERT(dag.write_checkpoint(snapshot_write, &snap_buf, 1 << 22) == Status::kOk,
                   "snapshot write with 4096-byte nodes succeeds");
        CausalDagEngine restored_dag;
        snap_buf.position = 0;
        CHK_ASSERT(restored_dag.restore_checkpoint(snapshot_read, &snap_buf, bytes, 250) == Status::kOk,
                   "snapshot read restores graph successfully");

        const auto current = restored_dag.get_current_exec(proc);
        CHK_ASSERT(current.has_value(), "restored current exec exists");
        CHK_ASSERT(restored_dag.has_node(current->process_entity_id), "restored DAG preserves process entity node");
        const auto restored_node = restored_dag.get_node(current->process_entity_id);
        CHK_ASSERT(restored_node.has_value(), "restored node lookup succeeds");
        CHK_ASSERT(restored_node->label.size() == 4096, "restored node label size is 4096");
        CHK_ASSERT(restored_node->binary_path.size() == 4096, "restored node binary_path size is 4096");
        CHK_ASSERT(restored_dag.node_count() == dag.node_count(), "restored DAG node count matches");
    }
}

// ============================================================================
// SUITE 3: F9 Exit Projection Retirement Lifecycle & Cascade Invariants
// ============================================================================
void run_f9_adversarial_suite() {
    std::cout << "\n============================================================\n";
    std::cout << " [CHALLENGE SUITE 3] F9 Exit Projection Retirement Lifecycle\n";
    std::cout << "============================================================\n";

    // 1. Basic Parent-Child: Parent held while child active, retired upon child exit
    {
        CausalDagEngine dag;
        const auto parent = identity(100, 1000, 1);
        const auto child  = identity(200, 1050, 1);

        project_process(dag, parent, "parent-exec-1", 1000, 1100);
        const auto parent_id = dag.get_current_exec(parent)->process_entity_id;
        assert(dag.has_node(parent_id));

        project_process(dag, child, "child-exec-1", 1050, 1100, false, parent_id, parent.host_pid);
        const auto child_id = dag.get_current_exec(child)->process_entity_id;
        assert(dag.has_node(child_id));

        CHK_ASSERT(dag.node_count() == 2, "graph contains parent and child (2 nodes)");

        // Parent exits at t=1200
        record_verified_exit(dag, parent, 1200);

        MultiIdentityRetirementGuard guard;
        guard.allowed.push_back({parent, 1200});
        guard.allowed.push_back({child, 1300});

        // Attempt parent retirement while child is active: MUST be kPinnedOrDependent
        ProjectionRetirementStatus st_p_busy = dag.retire_archived_exit(parent, 1200, multi_identity_guard, &guard);
        CHK_ASSERT(st_p_busy == ProjectionRetirementStatus::kPinnedOrDependent,
                   "parent retirement returned kPinnedOrDependent while child is active");
        CHK_ASSERT(dag.has_node(parent_id), "parent node safely preserved in graph");

        // Child exits at t=1300
        record_verified_exit(dag, child, 1300);

        // Child retires: MUST cascade to parent retirement
        ProjectionRetirementStatus st_c_ret = dag.retire_archived_exit(child, 1300, multi_identity_guard, &guard);
        CHK_ASSERT(st_c_ret == ProjectionRetirementStatus::kRetired, "child retirement returns kRetired");
        CHK_ASSERT(!dag.has_node(child_id), "child node removed from graph");
        CHK_ASSERT(!dag.has_node(parent_id), "parent node retired automatically via cascade");
        CHK_ASSERT(dag.node_count() == 0, "graph is completely empty (0 nodes)");
    }

    // 2. Fanout: 5 Children. Parent retires only when the LAST child exits and retires.
    {
        CausalDagEngine dag;
        const auto parent = identity(300, 2000, 1);
        project_process(dag, parent, "parent-fanout", 2000, 2100);
        const auto parent_id = dag.get_current_exec(parent)->process_entity_id;

        MultiIdentityRetirementGuard guard;
        guard.allowed.push_back({parent, 2500});

        std::vector<ProcessIdentity> children;
        std::vector<std::string> child_ids;
        for (int i = 0; i < 5; ++i) {
            auto ch = identity(310 + i, 2050 + i, 1);
            children.push_back(ch);
            project_process(dag, ch, "child-fanout-" + std::to_string(i), 2050 + i, 2100, false, parent_id, parent.host_pid);
            child_ids.push_back(dag.get_current_exec(ch)->process_entity_id);
            guard.allowed.push_back({ch, 2600 + static_cast<uint64_t>(i)});
        }
        CHK_ASSERT(dag.node_count() == 6, "fanout graph contains 1 parent + 5 children (6 nodes)");

        // Parent exits
        record_verified_exit(dag, parent, 2500);
        CHK_ASSERT(dag.retire_archived_exit(parent, 2500, multi_identity_guard, &guard) == ProjectionRetirementStatus::kPinnedOrDependent,
                   "parent retirement blocked by 5 active children");

        // Retire first 4 children
        for (int i = 0; i < 4; ++i) {
            record_verified_exit(dag, children[i], 2600 + i);
            CHK_ASSERT(dag.retire_archived_exit(children[i], 2600 + i, multi_identity_guard, &guard) == ProjectionRetirementStatus::kRetired,
                       "child " + std::to_string(i) + " retired");
            CHK_ASSERT(dag.has_node(parent_id), "parent STILL in graph while child 4 is active");
        }
        CHK_ASSERT(dag.node_count() == 2, "2 nodes remain: parent and child 4");

        // Now retire child 4 (the last child)
        record_verified_exit(dag, children[4], 2604);
        CHK_ASSERT(dag.retire_archived_exit(children[4], 2604, multi_identity_guard, &guard) == ProjectionRetirementStatus::kRetired,
                   "child 4 retired");
        CHK_ASSERT(!dag.has_node(parent_id), "parent automatically retired upon last child retirement");
        CHK_ASSERT(dag.node_count() == 0, "all 6 nodes cleanly retired from graph");
    }

    // 3. Deep 4-generation cascade: G -> P -> C -> GC
    {
        CausalDagEngine dag;
        const auto g  = identity(401, 3000, 1);
        const auto p  = identity(402, 3050, 1);
        const auto c  = identity(403, 3100, 1);
        const auto gc = identity(404, 3150, 1);

        project_process(dag, g, "g-node", 3000, 3100);
        const auto g_id = dag.get_current_exec(g)->process_entity_id;

        project_process(dag, p, "p-node", 3050, 3100, false, g_id, g.host_pid);
        const auto p_id = dag.get_current_exec(p)->process_entity_id;

        project_process(dag, c, "c-node", 3100, 3150, false, p_id, p.host_pid);
        const auto c_id = dag.get_current_exec(c)->process_entity_id;

        project_process(dag, gc, "gc-node", 3150, 3200, false, c_id, c.host_pid);
        const auto gc_id = dag.get_current_exec(gc)->process_entity_id;

        CHK_ASSERT(dag.node_count() == 4, "4-level chain has 4 nodes");

        // All exit
        record_verified_exit(dag, g, 3600);
        record_verified_exit(dag, p, 3650);
        record_verified_exit(dag, c, 3700);
        record_verified_exit(dag, gc, 3750);

        MultiIdentityRetirementGuard guard;
        guard.allowed.push_back({g, 3600});
        guard.allowed.push_back({p, 3650});
        guard.allowed.push_back({c, 3700});
        guard.allowed.push_back({gc, 3750});

        // Retiring G, P, or C directly fails with kPinnedOrDependent
        CHK_ASSERT(dag.retire_archived_exit(g, 3600, multi_identity_guard, &guard) == ProjectionRetirementStatus::kPinnedOrDependent,
                   "G blocked by active descendents");
        CHK_ASSERT(dag.retire_archived_exit(p, 3650, multi_identity_guard, &guard) == ProjectionRetirementStatus::kPinnedOrDependent,
                   "P blocked by active descendents");
        CHK_ASSERT(dag.retire_archived_exit(c, 3700, multi_identity_guard, &guard) == ProjectionRetirementStatus::kPinnedOrDependent,
                   "C blocked by active descendent GC");

        // Retiring GC triggers 4-level cascade: GC -> C -> P -> G
        CHK_ASSERT(dag.retire_archived_exit(gc, 3750, multi_identity_guard, &guard) == ProjectionRetirementStatus::kRetired,
                   "GC retires successfully");
        CHK_ASSERT(!dag.has_node(gc_id), "GC node removed");
        CHK_ASSERT(!dag.has_node(c_id), "C node retired in cascade");
        CHK_ASSERT(!dag.has_node(p_id), "P node retired in cascade");
        CHK_ASSERT(!dag.has_node(g_id), "G node retired in cascade");
        CHK_ASSERT(dag.node_count() == 0, "all 4 nodes in deep cascade retired");
    }

    // 4. Safety Guard: Critical service parent NEVER retired
    {
        CausalDagEngine dag;
        const auto parent = identity(501, 4000, 1);
        const auto child  = identity(502, 4050, 1);

        project_process(dag, parent, "p-crit", 4000, 4100, true);
        const auto p_id = dag.get_current_exec(parent)->process_entity_id;

        project_process(dag, child, "c-crit", 4050, 4100, false, p_id, parent.host_pid);
        const auto c_id = dag.get_current_exec(child)->process_entity_id;

        record_verified_exit(dag, parent, 4300);
        record_verified_exit(dag, child, 4350);

        MultiIdentityRetirementGuard guard;
        guard.allowed.push_back({parent, 4300});
        guard.allowed.push_back({child, 4350});

        CHK_ASSERT(dag.retire_archived_exit(parent, 4300, multi_identity_guard, &guard) == ProjectionRetirementStatus::kPinnedOrDependent,
                   "critical parent direct retirement blocked by safety invariant");
        CHK_ASSERT(dag.retire_archived_exit(child, 4350, multi_identity_guard, &guard) == ProjectionRetirementStatus::kPinnedOrDependent,
                   "child of critical parent blocked by critical closure invariant");
        CHK_ASSERT(dag.has_node(p_id), "critical parent preserved in graph");
        CHK_ASSERT(dag.has_node(c_id), "child of critical parent preserved in graph");
        CHK_ASSERT(dag.node_count() == 2, "both nodes safely pinned in graph");
    }

    // 5. External Service Dependency blocks parent retirement
    {
        CausalDagEngine dag;
        const auto parent = identity(601, 5000, 1);
        const auto child  = identity(602, 5050, 1);

        project_process(dag, parent, "p-srv", 5000, 5100);
        const auto p_id = dag.get_current_exec(parent)->process_entity_id;

        project_process(dag, child, "c-srv", 5050, 5100, false, p_id, parent.host_pid);
        const auto c_id = dag.get_current_exec(child)->process_entity_id;

        DagNode ext_client{};
        ext_client.id = "ext-client-node";
        ext_client.label = "client";
        assert(dag.add_node(ext_client));
        assert(dag.add_service_dependency(ext_client.id, p_id));

        record_verified_exit(dag, parent, 5300);
        record_verified_exit(dag, child, 5350);

        MultiIdentityRetirementGuard guard;
        guard.allowed.push_back({parent, 5300});
        guard.allowed.push_back({child, 5350});

        CHK_ASSERT(dag.retire_archived_exit(child, 5350, multi_identity_guard, &guard) == ProjectionRetirementStatus::kRetired,
                   "child retired");
        CHK_ASSERT(!dag.has_node(c_id), "child node removed");
        CHK_ASSERT(dag.has_node(p_id), "parent preserved due to active external service dependency");
        CHK_ASSERT(dag.has_node(ext_client.id), "client node preserved");
    }
}

// ============================================================================
// SUITE 4: Cross-Cutting Invariants (F5 + F8 + F9 Interaction)
// ============================================================================
void run_cross_cutting_suite() {
    std::cout << "\n============================================================\n";
    std::cout << " [CHALLENGE SUITE 4] Cross-Cutting Invariants (F5 + F8 + F9)\n";
    std::cout << "============================================================\n";

    // Test zero-heap query traversal on DAG with 4096-byte label nodes
    CausalDagEngine dag;

    // Create a 4-node pipeline where each node has a 4,096-byte label and 100+ byte key
    std::string kA = "proc:v1:boot-uuid-alpha-0001:cgroup-slice-kargus-1:1730000000001:1001:4026531836";
    std::string kB = "proc:v1:boot-uuid-beta-0002:cgroup-slice-kargus-2:1730000000002:1002:4026531836";
    std::string kC = "proc:v1:boot-uuid-gamma-0003:cgroup-slice-kargus-3:1730000000003:1003:4026531836";
    std::string kD = "proc:v1:boot-uuid-delta-0004:cgroup-slice-kargus-4:1730000000004:1004:4026531836";

    DagNode nA; nA.id = kA; nA.label.assign(4096, 'A'); nA.binary_path = "/bin/alpha";
    DagNode nB; nB.id = kB; nB.label.assign(4096, 'B'); nB.binary_path = "/bin/beta";
    DagNode nC; nC.id = kC; nC.label.assign(4096, 'C'); nC.binary_path = "/bin/gamma";
    DagNode nD; nD.id = kD; nD.label.assign(4096, 'D'); nD.binary_path = "/bin/delta";

    assert(dag.add_node(nA));
    assert(dag.add_node(nB));
    assert(dag.add_node(nC));
    assert(dag.add_node(nD));

    assert(dag.add_edge(kA, kB));
    assert(dag.add_edge(kA, kC));
    assert(dag.add_edge(kB, kD));
    assert(dag.add_edge(kC, kD));

    CHK_ASSERT(dag.node_count() == 4, "4 nodes with 4096-byte labels in DAG");

    // Pre-allocate scratch arenas using std::string_view spans (F5 zero-heap contract)
    std::array<std::string_view, 16> q_buf;
    std::array<std::pair<std::string_view, size_t>, 16> in_deg_buf;
    std::array<std::string_view, 16> vis_buf;
    TraversalScratchArena scratch{q_buf, in_deg_buf, vis_buf};

    std::array<std::string_view, 16> out_topo;
    size_t topo_count = 0;
    size_t topo_needed = 0;

    {
        AllocScope scope;
        bool ok = dag.query_topological_sort(out_topo, topo_count, scratch, &topo_needed);
        CHK_ASSERT(ok, "query_topological_sort on 4096-byte label nodes succeeded");
        CHK_ASSERT(topo_count == 4, "topo sort returned 4 nodes");
        CHK_ASSERT(out_topo[0] == kA, "topo sort first node is kA");
        CHK_ASSERT(out_topo[3] == kD, "topo sort last node is kD");
        CHK_ASSERT(scope.count() == 0, "query_topological_sort on 4096-byte label nodes performed ZERO heap allocations");
    }

    std::array<std::string_view, 16> out_blast;
    size_t blast_count = 0;
    size_t blast_needed = 0;

    {
        AllocScope scope;
        bool ok = dag.query_consequence_containment(kA, out_blast, blast_count, scratch, &blast_needed);
        CHK_ASSERT(ok, "query_consequence_containment from kA succeeded");
        CHK_ASSERT(blast_count == 4, "blast radius reaches all 4 nodes");
        CHK_ASSERT(scope.count() == 0, "query_consequence_containment performed ZERO heap allocations");
    }

    {
        AllocScope scope;
        bool ok = dag.query_consequence_containment(kB, out_blast, blast_count, scratch, &blast_needed);
        CHK_ASSERT(ok, "query_consequence_containment from kB succeeded");
        CHK_ASSERT(blast_count == 2, "blast radius from kB reaches kB and kD (2 nodes)");
        CHK_ASSERT(scope.count() == 0, "query_consequence_containment from kB performed ZERO heap allocations");
    }
}

// ============================================================================
// Main Execution
// ============================================================================
int main() {
    std::cout << "======================================================================\n";
    std::cout << "  K-ARGUS Milestone 1 Adversarial Challenger 2 Harness\n";
    std::cout << "  Empirical Verification: F6 CRDT, F8 4096-Byte, F9 Retirement & F5\n";
    std::cout << "======================================================================\n";

    run_f6_adversarial_suite();
    run_f8_adversarial_suite();
    run_f9_adversarial_suite();
    run_cross_cutting_suite();

    std::cout << "\n======================================================================\n";
    std::cout << "  FINAL CHALLENGER 2 SUMMARY: " << g_pass << " Passed, " << g_fail << " Failed\n";
    std::cout << "======================================================================\n";

    return (g_fail == 0) ? 0 : 1;
}
