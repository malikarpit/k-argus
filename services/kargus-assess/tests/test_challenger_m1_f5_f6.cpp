// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#include "kargus/assess/dag_engine.hpp"
#include "kargus/assess/crdt.hpp"

#include <iostream>
#include <iomanip>
#include <vector>
#include <array>
#include <string>
#include <cassert>
#include <atomic>
#include <cstdlib>
#include <new>

// ============================================================================
// Heap Allocation Tracking Harness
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

void operator delete(void* p) noexcept {
    std::free(p);
}

void operator delete[](void* p) noexcept {
    std::free(p);
}

void operator delete(void* p, size_t) noexcept {
    std::free(p);
}

void operator delete[](void* p, size_t) noexcept {
    std::free(p);
}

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

// ============================================================================
// F5: Zero-Heap Scratch Arena Adversarial Tests
// ============================================================================

void test_f5_short_node_names_zero_alloc() {
    std::cout << "\n--- Test F5.1: Zero-Heap with Short Node Names (SSO <= 22 chars) ---\n";
    kargus::assess::CausalDagEngine dag;
    for (int i = 0; i < 8; ++i) {
        dag.add_node({"n" + std::to_string(i), "Process", kargus::assess::StateRisk::Clean});
    }
    dag.add_edge("n0", "n1");
    dag.add_edge("n0", "n2");
    dag.add_edge("n1", "n3");
    dag.add_edge("n2", "n3");
    dag.add_edge("n3", "n4");
    dag.add_edge("n4", "n5");
    dag.add_edge("n4", "n6");
    dag.add_edge("n5", "n7");
    dag.add_edge("n6", "n7");

    std::array<kargus::assess::NodeId, 16> q_buf;
    std::array<std::pair<kargus::assess::NodeId, size_t>, 16> in_deg_buf;
    std::array<kargus::assess::NodeId, 16> visited_buf;
    kargus::assess::TraversalScratchArena scratch{q_buf, in_deg_buf, visited_buf};

    std::array<kargus::assess::NodeId, 16> order_buf;
    size_t count = 0;
    size_t needed = 0;

    {
        AllocScope scope;
        bool ok = dag.query_topological_sort(order_buf, count, scratch, &needed);
        CHK_ASSERT(ok, "query_topological_sort succeeded");
        CHK_ASSERT(count == 8, "query_topological_sort count == 8");
        CHK_ASSERT(needed == 8, "query_topological_sort needed == 8");
        CHK_ASSERT(scope.count() == 0, "query_topological_sort heap allocations == 0 (actual: " + std::to_string(scope.count()) + ")");
    }

    std::array<kargus::assess::NodeId, 16> blast_buf;
    size_t blast_count = 0;
    size_t blast_needed = 0;

    {
        AllocScope scope;
        bool ok = dag.query_consequence_containment("n0", blast_buf, blast_count, scratch, &blast_needed);
        CHK_ASSERT(ok, "query_consequence_containment succeeded");
        CHK_ASSERT(blast_count == 8, "query_consequence_containment blast_count == 8");
        CHK_ASSERT(blast_needed == 8, "query_consequence_containment blast_needed == 8");
        CHK_ASSERT(scope.count() == 0, "query_consequence_containment heap allocations == 0 (actual: " + std::to_string(scope.count()) + ")");
    }
}

void test_f5_long_node_names_alloc_investigation() {
    std::cout << "\n--- Test F5.2: Allocation Behavior with Long Node Names (> 22 chars, UUIDs) ---\n";
    kargus::assess::CausalDagEngine dag;
    // 8 nodes with 36-char UUIDs
    std::vector<std::string> uuids;
    for (int i = 0; i < 8; ++i) {
        std::string u = "00000000-0000-4000-8000-00000000000" + std::to_string(i);
        uuids.push_back(u);
        dag.add_node({u, "Process", kargus::assess::StateRisk::Clean});
    }
    dag.add_edge(uuids[0], uuids[1]);
    dag.add_edge(uuids[0], uuids[2]);
    dag.add_edge(uuids[1], uuids[3]);
    dag.add_edge(uuids[2], uuids[3]);
    dag.add_edge(uuids[3], uuids[4]);

    std::array<std::string_view, 16> q_buf;
    std::array<std::pair<std::string_view, size_t>, 16> in_deg_buf;
    std::array<std::string_view, 16> visited_buf;
    kargus::assess::TraversalScratchArena scratch{q_buf, in_deg_buf, visited_buf};

    std::array<std::string_view, 16> order_buf;
    size_t count = 0;
    size_t needed = 0;

    {
        AllocScope scope;
        bool ok = dag.query_topological_sort(order_buf, count, scratch, &needed);
        CHK_ASSERT(ok, "query_topological_sort on UUID nodes succeeded");
        CHK_ASSERT(count == 8, "query_topological_sort on UUID nodes count == 8");
        std::cout << "  [EMPIRICAL MEASUREMENT] UUID query_topological_sort allocations: " << scope.count() 
                  << " calls (" << scope.bytes() << " bytes)\n";
        CHK_ASSERT(scope.count() == 0, 
            "REMEDIATED: query_topological_sort with string NodeIds > 22 bytes triggers zero heap allocations");
    }

    std::array<std::string_view, 16> blast_buf;
    size_t blast_count = 0;
    size_t blast_needed = 0;

    {
        AllocScope scope;
        bool ok = dag.query_consequence_containment(uuids[0], blast_buf, blast_count, scratch, &blast_needed);
        CHK_ASSERT(ok, "query_consequence_containment on UUID nodes succeeded");
        CHK_ASSERT(blast_count == 5, "query_consequence_containment on UUID nodes count == 5");
        std::cout << "  [EMPIRICAL MEASUREMENT] UUID query_consequence_containment allocations: " << scope.count() 
                  << " calls (" << scope.bytes() << " bytes)\n";
        CHK_ASSERT(scope.count() == 0, 
            "REMEDIATED: query_consequence_containment with string NodeIds > 22 bytes triggers zero heap allocations");
    }
}

void test_f5_empty_and_single_node() {
    std::cout << "\n--- Test F5.3 & F5.4: Empty Graph & Single Node ---\n";
    // Empty graph
    {
        kargus::assess::CausalDagEngine dag_empty;
        std::array<kargus::assess::NodeId, 4> q_buf;
        std::array<std::pair<kargus::assess::NodeId, size_t>, 4> in_deg_buf;
        std::array<kargus::assess::NodeId, 4> visited_buf;
        kargus::assess::TraversalScratchArena scratch{q_buf, in_deg_buf, visited_buf};

        std::array<kargus::assess::NodeId, 4> order_buf;
        size_t count = 999;
        size_t needed = 999;

        AllocScope scope;
        bool ok = dag_empty.query_topological_sort(order_buf, count, scratch, &needed);
        CHK_ASSERT(ok, "empty graph topo sort returns true");
        CHK_ASSERT(count == 0, "empty graph topo sort count == 0");
        CHK_ASSERT(needed == 0, "empty graph topo sort needed == 0");
        CHK_ASSERT(scope.count() == 0, "empty graph topo sort heap allocs == 0");

        size_t blast_count = 999;
        size_t blast_needed = 999;
        bool b_ok = dag_empty.query_consequence_containment("nonexistent", order_buf, blast_count, scratch, &blast_needed);
        CHK_ASSERT(b_ok, "empty graph consequence containment returns true");
        CHK_ASSERT(blast_count == 0, "empty graph consequence containment count == 0");
        CHK_ASSERT(blast_needed == 0, "empty graph consequence containment needed == 0");
        CHK_ASSERT(scope.count() == 0, "empty graph consequence containment heap allocs == 0");
    }

    // Single node graph
    {
        kargus::assess::CausalDagEngine dag_single;
        dag_single.add_node({"root", "SingleNode", kargus::assess::StateRisk::Clean});

        std::array<kargus::assess::NodeId, 4> q_buf;
        std::array<std::pair<kargus::assess::NodeId, size_t>, 4> in_deg_buf;
        std::array<kargus::assess::NodeId, 4> visited_buf;
        kargus::assess::TraversalScratchArena scratch{q_buf, in_deg_buf, visited_buf};

        std::array<kargus::assess::NodeId, 4> order_buf;
        size_t count = 0;
        size_t needed = 0;

        AllocScope scope;
        bool ok = dag_single.query_topological_sort(order_buf, count, scratch, &needed);
        CHK_ASSERT(ok, "single node topo sort returns true");
        CHK_ASSERT(count == 1, "single node topo sort count == 1");
        CHK_ASSERT(needed == 1, "single node topo sort needed == 1");
        CHK_ASSERT(order_buf[0] == "root", "single node topo sort order_buf[0] == root");
        CHK_ASSERT(scope.count() == 0, "single node topo sort heap allocs == 0");

        size_t blast_count = 0;
        size_t blast_needed = 0;
        bool b_ok = dag_single.query_consequence_containment("root", order_buf, blast_count, scratch, &blast_needed);
        CHK_ASSERT(b_ok, "single node consequence containment returns true");
        CHK_ASSERT(blast_count == 1, "single node consequence containment count == 1");
        CHK_ASSERT(blast_needed == 1, "single node consequence containment needed == 1");
        CHK_ASSERT(order_buf[0] == "root", "single node blast_buf[0] == root");
        CHK_ASSERT(scope.count() == 0, "single node consequence containment heap allocs == 0");
    }
}

void test_f5_disconnected_and_dense_graphs() {
    std::cout << "\n--- Test F5.5 & F5.6: Disconnected Components & Dense Graphs ---\n";
    // Disconnected graph: 16 nodes, 4 disconnected 4-node chains
    {
        kargus::assess::CausalDagEngine dag_disc;
        for (int c = 0; c < 4; ++c) {
            for (int i = 0; i < 4; ++i) {
                std::string id = "c" + std::to_string(c) + "_" + std::to_string(i);
                dag_disc.add_node({id, "Proc", kargus::assess::StateRisk::Clean});
                if (i > 0) {
                    std::string prev = "c" + std::to_string(c) + "_" + std::to_string(i - 1);
                    dag_disc.add_edge(prev, id);
                }
            }
        }

        std::array<kargus::assess::NodeId, 32> q_buf;
        std::array<std::pair<kargus::assess::NodeId, size_t>, 32> in_deg_buf;
        std::array<kargus::assess::NodeId, 32> visited_buf;
        kargus::assess::TraversalScratchArena scratch{q_buf, in_deg_buf, visited_buf};

        std::array<kargus::assess::NodeId, 32> order_buf;
        size_t count = 0;
        size_t needed = 0;

        AllocScope scope;
        bool ok = dag_disc.query_topological_sort(order_buf, count, scratch, &needed);
        CHK_ASSERT(ok, "disconnected graph topo sort succeeds");
        CHK_ASSERT(count == 16, "disconnected graph topo sort count == 16");
        CHK_ASSERT(needed == 16, "disconnected graph topo sort needed == 16");
        CHK_ASSERT(scope.count() == 0, "disconnected graph topo sort allocs == 0");

        size_t blast_count = 0;
        size_t blast_needed = 0;
        bool b_ok = dag_disc.query_consequence_containment("c1_1", order_buf, blast_count, scratch, &blast_needed);
        CHK_ASSERT(b_ok, "consequence containment on component node succeeds");
        CHK_ASSERT(blast_count == 3, "consequence containment reaches exactly 3 component nodes");
        CHK_ASSERT(blast_needed == 3, "consequence containment needed == 3");
        CHK_ASSERT(scope.count() == 0, "consequence containment on component node allocs == 0");
    }

    // Dense graph: 20 nodes with complete DAG (every i < j has edge i -> j). Total edges = 20 * 19 / 2 = 190
    {
        kargus::assess::CausalDagEngine dag_dense;
        for (int i = 0; i < 20; ++i) {
            dag_dense.add_node({"d" + std::to_string(i), "Proc", kargus::assess::StateRisk::Clean});
        }
        for (int i = 0; i < 20; ++i) {
            for (int j = i + 1; j < 20; ++j) {
                dag_dense.add_edge("d" + std::to_string(i), "d" + std::to_string(j));
            }
        }

        std::array<kargus::assess::NodeId, 64> q_buf;
        std::array<std::pair<kargus::assess::NodeId, size_t>, 64> in_deg_buf;
        std::array<kargus::assess::NodeId, 64> visited_buf;
        kargus::assess::TraversalScratchArena scratch{q_buf, in_deg_buf, visited_buf};

        std::array<kargus::assess::NodeId, 64> order_buf;
        size_t count = 0;
        size_t needed = 0;

        AllocScope scope;
        bool ok = dag_dense.query_topological_sort(order_buf, count, scratch, &needed);
        CHK_ASSERT(ok, "dense graph topo sort succeeds");
        CHK_ASSERT(count == 20, "dense graph topo sort count == 20");
        CHK_ASSERT(needed == 20, "dense graph topo sort needed == 20");
        CHK_ASSERT(order_buf[0] == "d0", "dense graph first node is d0");
        CHK_ASSERT(order_buf[19] == "d19", "dense graph last node is d19");
        CHK_ASSERT(scope.count() == 0, "dense graph topo sort allocs == 0");

        size_t blast_count = 0;
        size_t blast_needed = 0;
        bool b_ok = dag_dense.query_consequence_containment("d0", order_buf, blast_count, scratch, &blast_needed);
        CHK_ASSERT(b_ok, "dense graph consequence containment from d0 succeeds");
        CHK_ASSERT(blast_count == 20, "dense graph consequence containment from d0 reaches all 20 nodes");
        CHK_ASSERT(blast_needed == 20, "dense graph consequence containment needed == 20");
        CHK_ASSERT(scope.count() == 0, "dense graph consequence containment allocs == 0");
    }
}

void test_f5_buffer_underflow_and_refusal() {
    std::cout << "\n--- Test F5.7: Buffer Underflow & Refusal Behavior ---\n";
    kargus::assess::CausalDagEngine dag;
    for (int i = 0; i < 10; ++i) {
        dag.add_node({"u" + std::to_string(i), "Proc", kargus::assess::StateRisk::Clean});
        if (i > 0) {
            dag.add_edge("u" + std::to_string(i - 1), "u" + std::to_string(i));
        }
    }

    std::array<kargus::assess::NodeId, 16> q_buf;
    std::array<std::pair<kargus::assess::NodeId, size_t>, 16> in_deg_buf;
    std::array<kargus::assess::NodeId, 16> visited_buf;

    // Case 1: out_order smaller than total_nodes (5 < 10)
    {
        kargus::assess::TraversalScratchArena scratch{q_buf, in_deg_buf, visited_buf};
        std::array<kargus::assess::NodeId, 5> small_order;
        size_t count = 999;
        size_t needed = 0;

        AllocScope scope;
        bool ok = dag.query_topological_sort(small_order, count, scratch, &needed);
        CHK_ASSERT(!ok, "out_order underflow cleanly refused");
        CHK_ASSERT(count == 0, "out_count reset to 0 on underflow");
        CHK_ASSERT(needed == 10, "out_needed correctly reports required 10 nodes");
        CHK_ASSERT(scope.count() == 0, "underflow refusal makes 0 heap allocations");
    }

    // Case 2: scratch.queue_scratch smaller than total_nodes (5 < 10)
    {
        std::span<kargus::assess::NodeId> small_q(q_buf.data(), 5);
        kargus::assess::TraversalScratchArena scratch{small_q, in_deg_buf, visited_buf};
        std::array<kargus::assess::NodeId, 16> order;
        size_t count = 999;
        size_t needed = 0;

        AllocScope scope;
        bool ok = dag.query_topological_sort(order, count, scratch, &needed);
        CHK_ASSERT(!ok, "queue_scratch underflow cleanly refused");
        CHK_ASSERT(count == 0, "out_count reset to 0");
        CHK_ASSERT(needed == 10, "out_needed reports 10");
        CHK_ASSERT(scope.count() == 0, "queue_scratch underflow makes 0 heap allocations");
    }

    // Case 3: scratch.in_degree_scratch smaller than total_nodes (5 < 10)
    {
        std::span<std::pair<kargus::assess::NodeId, size_t>> small_in_deg(in_deg_buf.data(), 5);
        kargus::assess::TraversalScratchArena scratch{q_buf, small_in_deg, visited_buf};
        std::array<kargus::assess::NodeId, 16> order;
        size_t count = 999;
        size_t needed = 0;

        AllocScope scope;
        bool ok = dag.query_topological_sort(order, count, scratch, &needed);
        CHK_ASSERT(!ok, "in_degree_scratch underflow cleanly refused");
        CHK_ASSERT(count == 0, "out_count reset to 0");
        CHK_ASSERT(needed == 10, "out_needed reports 10");
        CHK_ASSERT(scope.count() == 0, "in_degree_scratch underflow makes 0 heap allocations");
    }

    // Case 4: consequence containment out_blast_radius smaller than reachable (4 < 10)
    {
        kargus::assess::TraversalScratchArena scratch{q_buf, in_deg_buf, visited_buf};
        std::array<kargus::assess::NodeId, 4> small_blast;
        size_t count = 0;
        size_t needed = 0;

        AllocScope scope;
        bool ok = dag.query_consequence_containment("u0", small_blast, count, scratch, &needed);
        CHK_ASSERT(!ok, "out_blast_radius underflow cleanly refused");
        CHK_ASSERT(needed == 10, "out_needed reports required 10 nodes");
        CHK_ASSERT(count == 4, "out_count capped to buffer capacity 4");
        CHK_ASSERT(small_blast[0] == "u0", "first reachable node copied");
        CHK_ASSERT(scope.count() == 0, "out_blast_radius underflow makes 0 heap allocations");
    }

    // Case 5: consequence containment scratch.visited_scratch smaller than total_nodes (5 < 10)
    {
        std::span<kargus::assess::NodeId> small_vis(visited_buf.data(), 5);
        kargus::assess::TraversalScratchArena scratch{q_buf, in_deg_buf, small_vis};
        std::array<kargus::assess::NodeId, 16> blast;
        size_t count = 999;
        size_t needed = 999;

        AllocScope scope;
        bool ok = dag.query_consequence_containment("u0", blast, count, scratch, &needed);
        CHK_ASSERT(!ok, "visited_scratch underflow cleanly refused");
        CHK_ASSERT(count == 0, "out_count reset to 0 on scratch underflow");
        CHK_ASSERT(scope.count() == 0, "visited_scratch underflow makes 0 heap allocations");
    }
}

// ============================================================================
// F6: CRDT Saturation, Typed Refusal & Degraded Status Tests
// ============================================================================

void test_f6_vector_clock_exact_boundary() {
    std::cout << "\n--- Test F6.1: Vector Clock Saturation at Exact Boundary (256 entries) ---\n";
    kargus::assess::DottedVersionVector dvv;

    // 1. Fill exact capacity: 256 entries
    for (size_t i = 0; i < kargus::assess::DottedVersionVector::MAX_VECTOR_CLOCK_ENTRIES; ++i) {
        std::string rep = "r-" + std::to_string(i);
        kargus::assess::CRDTStatus st = dvv.add_dot({rep, 1});
        assert(st == kargus::assess::CRDTStatus::Success);
    }
    CHK_ASSERT(dvv.vector_clock().size() == 256, "vector clock has exactly 256 entries");

    // 2. 257th distinct replica must return CapacityExhausted
    kargus::assess::CRDTStatus st_overflow = dvv.add_dot({"r-256", 1});
    CHK_ASSERT(st_overflow == kargus::assess::CRDTStatus::CapacityExhausted, 
               "257th vector clock entry returns CapacityExhausted");
    CHK_ASSERT(dvv.vector_clock().size() == 256, "vector clock size remains capped at 256");

    // 3. Existing replica can still advance sequence
    kargus::assess::CRDTStatus st_adv = dvv.add_dot({"r-0", 2});
    CHK_ASSERT(st_adv == kargus::assess::CRDTStatus::Success, "existing replica advances sequence successfully");
    CHK_ASSERT(dvv.vector_clock().at("r-0") == 2, "existing replica sequence is updated to 2");
}

void test_f6_detached_dots_exact_boundary() {
    std::cout << "\n--- Test F6.2: Detached Dots Saturation at Exact Boundary (1024 dots) ---\n";
    kargus::assess::DottedVersionVector dvv;

    // Inject 1024 detached dots for "rep-gap" (skipping seq 1, adding seq 2 to 1025)
    for (size_t s = 2; s <= 1025; ++s) {
        kargus::assess::CRDTStatus st = dvv.add_dot({"rep-gap", s});
        assert(st == kargus::assess::CRDTStatus::Success);
    }
    CHK_ASSERT(dvv.detached_dots().size() == 1024, "detached dots has exactly 1024 entries");

    // Dot #1025 (seq 1026) must return CapacityExhausted
    kargus::assess::CRDTStatus st_dot_1025 = dvv.add_dot({"rep-gap", 1026});
    CHK_ASSERT(st_dot_1025 == kargus::assess::CRDTStatus::CapacityExhausted, 
               "dot #1025 returns CapacityExhausted");
    CHK_ASSERT(dvv.detached_dots().size() == 1024, "detached dots size remains capped at 1024");

    // Now inject missing dot seq 1: triggers absorption cascade!
    kargus::assess::CRDTStatus st_seq1 = dvv.add_dot({"rep-gap", 1});
    CHK_ASSERT(st_seq1 == kargus::assess::CRDTStatus::Success, "inserting seq 1 succeeds");
    CHK_ASSERT(dvv.vector_clock().at("rep-gap") == 1025, "frontier collapsed to 1025");
    CHK_ASSERT(dvv.detached_dots().empty(), "all 1024 detached dots absorbed into vector clock");

    // Verify we can now insert a new detached dot since capacity freed up
    kargus::assess::CRDTStatus st_new = dvv.add_dot({"rep-gap", 1027});
    CHK_ASSERT(st_new == kargus::assess::CRDTStatus::Success, "new detached dot accepted after absorption");
    CHK_ASSERT(dvv.detached_dots().size() == 1, "detached dots count is now 1");
}

void test_f6_register_update_saturation_and_shield() {
    std::cout << "\n--- Test F6.3: Register Update Saturation, DEGRADED_UNRESOLVED & Shield ---\n";
    
    // Case A: 256 Vector Clock Entries via reg.update
    {
        kargus::assess::EpistemicMultiValueRegister reg;
        for (size_t i = 0; i < 256; ++i) {
            std::string rep = "node-" + std::to_string(i);
            kargus::assess::CRDTStatus st = reg.update("target", "BENIGN", 0.9, 1000 + i, rep, 1);
            assert(st == kargus::assess::CRDTStatus::Success);
        }
        // Note: With 256 distinct concurrent replicas, siblings_.size() exceeded K_MAX_SIBLINGS (8),
        // so status_ was set to DEGRADED_UNRESOLVED by sibling explosion defense.
        CHK_ASSERT(reg.status() == kargus::assess::EpistemicStatus::DEGRADED_UNRESOLVED, 
                   "reg status is DEGRADED_UNRESOLVED after 256 concurrent unmerged replicas");
        
        // 257th update on new replica must return typed CapacityExhausted
        kargus::assess::CRDTStatus st_over = reg.update("target", "BENIGN", 0.9, 2000, "node-256", 1);
        CHK_ASSERT(st_over == kargus::assess::CRDTStatus::CapacityExhausted, "257th reg.update returns CapacityExhausted");
        CHK_ASSERT(reg.status() == kargus::assess::EpistemicStatus::DEGRADED_UNRESOLVED, "status is DEGRADED_UNRESOLVED");
        CHK_ASSERT(reg.conflict_mass() == 1.0, "conflict_mass forced to 1.0");
        CHK_ASSERT(reg.is_shield_triggered(), "fail-closed shield is triggered");
    }

    // Case B: 1024 Detached Dots via reg.update on single replica (siblings_.size() == 1 throughout)
    {
        kargus::assess::EpistemicMultiValueRegister reg_gap;
        // Inject 1024 gap updates (seq 2 to 1025)
        for (size_t s = 2; s <= 1025; ++s) {
            kargus::assess::CRDTStatus st = reg_gap.update("target", "SUSPICIOUS", 0.8, 1000 + s, "rep-gap-reg", s);
            assert(st == kargus::assess::CRDTStatus::Success);
        }
        CHK_ASSERT(reg_gap.causal_context().detached_dots().size() == 1024, "reg has 1024 detached dots");
        CHK_ASSERT(reg_gap.status() == kargus::assess::EpistemicStatus::RESOLVED, 
                   "reg_gap status is RESOLVED with 1 single sibling throughout 1024 detached dots");
        CHK_ASSERT(!reg_gap.is_shield_triggered(), "shield is not triggered prior to dot #1025");

        // Dot #1025 (seq 1026) must trigger capacity exhaustion and fail-closed degradation
        kargus::assess::CRDTStatus st_gap_over = reg_gap.update("target", "SUSPICIOUS", 0.8, 2026, "rep-gap-reg", 1026);
        CHK_ASSERT(st_gap_over == kargus::assess::CRDTStatus::CapacityExhausted, "detached dot #1025 returns CapacityExhausted");
        CHK_ASSERT(reg_gap.status() == kargus::assess::EpistemicStatus::DEGRADED_UNRESOLVED, "status transitions to DEGRADED_UNRESOLVED");
        CHK_ASSERT(reg_gap.conflict_mass() == 1.0, "conflict_mass forced to 1.0");
        CHK_ASSERT(reg_gap.is_shield_triggered(), "fail-closed shield is triggered upon dot #1025");
    }
}

void test_f6_register_join_saturation() {
    std::cout << "\n--- Test F6.4: Register Join Saturation & Shield Trigger ---\n";
    // reg_a with 150 replicas, reg_b with 150 disjoint replicas. Total = 300 > 256
    kargus::assess::EpistemicMultiValueRegister reg_a;
    for (size_t i = 0; i < 150; ++i) {
        reg_a.update("t", "CLEAN", 0.95, 100 + i, "peer-a-" + std::to_string(i), 1);
    }
    kargus::assess::EpistemicMultiValueRegister reg_b;
    for (size_t i = 0; i < 150; ++i) {
        reg_b.update("t", "CLEAN", 0.95, 500 + i, "peer-b-" + std::to_string(i), 1);
    }

    kargus::assess::CRDTStatus join_status = kargus::assess::CRDTStatus::Success;
    kargus::assess::EpistemicMultiValueRegister joined = reg_a.join(reg_b, &join_status);

    CHK_ASSERT(join_status == kargus::assess::CRDTStatus::CapacityExhausted, "join returns CapacityExhausted");
    CHK_ASSERT(joined.status() == kargus::assess::EpistemicStatus::DEGRADED_UNRESOLVED, "joined status is DEGRADED_UNRESOLVED");
    CHK_ASSERT(joined.conflict_mass() == 1.0, "joined conflict_mass is 1.0");
    CHK_ASSERT(joined.is_shield_triggered(), "joined triggers fail-closed shield");

    // Detached dots join saturation: 600 dots in reg_c, 600 disjoint dots in reg_d. Total = 1200 > 1024
    kargus::assess::EpistemicMultiValueRegister reg_c;
    for (size_t s = 2; s <= 601; ++s) {
        reg_c.update("t", "CLEAN", 0.95, 1000 + s, "gap-c", s);
    }
    kargus::assess::EpistemicMultiValueRegister reg_d;
    for (size_t s = 2; s <= 601; ++s) {
        reg_d.update("t", "CLEAN", 0.95, 2000 + s, "gap-d", s);
    }

    kargus::assess::CRDTStatus dot_join_status = kargus::assess::CRDTStatus::Success;
    kargus::assess::EpistemicMultiValueRegister dot_joined = reg_c.join(reg_d, &dot_join_status);

    CHK_ASSERT(dot_join_status == kargus::assess::CRDTStatus::CapacityExhausted, "detached dot join returns CapacityExhausted");
    CHK_ASSERT(dot_joined.status() == kargus::assess::EpistemicStatus::DEGRADED_UNRESOLVED, "dot joined status is DEGRADED_UNRESOLVED");
    CHK_ASSERT(dot_joined.conflict_mass() == 1.0, "dot joined conflict_mass is 1.0");
    CHK_ASSERT(dot_joined.is_shield_triggered(), "dot joined triggers fail-closed shield");
}

void test_f6_malformed_and_boundary_refusal() {
    std::cout << "\n--- Test F6.5: Malformed Dots & Bounds Refusals ---\n";
    kargus::assess::EpistemicMultiValueRegister reg;

    // Sequence 0
    kargus::assess::CRDTStatus st_seq0 = reg.update("t", "A", 0.5, 10, "rep", 0);
    CHK_ASSERT(st_seq0 == kargus::assess::CRDTStatus::MalformedDot, "seq 0 returns MalformedDot");
    CHK_ASSERT(reg.status() == kargus::assess::EpistemicStatus::DEGRADED_UNRESOLVED, "seq 0 degrades status");
    CHK_ASSERT(reg.is_shield_triggered(), "seq 0 triggers shield");

    // Empty replica ID
    kargus::assess::EpistemicMultiValueRegister reg2;
    kargus::assess::CRDTStatus st_empty = reg2.update("t", "A", 0.5, 10, "", 1);
    CHK_ASSERT(st_empty == kargus::assess::CRDTStatus::InvalidReplicaId, "empty replica ID returns InvalidReplicaId");
    CHK_ASSERT(reg2.status() == kargus::assess::EpistemicStatus::DEGRADED_UNRESOLVED, "empty replica ID degrades status");

    // Oversized replica ID (> 128 bytes)
    std::string big_rep(129, 'x');
    kargus::assess::EpistemicMultiValueRegister reg3;
    kargus::assess::CRDTStatus st_big_rep = reg3.update("t", "A", 0.5, 10, big_rep, 1);
    CHK_ASSERT(st_big_rep == kargus::assess::CRDTStatus::InvalidReplicaId, "oversized replica ID returns InvalidReplicaId");

    // Oversized target (> 512 bytes)
    std::string big_target(513, 'y');
    kargus::assess::EpistemicMultiValueRegister reg4;
    kargus::assess::CRDTStatus st_big_tgt = reg4.update(big_target, "A", 0.5, 10, "rep", 1);
    CHK_ASSERT(st_big_tgt == kargus::assess::CRDTStatus::CapacityExhausted, "oversized target returns CapacityExhausted");

    // Oversized assertion (> 256 bytes)
    std::string big_asst(257, 'z');
    kargus::assess::EpistemicMultiValueRegister reg5;
    kargus::assess::CRDTStatus st_big_asst = reg5.update("t", big_asst, 0.5, 10, "rep", 1);
    CHK_ASSERT(st_big_asst == kargus::assess::CRDTStatus::CapacityExhausted, "oversized assertion returns CapacityExhausted");
}

// ============================================================================
// Main Execution
// ============================================================================

int main() {
    std::cout << "======================================================================\n";
    std::cout << "  K-ARGUS Milestone 1 Adversarial Challenge Harness (F5 & F6)\n";
    std::cout << "======================================================================\n";

    // F5
    test_f5_short_node_names_zero_alloc();
    test_f5_long_node_names_alloc_investigation();
    test_f5_empty_and_single_node();
    test_f5_disconnected_and_dense_graphs();
    test_f5_buffer_underflow_and_refusal();

    // F6
    test_f6_vector_clock_exact_boundary();
    test_f6_detached_dots_exact_boundary();
    test_f6_register_update_saturation_and_shield();
    test_f6_register_join_saturation();
    test_f6_malformed_and_boundary_refusal();

    std::cout << "\n======================================================================\n";
    std::cout << "  Summary: " << g_pass << " Passed, " << g_fail << " Failed\n";
    std::cout << "======================================================================\n";

    return (g_fail == 0) ? 0 : 1;
}
