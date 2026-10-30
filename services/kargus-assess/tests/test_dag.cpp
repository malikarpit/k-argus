#include <iostream>
#include <cassert>
#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <new>
#include "kargus/assess/dag_engine.hpp"

// Global allocation tracking for zero-heap regression verification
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

static int g_tests_passed = 0;
static int g_tests_total = 0;

#define TEST_ASSERT(cond, msg) \
    do { \
        g_tests_total++; \
        if (!(cond)) { \
            std::cerr << "  [\033[31mFAIL\033[0m] " << msg << " (" << #cond << " at " << __FILE__ << ":" << __LINE__ << ")\n"; \
            return false; \
        } else { \
            std::cout << "  [\033[32mPASS\033[0m] " << msg << "\n"; \
            g_tests_passed++; \
        } \
    } while (0)

bool test_empty_dag() {
    kargus::assess::CausalDagEngine dag;
    TEST_ASSERT(dag.node_count() == 0, "Empty DAG has 0 nodes");
    TEST_ASSERT(dag.edge_count() == 0, "Empty DAG has 0 edges");
    TEST_ASSERT(!dag.has_cycle(), "Empty DAG has no cycle");
    auto sorted = dag.topological_sort();
    TEST_ASSERT(sorted.empty(), "Empty DAG sort is empty");
    return true;
}

bool test_linear_chain() {
    kargus::assess::CausalDagEngine dag;
    dag.add_node({"A", "Node A", kargus::assess::StateRisk::Clean});
    dag.add_node({"B", "Node B", kargus::assess::StateRisk::Clean});
    dag.add_node({"C", "Node C", kargus::assess::StateRisk::Clean});

    TEST_ASSERT(dag.add_edge("A", "B"), "Add edge A -> B");
    TEST_ASSERT(dag.add_edge("B", "C"), "Add edge B -> C");
    TEST_ASSERT(!dag.has_cycle(), "Linear chain has no cycle");

    auto sorted = dag.topological_sort();
    TEST_ASSERT(sorted.size() == 3, "Linear chain sorted size is 3");
    TEST_ASSERT(sorted[0] == "A" && sorted[1] == "B" && sorted[2] == "C", "Linear chain exact order: A -> B -> C");
    return true;
}

bool test_diamond_dag() {
    kargus::assess::CausalDagEngine dag;
    dag.add_node({"A", "Root", kargus::assess::StateRisk::Clean});
    dag.add_node({"B", "Left Branch", kargus::assess::StateRisk::Clean});
    dag.add_node({"C", "Right Branch", kargus::assess::StateRisk::Clean});
    dag.add_node({"D", "Sink", kargus::assess::StateRisk::Clean});

    dag.add_edge("A", "B");
    dag.add_edge("A", "C");
    dag.add_edge("B", "D");
    dag.add_edge("C", "D");

    TEST_ASSERT(!dag.has_cycle(), "Diamond graph has no cycle");
    auto sorted = dag.topological_sort();
    TEST_ASSERT(sorted.size() == 4, "Diamond sorted size is 4");
    TEST_ASSERT(sorted.front() == "A", "Diamond root is A");
    TEST_ASSERT(sorted.back() == "D", "Diamond sink is D");
    return true;
}

bool test_fast_path_cycle_prevention() {
    kargus::assess::CausalDagEngine dag;
    dag.add_node({"X", "Node X", kargus::assess::StateRisk::Clean});
    dag.add_node({"Y", "Node Y", kargus::assess::StateRisk::Clean});
    dag.add_node({"Z", "Node Z", kargus::assess::StateRisk::Clean});

    TEST_ASSERT(dag.add_edge("X", "Y"), "Add edge X -> Y");
    TEST_ASSERT(dag.add_edge("Y", "Z"), "Add edge Y -> Z");

    // Fast-path O(D) ancestor check: Z -> X must be immediately rejected before insertion
    bool added = dag.add_edge("Z", "X");
    TEST_ASSERT(!added, "Fast-path O(D) ancestor check rejected cyclic edge Z -> X");
    TEST_ASSERT(!dag.has_cycle(), "Graph remains strictly acyclic after rejected cycle insertion");
    return true;
}

bool test_self_cycle_rejection() {
    kargus::assess::CausalDagEngine dag;
    dag.add_node({"Alpha", "Self Node", kargus::assess::StateRisk::Clean});
    bool added = dag.add_edge("Alpha", "Alpha");
    TEST_ASSERT(!added, "Self-edge Alpha -> Alpha immediately rejected");
    return true;
}

bool test_counterfactual_intervention() {
    kargus::assess::CausalDagEngine dag;
    dag.add_node({"parent", "Parent Process", kargus::assess::StateRisk::Clean});
    dag.add_node({"target", "Compromised Worker", kargus::assess::StateRisk::Compromised});
    dag.add_node({"child1", "Downstream Socket", kargus::assess::StateRisk::Clean});
    dag.add_node({"child2", "Downstream File", kargus::assess::StateRisk::Clean});
    dag.add_node({"sibling", "Benign Sibling", kargus::assess::StateRisk::Clean});

    dag.add_edge("parent", "target");
    dag.add_edge("parent", "sibling");
    dag.add_edge("target", "child1");
    dag.add_edge("child1", "child2");

    auto impact = dag.simulate_consequence_containment("target");
    // Blast Radius B(target) = {target} U Reach+(target) -> target, child1, child2 (size 3)
    TEST_ASSERT(impact.size() == 3, "Blast radius B(target) reaches target + 2 downstream dependents");
    bool found_target = std::find(impact.begin(), impact.end(), "target") != impact.end();
    bool found_child1 = std::find(impact.begin(), impact.end(), "child1") != impact.end();
    bool found_child2 = std::find(impact.begin(), impact.end(), "child2") != impact.end();
    bool found_sibling = std::find(impact.begin(), impact.end(), "sibling") != impact.end();

    TEST_ASSERT(found_target && found_child1 && found_child2, "Target and dependents identified in blast radius");
    TEST_ASSERT(!found_sibling, "Benign sibling is unaffected by target containment");
    return true;
}

bool test_bounded_memory_pruning() {
    kargus::assess::CausalDagEngine dag;
    dag.add_node({"root", "Root Process", kargus::assess::StateRisk::Clean, 1000, 0, 1, 0, "/sbin/init", true});
    dag.add_node({"worker", "Worker Process", kargus::assess::StateRisk::Clean, 2000, 5000, 2, 1000, "/usr/bin/worker", false});
    dag.add_edge("root", "worker");

    TEST_ASSERT(dag.node_count() == 2, "2 nodes before pruning");
    TEST_ASSERT(dag.edge_count() == 1, "1 edge before pruning");

    // Prune with current time 100000, retention 60000 -> worker exited at 5000, expired
    size_t pruned = dag.prune_expired_nodes(100000, 60000);
    TEST_ASSERT(pruned == 1, "Pruned exactly 1 expired worker node");
    TEST_ASSERT(dag.node_count() == 1, "1 node remains after pruning");
    TEST_ASSERT(dag.edge_count() == 0, "edges_ vector cleanly pruned of dangling edge");
    return true;
}

bool test_emergency_capacity_bounded_pruning() {
    kargus::assess::CausalDagEngine dag;
    dag.add_node({"node-old", "Old Worker", kargus::assess::StateRisk::Clean, 1000, 2000, 10, 1000, "/bin/worker", false});
    size_t pruned = dag.prune_expired_nodes(100000000000ULL, 60000000000ULL);
    TEST_ASSERT(pruned == 1, "Pruned expired node via nanosecond retention check");
    return true;
}

bool test_zero_heap_traversal_scratch_arena() {
    kargus::assess::CausalDagEngine dag;
    dag.add_node({"A", "Root", kargus::assess::StateRisk::Clean});
    dag.add_node({"B", "Left", kargus::assess::StateRisk::Clean});
    dag.add_node({"C", "Right", kargus::assess::StateRisk::Clean});
    dag.add_node({"D", "Sink", kargus::assess::StateRisk::Clean});

    dag.add_edge("A", "B");
    dag.add_edge("A", "C");
    dag.add_edge("B", "D");
    dag.add_edge("C", "D");

    std::array<kargus::assess::NodeId, 16> q_buf;
    std::array<std::pair<kargus::assess::NodeId, size_t>, 16> in_deg_buf;
    std::array<kargus::assess::NodeId, 16> visited_buf;
    kargus::assess::TraversalScratchArena scratch{q_buf, in_deg_buf, visited_buf};

    std::array<kargus::assess::NodeId, 16> order_buf;
    std::size_t count = 0;
    bool sort_ok = dag.query_topological_sort(order_buf, count, scratch);
    TEST_ASSERT(sort_ok, "query_topological_sort with TraversalScratchArena succeeds");
    TEST_ASSERT(count == 4, "query_topological_sort returned 4 nodes");
    TEST_ASSERT(order_buf[0] == "A", "query_topological_sort front is A");
    TEST_ASSERT(order_buf[3] == "D", "query_topological_sort back is D");

    std::array<kargus::assess::NodeId, 16> blast_buf;
    std::size_t blast_count = 0;
    bool blast_ok = dag.query_consequence_containment("A", blast_buf, blast_count, scratch);
    TEST_ASSERT(blast_ok, "query_consequence_containment with TraversalScratchArena succeeds");
    TEST_ASSERT(blast_count == 4, "query_consequence_containment reaches all 4 nodes from A");

    blast_count = 0;
    blast_ok = dag.query_consequence_containment("B", blast_buf, blast_count, scratch);
    TEST_ASSERT(blast_ok, "query_consequence_containment from B succeeds");
    TEST_ASSERT(blast_count == 2, "query_consequence_containment reaches B and D (size 2)");

    // Test buffer capacity exhaustion (explicit refusal)
    std::array<kargus::assess::NodeId, 2> tiny_buf;
    std::size_t tiny_count = 0;
    bool sort_tiny_ok = dag.query_topological_sort(tiny_buf, tiny_count, scratch);
    TEST_ASSERT(!sort_tiny_ok, "query_topological_sort explicitly refuses when output buffer is too small");

    return true;
}

bool test_zero_heap_non_sso_large_keys_regression() {
    std::cout << "\n--- Testing F5 Zero-Heap Traversal on Non-SSO 80+ Byte Keys ---\n";
    kargus::assess::CausalDagEngine dag;

    // Real production canonical process anchor keys exceeding 80 bytes (106 bytes each)
    const std::string node_A = "proc:v1:9b08f4c2-9e81-42e1-a08b-6c46a6f6f95d:system.slice/kargus.service:1730337000123456789:10001:4026531836";
    const std::string node_B = "proc:v1:9b08f4c2-9e81-42e1-a08b-6c46a6f6f95d:system.slice/kargus.service:1730337000123456789:10002:4026531836";
    const std::string node_C = "proc:v1:9b08f4c2-9e81-42e1-a08b-6c46a6f6f95d:system.slice/kargus.service:1730337000123456789:10003:4026531836";
    const std::string node_D = "proc:v1:9b08f4c2-9e81-42e1-a08b-6c46a6f6f95d:system.slice/kargus.service:1730337000123456789:10004:4026531836";

    TEST_ASSERT(node_A.size() >= 80, "Node A key size >= 80 bytes");
    TEST_ASSERT(node_B.size() >= 80, "Node B key size >= 80 bytes");
    TEST_ASSERT(node_C.size() >= 80, "Node C key size >= 80 bytes");
    TEST_ASSERT(node_D.size() >= 80, "Node D key size >= 80 bytes");

    dag.add_node({node_A, "RootProcess", kargus::assess::StateRisk::Clean});
    dag.add_node({node_B, "WorkerChild1", kargus::assess::StateRisk::Clean});
    dag.add_node({node_C, "WorkerChild2", kargus::assess::StateRisk::Clean});
    dag.add_node({node_D, "SinkConsumer", kargus::assess::StateRisk::Clean});

    dag.add_edge(node_A, node_B);
    dag.add_edge(node_A, node_C);
    dag.add_edge(node_B, node_D);
    dag.add_edge(node_C, node_D);

    // Pre-allocated stack buffers of std::string_view for zero-heap traversal
    std::array<std::string_view, 16> q_buf;
    std::array<std::pair<std::string_view, size_t>, 16> in_deg_buf;
    std::array<std::string_view, 16> visited_buf;
    kargus::assess::TraversalScratchArena scratch{q_buf, in_deg_buf, visited_buf};

    std::array<std::string_view, 16> order_buf;
    std::size_t count = 0;
    std::size_t needed = 0;

    // Test zero-heap topological sort on 80+ byte keys
    {
        AllocScope scope;
        bool sort_ok = dag.query_topological_sort(order_buf, count, scratch, &needed);
        TEST_ASSERT(sort_ok, "query_topological_sort succeeds with 80+ byte keys");
        TEST_ASSERT(count == 4, "query_topological_sort returned 4 nodes");
        TEST_ASSERT(needed == 4, "query_topological_sort needed == 4");
        TEST_ASSERT(scope.count() == 0, "query_topological_sort performed 0 heap allocations with non-SSO keys");
    }
    TEST_ASSERT(order_buf[0] == node_A, "query_topological_sort front is node_A");
    TEST_ASSERT(order_buf[3] == node_D, "query_topological_sort back is node_D");

    // Test zero-heap consequence containment on 80+ byte keys
    std::array<std::string_view, 16> blast_buf;
    std::size_t blast_count = 0;
    std::size_t blast_needed = 0;

    {
        AllocScope scope;
        bool blast_ok = dag.query_consequence_containment(node_A, blast_buf, blast_count, scratch, &blast_needed);
        TEST_ASSERT(blast_ok, "query_consequence_containment from node_A succeeds with 80+ byte keys");
        TEST_ASSERT(blast_count == 4, "query_consequence_containment reaches all 4 nodes from node_A");
        TEST_ASSERT(blast_needed == 4, "query_consequence_containment blast_needed == 4");
        TEST_ASSERT(scope.count() == 0, "query_consequence_containment performed 0 heap allocations with non-SSO keys");
    }

    // Intermediate node containment
    blast_count = 0;
    blast_needed = 0;
    {
        AllocScope scope;
        bool blast_ok = dag.query_consequence_containment(node_B, blast_buf, blast_count, scratch, &blast_needed);
        TEST_ASSERT(blast_ok, "query_consequence_containment from node_B succeeds with 80+ byte keys");
        TEST_ASSERT(blast_count == 2, "query_consequence_containment reaches 2 nodes from node_B");
        TEST_ASSERT(scope.count() == 0, "query_consequence_containment from node_B performed 0 heap allocations");
    }

    // Refusal handling on insufficient buffer with 0 heap allocations
    std::array<std::string_view, 2> tiny_buf;
    std::size_t tiny_count = 0;
    {
        AllocScope scope;
        bool tiny_ok = dag.query_topological_sort(tiny_buf, tiny_count, scratch);
        TEST_ASSERT(!tiny_ok, "query_topological_sort explicitly refuses when output buffer is too small");
        TEST_ASSERT(scope.count() == 0, "refusal path performed 0 heap allocations");
    }

    return true;
}

int main() {
    std::cout << "\n======================================================================\n";
    std::cout << "  K-ARGUS Zone 2 C++20 Causal DAG Engine Unit Tests (ADR-0014)\n";
    std::cout << "======================================================================\n";

    bool ok = true;
    ok &= test_empty_dag();
    ok &= test_linear_chain();
    ok &= test_diamond_dag();
    ok &= test_fast_path_cycle_prevention();
    ok &= test_self_cycle_rejection();
    ok &= test_counterfactual_intervention();
    ok &= test_bounded_memory_pruning();
    ok &= test_emergency_capacity_bounded_pruning();
    ok &= test_zero_heap_traversal_scratch_arena();
    ok &= test_zero_heap_non_sso_large_keys_regression();

    std::cout << "======================================================================\n";
    std::cout << "  Tests Run: " << g_tests_total << " | Passed: " << g_tests_passed 
              << " | Failed: " << (g_tests_total - g_tests_passed) << "\n";
    std::cout << "======================================================================\n";

    return (ok && (g_tests_total == g_tests_passed)) ? 0 : 1;
}
