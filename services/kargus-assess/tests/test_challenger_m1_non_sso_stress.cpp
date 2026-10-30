#include <iostream>
#include <string>
#include <string_view>
#include <vector>
#include <array>
#include <atomic>
#include <cstdlib>
#include <new>
#include <cassert>
#include <iomanip>
#include <sstream>
#include <unordered_set>

#include "kargus/assess/dag_engine.hpp"

// ============================================================================
// Global Heap Allocation Tracker (operator new/delete interposition)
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
        stop();
    }
    void stop() noexcept {
        g_track_allocs.store(false, std::memory_order_relaxed);
    }
    [[nodiscard]] size_t count() noexcept {
        stop();
        return g_alloc_count.load(std::memory_order_relaxed);
    }
    [[nodiscard]] size_t bytes() noexcept {
        stop();
        return g_alloc_bytes.load(std::memory_order_relaxed);
    }
};

// ============================================================================
// Test Framework Assertions & Metrics
// ============================================================================
static int g_tests_passed = 0;
static int g_tests_failed = 0;

#define CHK_ASSERT(cond, msg) \
    do { \
        if (!(cond)) { \
            std::cerr << "  [\033[31mFAIL\033[0m] " << msg << " (" << #cond \
                      << " at " << __FILE__ << ":" << __LINE__ << ")\n"; \
            g_tests_failed++; \
        } else { \
            std::cout << "  [\033[32mPASS\033[0m] " << msg << "\n"; \
            g_tests_passed++; \
        } \
    } while (0)

// ============================================================================
// Non-SSO Key Generators
// ============================================================================

// 1. 36-byte UUID (format: 8-4-4-4-12)
std::string make_uuid(size_t idx) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    oss << std::setw(8) << (idx + 0x10000000) << "-";
    oss << std::setw(4) << (idx & 0xffff) << "-";
    oss << "4" << std::setw(3) << (idx & 0x0fff) << "-";
    oss << "8" << std::setw(3) << (idx & 0x0fff) << "-";
    oss << std::setw(12) << (idx + 0xa00000000000ULL);
    std::string s = oss.str();
    assert(s.size() == 36);
    return s;
}

// 2. 106-byte canonical process anchor: proc:v1:<host_boot_uuid>:<cgroup_uuid>:<birth_ns>:<pid>:<mnt_ns>
std::string make_canonical_anchor(size_t idx) {
    std::ostringstream oss;
    oss << "proc:v1:9b08f4c2-9e81-42e1-a08b-6c46a6f6f95d:system.slice/kargus.service:";
    oss << (1730337000000000000ULL + idx) << ":";
    oss << (10000 + idx) << ":";
    oss << 4026531836ULL;
    std::string s = oss.str();
    assert(s.size() >= 100);
    return s;
}

// 3. Exact N-byte adversarial node string
std::string make_adversarial_key(size_t idx, size_t length) {
    std::string prefix = "node_" + std::to_string(idx) + "_len" + std::to_string(length) + "_";
    assert(prefix.size() < length);
    std::string s = prefix;
    const std::string pattern = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    while (s.size() < length) {
        size_t needed = length - s.size();
        s.append(pattern.substr(0, std::min(needed, pattern.size())));
    }
    assert(s.size() == length);
    return s;
}

// ============================================================================
// Test Suite 1: 36-Byte UUID Graph Traversals Stress Test
// ============================================================================
void test_suite_1_uuid_keys() {
    std::cout << "\n======================================================================\n";
    std::cout << "  Suite 1: 36-Byte UUID Graphs Stress Test\n";
    std::cout << "======================================================================\n";

    // Subtest 1A: Linear chain of 50 UUID nodes
    {
        kargus::assess::CausalDagEngine dag;
        constexpr size_t N = 50;
        std::vector<std::string> keys;
        keys.reserve(N);
        for (size_t i = 0; i < N; ++i) {
            keys.push_back(make_uuid(i));
            dag.add_node({keys.back(), "Proc", kargus::assess::StateRisk::Clean});
            if (i > 0) {
                dag.add_edge(keys[i - 1], keys[i]);
            }
        }
        CHK_ASSERT(dag.node_count() == N, "Chain graph node_count == 50");
        CHK_ASSERT(dag.edge_count() == N - 1, "Chain graph edge_count == 49");

        std::array<std::string_view, N + 16> q_buf;
        std::array<std::pair<std::string_view, size_t>, N + 16> in_deg_buf;
        std::array<std::string_view, N + 16> visited_buf;
        kargus::assess::TraversalScratchArena scratch(q_buf, in_deg_buf, visited_buf);

        std::array<std::string_view, N + 16> out_order;
        size_t count = 0;
        size_t needed = 0;

        // Topo sort on 50 UUIDs
        {
            AllocScope scope;
            bool ok = dag.query_topological_sort(out_order, count, scratch, &needed);
            CHK_ASSERT(ok, "query_topological_sort on 50 UUID chain succeeded");
            CHK_ASSERT(count == N, "topo sort count == 50");
            CHK_ASSERT(needed == N, "topo sort needed == 50");
            CHK_ASSERT(scope.count() == 0, "UUID chain topo sort heap allocations strictly 0 (actual: " + std::to_string(scope.count()) + ")");
        }

        // Verify topological order constraint: keys[i] appears at index i
        bool order_valid = true;
        for (size_t i = 0; i < N; ++i) {
            if (out_order[i] != keys[i]) {
                order_valid = false;
                break;
            }
        }
        CHK_ASSERT(order_valid, "Topological order matches linear chain sequence");

        // Consequence containment from root keys[0] (should reach all 50)
        std::array<std::string_view, N + 16> blast_buf;
        size_t blast_count = 0;
        size_t blast_needed = 0;
        {
            AllocScope scope;
            bool ok = dag.query_consequence_containment(keys[0], blast_buf, blast_count, scratch, &blast_needed);
            CHK_ASSERT(ok, "containment from root UUID succeeded");
            CHK_ASSERT(blast_count == N, "containment reaches all 50 nodes");
            CHK_ASSERT(blast_needed == N, "containment needed == 50");
            CHK_ASSERT(scope.count() == 0, "root UUID containment heap allocations strictly 0");
        }

        // Consequence containment from middle node keys[25] (should reach 25 nodes)
        blast_count = 0;
        blast_needed = 0;
        {
            AllocScope scope;
            bool ok = dag.query_consequence_containment(keys[25], blast_buf, blast_count, scratch, &blast_needed);
            CHK_ASSERT(ok, "containment from middle UUID succeeded");
            CHK_ASSERT(blast_count == 25, "containment from middle reaches 25 nodes");
            CHK_ASSERT(blast_needed == 25, "containment needed == 25");
            CHK_ASSERT(scope.count() == 0, "middle UUID containment heap allocations strictly 0");
        }

        // Consequence containment from sink keys[49] (should reach 1 node)
        blast_count = 0;
        blast_needed = 0;
        {
            AllocScope scope;
            bool ok = dag.query_consequence_containment(keys[N - 1], blast_buf, blast_count, scratch, &blast_needed);
            CHK_ASSERT(ok, "containment from sink UUID succeeded");
            CHK_ASSERT(blast_count == 1, "containment from sink reaches 1 node");
            CHK_ASSERT(blast_needed == 1, "containment needed == 1");
            CHK_ASSERT(scope.count() == 0, "sink UUID containment heap allocations strictly 0");
        }
    }

    // Subtest 1B: Non-existent UUID lookup
    {
        kargus::assess::CausalDagEngine dag;
        dag.add_node({make_uuid(1), "P1", kargus::assess::StateRisk::Clean});
        std::array<std::string_view, 16> q_buf;
        std::array<std::pair<std::string_view, size_t>, 16> in_deg_buf;
        std::array<std::string_view, 16> visited_buf;
        kargus::assess::TraversalScratchArena scratch(q_buf, in_deg_buf, visited_buf);

        std::array<std::string_view, 16> blast_buf;
        size_t blast_count = 999;
        size_t blast_needed = 999;
        std::string missing_uuid = "ffffffff-ffff-4fff-bfff-ffffffffffff";

        AllocScope scope;
        bool ok = dag.query_consequence_containment(missing_uuid, blast_buf, blast_count, scratch, &blast_needed);
        CHK_ASSERT(ok, "query_consequence_containment for missing UUID returns true");
        CHK_ASSERT(blast_count == 0, "missing UUID blast_count == 0");
        CHK_ASSERT(blast_needed == 0, "missing UUID blast_needed == 0");
        CHK_ASSERT(scope.count() == 0, "missing UUID lookup makes strictly 0 heap allocations");
    }
}

// ============================================================================
// Test Suite 2: 106-Byte Canonical Process Anchor Stress Test
// ============================================================================
void test_suite_2_canonical_process_anchors() {
    std::cout << "\n======================================================================\n";
    std::cout << "  Suite 2: 106-Byte Canonical Process Anchors Stress Test\n";
    std::cout << "======================================================================\n";

    // Process hierarchy: 1 Root -> 10 Services -> 5 Workers per Service (61 nodes total)
    kargus::assess::CausalDagEngine dag;
    const std::string root_anchor = make_canonical_anchor(0);
    dag.add_node({root_anchor, "init_systemd", kargus::assess::StateRisk::Clean});

    std::vector<std::string> service_anchors;
    std::vector<std::string> worker_anchors;

    size_t anchor_counter = 1;
    for (size_t s = 0; s < 10; ++s) {
        std::string s_anchor = make_canonical_anchor(anchor_counter++);
        service_anchors.push_back(s_anchor);
        dag.add_node({s_anchor, "service_" + std::to_string(s), kargus::assess::StateRisk::Clean});
        dag.add_edge(root_anchor, s_anchor);

        for (size_t w = 0; w < 5; ++w) {
            std::string w_anchor = make_canonical_anchor(anchor_counter++);
            worker_anchors.push_back(w_anchor);
            dag.add_node({w_anchor, "worker_" + std::to_string(s) + "_" + std::to_string(w), kargus::assess::StateRisk::Clean});
            dag.add_edge(s_anchor, w_anchor);
        }
    }
    const size_t total_nodes = 1 + 10 + 50; // 61 nodes
    CHK_ASSERT(dag.node_count() == total_nodes, "Process hierarchy node_count == 61");
    CHK_ASSERT(dag.edge_count() == 60, "Process hierarchy edge_count == 60");

    std::array<std::string_view, 128> q_buf;
    std::array<std::pair<std::string_view, size_t>, 128> in_deg_buf;
    std::array<std::string_view, 128> visited_buf;
    kargus::assess::TraversalScratchArena scratch(q_buf, in_deg_buf, visited_buf);

    std::array<std::string_view, 128> out_order;
    size_t count = 0;
    size_t needed = 0;

    // Topo sort on 61 process anchors
    {
        AllocScope scope;
        bool ok = dag.query_topological_sort(out_order, count, scratch, &needed);
        CHK_ASSERT(ok, "query_topological_sort on 61 process anchors succeeded");
        CHK_ASSERT(count == total_nodes, "topo sort count == 61");
        CHK_ASSERT(needed == total_nodes, "topo sort needed == 61");
        CHK_ASSERT(scope.count() == 0, "106-byte anchor topo sort heap allocations strictly 0 (actual: " + std::to_string(scope.count()) + ")");
    }

    // Verify root is first in topo sort
    CHK_ASSERT(out_order[0] == root_anchor, "Root process anchor appears first in topological order");

    // Containment from root: reaches all 61 processes
    std::array<std::string_view, 128> blast_buf;
    size_t blast_count = 0;
    size_t blast_needed = 0;
    {
        AllocScope scope;
        bool ok = dag.query_consequence_containment(root_anchor, blast_buf, blast_count, scratch, &blast_needed);
        CHK_ASSERT(ok, "query_consequence_containment from root anchor succeeded");
        CHK_ASSERT(blast_count == total_nodes, "root containment blast_count == 61");
        CHK_ASSERT(blast_needed == total_nodes, "root containment blast_needed == 61");
        CHK_ASSERT(scope.count() == 0, "root anchor containment heap allocations strictly 0");
    }

    // Containment from service_0: reaches service_0 + 5 workers = 6 processes
    blast_count = 0;
    blast_needed = 0;
    {
        AllocScope scope;
        bool ok = dag.query_consequence_containment(service_anchors[0], blast_buf, blast_count, scratch, &blast_needed);
        CHK_ASSERT(ok, "query_consequence_containment from service anchor succeeded");
        CHK_ASSERT(blast_count == 6, "service containment blast_count == 6 (service + 5 workers)");
        CHK_ASSERT(blast_needed == 6, "service containment blast_needed == 6");
        CHK_ASSERT(scope.count() == 0, "service anchor containment heap allocations strictly 0");
    }

    // Dense graph of 30 process anchors (30 * 29 / 2 = 435 edges)
    {
        kargus::assess::CausalDagEngine dense_dag;
        constexpr size_t DENSE_N = 30;
        std::vector<std::string> anchors;
        anchors.reserve(DENSE_N);
        for (size_t i = 0; i < DENSE_N; ++i) {
            anchors.push_back(make_canonical_anchor(1000 + i));
            dense_dag.add_node({anchors.back(), "Proc", kargus::assess::StateRisk::Clean});
        }
        for (size_t i = 0; i < DENSE_N; ++i) {
            for (size_t j = i + 1; j < DENSE_N; ++j) {
                dense_dag.add_edge(anchors[i], anchors[j]);
            }
        }
        CHK_ASSERT(dense_dag.edge_count() == 435, "Dense 30-node anchor DAG has 435 edges");

        std::array<std::string_view, 64> d_q_buf;
        std::array<std::pair<std::string_view, size_t>, 64> d_in_deg_buf;
        std::array<std::string_view, 64> d_visited_buf;
        kargus::assess::TraversalScratchArena d_scratch(d_q_buf, d_in_deg_buf, d_visited_buf);

        std::array<std::string_view, 64> d_order;
        size_t d_count = 0;
        size_t d_needed = 0;

        AllocScope scope;
        bool ok = dense_dag.query_topological_sort(d_order, d_count, d_scratch, &d_needed);
        CHK_ASSERT(ok, "dense 435-edge anchor DAG topo sort succeeded");
        CHK_ASSERT(d_count == DENSE_N, "dense topo sort count == 30");
        CHK_ASSERT(d_needed == DENSE_N, "dense topo sort needed == 30");
        CHK_ASSERT(scope.count() == 0, "dense anchor topo sort heap allocations strictly 0");
    }
}

// ============================================================================
// Test Suite 3: 256-Byte Adversarial Node Strings Stress Test
// ============================================================================
void test_suite_3_adversarial_256_byte_strings() {
    std::cout << "\n======================================================================\n";
    std::cout << "  Suite 3: 256-Byte Adversarial Node Strings Stress Test\n";
    std::cout << "======================================================================\n";

    constexpr size_t KEY_LEN = 256;
    constexpr size_t N = 64;

    kargus::assess::CausalDagEngine dag;
    std::vector<std::string> keys;
    keys.reserve(N);
    for (size_t i = 0; i < N; ++i) {
        keys.push_back(make_adversarial_key(i, KEY_LEN));
        CHK_ASSERT(keys.back().size() == KEY_LEN, "Key " + std::to_string(i) + " size == 256 bytes");
        dag.add_node({keys.back(), "AdversarialPayload", kargus::assess::StateRisk::Clean});
    }

    // Build diamond-lattice DAG:
    // node 0 -> {1, 2, 3, 4}
    // {1, 2, 3, 4} -> each connected to {5..12}
    // and so on down to sink node N-1
    for (size_t i = 0; i < N - 1; ++i) {
        dag.add_edge(keys[i], keys[i + 1]);
        if (i + 4 < N) {
            dag.add_edge(keys[i], keys[i + 4]);
        }
    }

    std::array<std::string_view, 128> q_buf;
    std::array<std::pair<std::string_view, size_t>, 128> in_deg_buf;
    std::array<std::string_view, 128> visited_buf;
    kargus::assess::TraversalScratchArena scratch(q_buf, in_deg_buf, visited_buf);

    std::array<std::string_view, 128> out_order;
    size_t count = 0;
    size_t needed = 0;

    // Topo sort on 64 x 256-byte keys
    {
        AllocScope scope;
        bool ok = dag.query_topological_sort(out_order, count, scratch, &needed);
        CHK_ASSERT(ok, "query_topological_sort on 256-byte keys succeeded");
        CHK_ASSERT(count == N, "topo sort count == 64");
        CHK_ASSERT(needed == N, "topo sort needed == 64");
        CHK_ASSERT(scope.count() == 0, "256-byte keys topo sort heap allocations strictly 0 (actual: " + std::to_string(scope.count()) + ")");
    }

    // Verify ordering validity: all forward edges preserved
    std::unordered_map<std::string_view, size_t> pos_map;
    for (size_t i = 0; i < count; ++i) {
        pos_map[out_order[i]] = i;
    }
    bool order_ok = true;
    for (size_t i = 0; i < N - 1; ++i) {
        if (pos_map[keys[i]] >= pos_map[keys[i + 1]]) {
            order_ok = false;
            break;
        }
    }
    CHK_ASSERT(order_ok, "All edges obey topological order constraints with 256-byte keys");

    // Consequence containment on 256-byte keys
    std::array<std::string_view, 128> blast_buf;
    size_t blast_count = 0;
    size_t blast_needed = 0;

    {
        AllocScope scope;
        bool ok = dag.query_consequence_containment(keys[0], blast_buf, blast_count, scratch, &blast_needed);
        CHK_ASSERT(ok, "containment from root 256-byte key succeeded");
        CHK_ASSERT(blast_count == N, "containment reaches all 64 nodes");
        CHK_ASSERT(blast_needed == N, "containment needed == 64");
        CHK_ASSERT(scope.count() == 0, "256-byte key containment heap allocations strictly 0");
    }

    // Intermediate containment
    blast_count = 0;
    blast_needed = 0;
    {
        AllocScope scope;
        bool ok = dag.query_consequence_containment(keys[N - 5], blast_buf, blast_count, scratch, &blast_needed);
        CHK_ASSERT(ok, "containment from near-leaf 256-byte key succeeded");
        CHK_ASSERT(blast_count == 5, "near-leaf containment blast_count == 5");
        CHK_ASSERT(scope.count() == 0, "near-leaf 256-byte key containment heap allocations strictly 0");
    }

    // Disconnected components with 256-byte keys (5 components x 10 nodes = 50 nodes)
    {
        kargus::assess::CausalDagEngine disc_dag;
        std::vector<std::string> d_keys;
        d_keys.reserve(50);
        for (size_t c = 0; c < 5; ++c) {
            for (size_t i = 0; i < 10; ++i) {
                size_t id = c * 10 + i;
                std::string k = make_adversarial_key(id, 256);
                d_keys.push_back(k);
                disc_dag.add_node({k, "DiscProc", kargus::assess::StateRisk::Clean});
                if (i > 0) {
                    disc_dag.add_edge(d_keys[id - 1], k);
                }
            }
        }
        CHK_ASSERT(disc_dag.node_count() == 50, "Disconnected DAG node_count == 50");

        std::array<std::string_view, 64> disc_q_buf;
        std::array<std::pair<std::string_view, size_t>, 64> disc_in_deg_buf;
        std::array<std::string_view, 64> disc_visited_buf;
        kargus::assess::TraversalScratchArena disc_scratch(disc_q_buf, disc_in_deg_buf, disc_visited_buf);

        std::array<std::string_view, 64> disc_order;
        size_t d_count = 0;
        size_t d_needed = 0;

        AllocScope scope;
        bool ok = disc_dag.query_topological_sort(disc_order, d_count, disc_scratch, &d_needed);
        CHK_ASSERT(ok, "disconnected 256-byte key topo sort succeeded");
        CHK_ASSERT(d_count == 50, "disconnected topo sort count == 50");
        CHK_ASSERT(scope.count() == 0, "disconnected 256-byte topo sort heap allocations strictly 0");

        // Containment on component 2 root (d_keys[20])
        std::array<std::string_view, 64> comp_blast;
        size_t c_blast_count = 0;
        size_t c_blast_needed = 0;
        bool b_ok = disc_dag.query_consequence_containment(d_keys[20], comp_blast, c_blast_count, disc_scratch, &c_blast_needed);
        CHK_ASSERT(b_ok, "containment on component 2 root succeeded");
        CHK_ASSERT(c_blast_count == 10, "containment reaches exactly 10 nodes of component 2");
        CHK_ASSERT(scope.count() == 0, "component containment on 256-byte keys heap allocations strictly 0");
    }
}

// ============================================================================
// Test Suite 4: Extreme Key Lengths (512-Byte & 1024-Byte Strings) Stress Test
// ============================================================================
void test_suite_4_extreme_key_lengths() {
    std::cout << "\n======================================================================\n";
    std::cout << "  Suite 4: Extreme Key Lengths (512-Byte & 1024-Byte Strings)\n";
    std::cout << "======================================================================\n";

    kargus::assess::CausalDagEngine dag;
    std::vector<std::string> keys;

    // 10 nodes of 512 bytes
    for (size_t i = 0; i < 10; ++i) {
        keys.push_back(make_adversarial_key(i, 512));
        dag.add_node({keys.back(), "Payload512", kargus::assess::StateRisk::Clean});
    }
    // 10 nodes of 1024 bytes
    for (size_t i = 0; i < 10; ++i) {
        keys.push_back(make_adversarial_key(10 + i, 1024));
        dag.add_node({keys.back(), "Payload1024", kargus::assess::StateRisk::Clean});
    }

    // Connect in a chain: 512-byte nodes -> 1024-byte nodes
    for (size_t i = 0; i < 19; ++i) {
        dag.add_edge(keys[i], keys[i + 1]);
    }
    CHK_ASSERT(dag.node_count() == 20, "Extreme key length DAG node_count == 20");

    std::array<std::string_view, 32> q_buf;
    std::array<std::pair<std::string_view, size_t>, 32> in_deg_buf;
    std::array<std::string_view, 32> visited_buf;
    kargus::assess::TraversalScratchArena scratch(q_buf, in_deg_buf, visited_buf);

    std::array<std::string_view, 32> out_order;
    size_t count = 0;
    size_t needed = 0;

    {
        AllocScope scope;
        bool ok = dag.query_topological_sort(out_order, count, scratch, &needed);
        CHK_ASSERT(ok, "query_topological_sort on 512/1024-byte keys succeeded");
        CHK_ASSERT(count == 20, "count == 20");
        CHK_ASSERT(needed == 20, "needed == 20");
        CHK_ASSERT(scope.count() == 0, "512/1024-byte keys topo sort heap allocations strictly 0");
    }

    std::array<std::string_view, 32> blast_buf;
    size_t blast_count = 0;
    size_t blast_needed = 0;

    {
        AllocScope scope;
        bool ok = dag.query_consequence_containment(keys[0], blast_buf, blast_count, scratch, &blast_needed);
        CHK_ASSERT(ok, "containment from 512-byte root succeeded");
        CHK_ASSERT(blast_count == 20, "blast_count == 20");
        CHK_ASSERT(scope.count() == 0, "512/1024-byte keys containment heap allocations strictly 0");
    }
}

// ============================================================================
// Test Suite 5: Heterogeneous Key Mixture Stress Test
// ============================================================================
void test_suite_5_heterogeneous_key_mixture() {
    std::cout << "\n======================================================================\n";
    std::cout << "  Suite 5: Heterogeneous Key Mixture Stress Test\n";
    std::cout << "======================================================================\n";

    kargus::assess::CausalDagEngine dag;
    std::vector<std::string> keys = {
        "p4",                                                               // 2 bytes (SSO)
        "sso_boundary_exact_22",                                            // 22 bytes (Exact libc++ SSO boundary)
        "non_sso_boundary_len23_",                                          // 23 bytes (SSO + 1 byte)
        "36_char_uuid_00000000-0000-4000-800",                              // 36 bytes (UUID)
        "proc:v1:9b08f4c2-9e81-42e1-a08b-6c46a6f6f95d:slice:173000:10:402", // 66 bytes (medium anchor)
        make_canonical_anchor(42),                                          // 106 bytes (canonical anchor)
        make_adversarial_key(1, 256),                                       // 256 bytes
        make_adversarial_key(2, 512)                                        // 512 bytes
    };

    for (size_t i = 0; i < keys.size(); ++i) {
        dag.add_node({keys[i], "MixedNode", kargus::assess::StateRisk::Clean});
        if (i > 0) {
            dag.add_edge(keys[i - 1], keys[i]);
        }
    }

    std::array<std::string_view, 16> q_buf;
    std::array<std::pair<std::string_view, size_t>, 16> in_deg_buf;
    std::array<std::string_view, 16> visited_buf;
    kargus::assess::TraversalScratchArena scratch(q_buf, in_deg_buf, visited_buf);

    std::array<std::string_view, 16> out_order;
    size_t count = 0;
    size_t needed = 0;

    {
        AllocScope scope;
        bool ok = dag.query_topological_sort(out_order, count, scratch, &needed);
        CHK_ASSERT(ok, "query_topological_sort on mixed key lengths succeeded");
        CHK_ASSERT(count == keys.size(), "count == 8");
        CHK_ASSERT(scope.count() == 0, "mixed key lengths topo sort heap allocations strictly 0");
    }

    std::array<std::string_view, 16> blast_buf;
    size_t blast_count = 0;
    size_t blast_needed = 0;

    {
        AllocScope scope;
        bool ok = dag.query_consequence_containment(keys[0], blast_buf, blast_count, scratch, &blast_needed);
        CHK_ASSERT(ok, "containment from SSO root across non-SSO keys succeeded");
        CHK_ASSERT(blast_count == keys.size(), "blast_count == 8");
        CHK_ASSERT(scope.count() == 0, "mixed key containment heap allocations strictly 0");
    }
}

// ============================================================================
// Test Suite 6: Adversarial Refusal & Buffer Underflow Matrix (256-Byte Keys)
// ============================================================================
void test_suite_6_refusal_and_underflow_matrix() {
    std::cout << "\n======================================================================\n";
    std::cout << "  Suite 6: Adversarial Refusal & Buffer Underflow Matrix (256-Byte Keys)\n";
    std::cout << "======================================================================\n";

    constexpr size_t N = 20;
    kargus::assess::CausalDagEngine dag;
    std::vector<std::string> keys;
    keys.reserve(N);
    for (size_t i = 0; i < N; ++i) {
        keys.push_back(make_adversarial_key(i, 256));
        dag.add_node({keys.back(), "Proc", kargus::assess::StateRisk::Clean});
        if (i > 0) {
            dag.add_edge(keys[i - 1], keys[i]);
        }
    }

    std::array<std::string_view, N> full_q;
    std::array<std::pair<std::string_view, size_t>, N> full_in_deg;
    std::array<std::string_view, N> full_vis;

    // Condition 1: out_order underflow (capacity 10 < needed 20)
    {
        kargus::assess::TraversalScratchArena scratch(full_q, full_in_deg, full_vis);
        std::array<std::string_view, 10> tiny_out;
        size_t count = 999;
        size_t needed = 0;

        AllocScope scope;
        bool ok = dag.query_topological_sort(tiny_out, count, scratch, &needed);
        CHK_ASSERT(!ok, "out_order underflow cleanly refused");
        CHK_ASSERT(count == 0, "out_count reset to 0 on refusal");
        CHK_ASSERT(needed == N, "needed correctly reports 20");
        CHK_ASSERT(scope.count() == 0, "out_order underflow heap allocations strictly 0");
    }

    // Condition 2: queue_scratch underflow (capacity 8 < needed 20)
    {
        std::array<std::string_view, 8> small_q;
        kargus::assess::TraversalScratchArena scratch(small_q, full_in_deg, full_vis);
        std::array<std::string_view, N> out_order;
        size_t count = 999;
        size_t needed = 0;

        AllocScope scope;
        bool ok = dag.query_topological_sort(out_order, count, scratch, &needed);
        CHK_ASSERT(!ok, "queue_scratch underflow cleanly refused");
        CHK_ASSERT(count == 0, "out_count reset to 0 on queue underflow");
        CHK_ASSERT(needed == N, "needed correctly reports 20");
        CHK_ASSERT(scope.count() == 0, "queue_scratch underflow heap allocations strictly 0");
    }

    // Condition 3: in_degree_scratch underflow (capacity 8 < needed 20)
    {
        std::array<std::pair<std::string_view, size_t>, 8> small_in_deg;
        kargus::assess::TraversalScratchArena scratch(full_q, small_in_deg, full_vis);
        std::array<std::string_view, N> out_order;
        size_t count = 999;
        size_t needed = 0;

        AllocScope scope;
        bool ok = dag.query_topological_sort(out_order, count, scratch, &needed);
        CHK_ASSERT(!ok, "in_degree_scratch underflow cleanly refused");
        CHK_ASSERT(count == 0, "out_count reset to 0 on in_degree underflow");
        CHK_ASSERT(needed == N, "needed correctly reports 20");
        CHK_ASSERT(scope.count() == 0, "in_degree_scratch underflow heap allocations strictly 0");
    }

    // Condition 4: out_blast_radius underflow in containment (capacity 5 < reachable 20)
    {
        kargus::assess::TraversalScratchArena scratch(full_q, full_in_deg, full_vis);
        std::array<std::string_view, 5> small_blast;
        size_t blast_count = 999;
        size_t blast_needed = 0;

        AllocScope scope;
        bool ok = dag.query_consequence_containment(keys[0], small_blast, blast_count, scratch, &blast_needed);
        CHK_ASSERT(!ok, "out_blast_radius underflow cleanly refused");
        CHK_ASSERT(blast_count == 5, "blast_count capped to capacity 5");
        CHK_ASSERT(blast_needed == N, "blast_needed correctly reports 20");
        CHK_ASSERT(small_blast[0] == keys[0], "first reachable node copied before refusal");
        CHK_ASSERT(scope.count() == 0, "out_blast_radius underflow heap allocations strictly 0");
    }

    // Condition 5: queue_scratch underflow in containment
    {
        std::array<std::string_view, 8> small_q;
        kargus::assess::TraversalScratchArena scratch(small_q, full_in_deg, full_vis);
        std::array<std::string_view, N> blast_buf;
        size_t blast_count = 999;
        size_t blast_needed = 0;

        AllocScope scope;
        bool ok = dag.query_consequence_containment(keys[0], blast_buf, blast_count, scratch, &blast_needed);
        CHK_ASSERT(!ok, "containment queue_scratch underflow cleanly refused");
        CHK_ASSERT(blast_count == 0, "blast_count reset to 0");
        CHK_ASSERT(scope.count() == 0, "containment queue underflow heap allocations strictly 0");
    }

    // Condition 6: in_degree_scratch underflow in containment
    {
        std::array<std::pair<std::string_view, size_t>, 8> small_in_deg;
        kargus::assess::TraversalScratchArena scratch(full_q, small_in_deg, full_vis);
        std::array<std::string_view, N> blast_buf;
        size_t blast_count = 999;
        size_t blast_needed = 0;

        AllocScope scope;
        bool ok = dag.query_consequence_containment(keys[0], blast_buf, blast_count, scratch, &blast_needed);
        CHK_ASSERT(!ok, "containment in_degree_scratch underflow cleanly refused");
        CHK_ASSERT(blast_count == 0, "blast_count reset to 0");
        CHK_ASSERT(scope.count() == 0, "containment in_degree underflow heap allocations strictly 0");
    }

    // Condition 7: visited_scratch underflow in containment
    {
        std::array<std::string_view, 8> small_vis;
        kargus::assess::TraversalScratchArena scratch(full_q, full_in_deg, small_vis);
        std::array<std::string_view, N> blast_buf;
        size_t blast_count = 999;
        size_t blast_needed = 0;

        AllocScope scope;
        bool ok = dag.query_consequence_containment(keys[0], blast_buf, blast_count, scratch, &blast_needed);
        CHK_ASSERT(!ok, "containment visited_scratch underflow cleanly refused");
        CHK_ASSERT(blast_count == 0, "blast_count reset to 0");
        CHK_ASSERT(scope.count() == 0, "containment visited underflow heap allocations strictly 0");
    }
}

// ============================================================================
// Test Suite 7: Cycle Detection in Topological Sort (256-Byte Keys)
// ============================================================================
void test_suite_7_cycle_detection_non_sso() {
    std::cout << "\n======================================================================\n";
    std::cout << "  Suite 7: Cycle Detection in Topological Sort (256-Byte Keys)\n";
    std::cout << "======================================================================\n";

    kargus::assess::CausalDagEngine dag;
    std::string node_A = make_adversarial_key(100, 256);
    std::string node_B = make_adversarial_key(101, 256);
    std::string node_C = make_adversarial_key(102, 256);

    dag.add_node({node_A, "NodeA", kargus::assess::StateRisk::Clean});
    dag.add_node({node_B, "NodeB", kargus::assess::StateRisk::Clean});
    dag.add_node({node_C, "NodeC", kargus::assess::StateRisk::Clean});

    dag.add_edge(node_A, node_B);
    dag.add_edge(node_B, node_C);

    // Note: dag.add_edge will reject cycles if cycle checking is enabled.
    // Let's verify that cycle rejection during traversal also performs 0 allocations:
    // If add_edge rejects C -> A:
    bool add_cycle = dag.add_edge(node_C, node_A);
    CHK_ASSERT(!add_cycle, "DAG engine properly rejected cyclic edge C -> A");

    std::array<std::string_view, 8> q_buf;
    std::array<std::pair<std::string_view, size_t>, 8> in_deg_buf;
    std::array<std::string_view, 8> visited_buf;
    kargus::assess::TraversalScratchArena scratch(q_buf, in_deg_buf, visited_buf);

    std::array<std::string_view, 8> out_order;
    size_t count = 0;
    size_t needed = 0;

    AllocScope scope;
    bool ok = dag.query_topological_sort(out_order, count, scratch, &needed);
    CHK_ASSERT(ok, "topological sort on valid 3-node graph succeeds");
    CHK_ASSERT(count == 3, "count == 3");
    CHK_ASSERT(scope.count() == 0, "topo sort after cycle rejection heap allocations strictly 0");
}

// ============================================================================
// Test Suite 8: High-Iteration Stress Test (10,000 Repeated Traversals)
// ============================================================================
void test_suite_8_repeated_stress_loop() {
    std::cout << "\n======================================================================\n";
    std::cout << "  Suite 8: High-Iteration Stress Loop (10,000 Repeated Traversals)\n";
    std::cout << "======================================================================\n";

    kargus::assess::CausalDagEngine dag;
    constexpr size_t N = 16;
    std::vector<std::string> keys;
    for (size_t i = 0; i < N; ++i) {
        keys.push_back(make_canonical_anchor(i));
        dag.add_node({keys.back(), "Proc", kargus::assess::StateRisk::Clean});
        if (i > 0) {
            dag.add_edge(keys[i - 1], keys[i]);
        }
    }

    std::array<std::string_view, 32> q_buf;
    std::array<std::pair<std::string_view, size_t>, 32> in_deg_buf;
    std::array<std::string_view, 32> visited_buf;
    kargus::assess::TraversalScratchArena scratch(q_buf, in_deg_buf, visited_buf);

    std::array<std::string_view, 32> out_order;
    std::array<std::string_view, 32> blast_buf;

    constexpr size_t ITERATIONS = 10000;
    size_t total_topo_count = 0;
    size_t total_blast_count = 0;

    size_t iters_alloc_count = 999;
    size_t iters_alloc_bytes = 999;
    {
        AllocScope scope;
        for (size_t it = 0; it < ITERATIONS; ++it) {
            size_t count = 0;
            dag.query_topological_sort(out_order, count, scratch);
            total_topo_count += count;

            size_t b_count = 0;
            dag.query_consequence_containment(keys[0], blast_buf, b_count, scratch);
            total_blast_count += b_count;
        }
        iters_alloc_count = scope.count();
        iters_alloc_bytes = scope.bytes();
    }
    CHK_ASSERT(iters_alloc_count == 0, 
        "10,000 repeated traversals strictly made 0 heap allocations (actual: " + std::to_string(iters_alloc_count) + ")");
    CHK_ASSERT(iters_alloc_bytes == 0, 
        "10,000 repeated traversals strictly allocated 0 bytes (actual: " + std::to_string(iters_alloc_bytes) + ")");
}

// ============================================================================
// Test Suite 9: NodeId Compatibility Overload Allocation Characterization
// ============================================================================
void test_suite_9_nodeid_compatibility_overload() {
    std::cout << "\n======================================================================\n";
    std::cout << "  Suite 9: NodeId Compatibility Overload Characterization\n";
    std::cout << "======================================================================\n";

    kargus::assess::CausalDagEngine dag;
    constexpr size_t N = 8;
    std::vector<std::string> keys;
    for (size_t i = 0; i < N; ++i) {
        keys.push_back(make_canonical_anchor(i)); // 106 bytes each
        dag.add_node({keys.back(), "Proc", kargus::assess::StateRisk::Clean});
        if (i > 0) {
            dag.add_edge(keys[i - 1], keys[i]);
        }
    }

    // Subtest 9A: Using std::string_view scratch with pre-reserved NodeId out_order
    {
        std::array<std::string_view, 16> q_buf;
        std::array<std::pair<std::string_view, size_t>, 16> in_deg_buf;
        std::array<std::string_view, 16> visited_buf;
        kargus::assess::TraversalScratchArena scratch(q_buf, in_deg_buf, visited_buf);

        std::array<kargus::assess::NodeId, 16> pre_reserved_out;
        for (auto& s : pre_reserved_out) {
            s.reserve(256); // Pre-reserve capacity to avoid reallocation
        }

        size_t count = 0;
        size_t needed = 0;
        size_t allocs = 999;
        {
            AllocScope scope;
            bool ok = dag.query_topological_sort(pre_reserved_out, count, scratch, &needed);
            allocs = scope.count();
            CHK_ASSERT(ok, "query_topological_sort with pre-reserved NodeId output succeeded");
            CHK_ASSERT(count == N, "count == 8");
        }
        std::cout << "  [EMPIRICAL MEASUREMENT] Pre-reserved NodeId output allocations: " << allocs << " calls\n";
        CHK_ASSERT(allocs == 0, "Pre-reserved NodeId output achieves strictly 0 heap allocations");
    }

    // Subtest 9B: Characterize unreserved NodeId output buffer behavior
    {
        std::array<std::string_view, 16> q_buf;
        std::array<std::pair<std::string_view, size_t>, 16> in_deg_buf;
        std::array<std::string_view, 16> visited_buf;
        kargus::assess::TraversalScratchArena scratch(q_buf, in_deg_buf, visited_buf);

        std::array<kargus::assess::NodeId, 16> unreserved_out; // Default constructed (capacity <= 22)
        size_t count = 0;
        size_t needed = 0;
        size_t allocs = 0;
        {
            AllocScope scope;
            dag.query_topological_sort(unreserved_out, count, scratch, &needed);
            allocs = scope.count();
        }
        std::cout << "  [EMPIRICAL MEASUREMENT] Unreserved NodeId output triggers " << allocs 
                  << " allocations (std::string copy assignment on non-SSO keys)\n";
        CHK_ASSERT(allocs == N, "Unreserved NodeId output triggers exactly 1 allocation per non-SSO node assignment (N=8)");
    }
}

// ============================================================================
// Main Execution
// ============================================================================
int main() {
    std::cout << "======================================================================\n";
    std::cout << "  K-ARGUS Milestone 1 Iteration 2 Adversarial Stress Test Harness\n";
    std::cout << "  F5 Non-SSO Zero-Heap Invariant Verification (36B, 106B, 256B Keys)\n";
    std::cout << "======================================================================\n";

    test_suite_1_uuid_keys();
    test_suite_2_canonical_process_anchors();
    test_suite_3_adversarial_256_byte_strings();
    test_suite_4_extreme_key_lengths();
    test_suite_5_heterogeneous_key_mixture();
    test_suite_6_refusal_and_underflow_matrix();
    test_suite_7_cycle_detection_non_sso();
    test_suite_8_repeated_stress_loop();
    test_suite_9_nodeid_compatibility_overload();

    std::cout << "\n======================================================================\n";
    std::cout << "  Stress Test Summary: " << g_tests_passed << " Passed, " << g_tests_failed << " Failed\n";
    std::cout << "======================================================================\n";

    return (g_tests_failed == 0) ? 0 : 1;
}
