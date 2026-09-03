#include <iostream>
#include <cassert>
#include <algorithm>
#include "kargus/assess/dag_engine.hpp"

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

    std::cout << "======================================================================\n";
    std::cout << "  Tests Run: " << g_tests_total << " | Passed: " << g_tests_passed 
              << " | Failed: " << (g_tests_total - g_tests_passed) << "\n";
    std::cout << "======================================================================\n";

    return (ok && (g_tests_total == g_tests_passed)) ? 0 : 1;
}
