#include "kargus/assess/dag_engine.hpp"
#include "kargus/assess/evidence_graph.hpp"
#include "kargus/assess/query_window.hpp"
#include "kargus/assess/causal_cycle_detector.hpp"
#include <iostream>
#include <cassert>
#include <algorithm>
#include <vector>

using namespace kargus::assess;

void test_linear_chain_fixture() {
    CausalDagEngine dag;
    assert(dag.add_node({"A", "Node A", StateRisk::Clean}));
    assert(dag.add_node({"B", "Node B", StateRisk::Clean}));
    assert(dag.add_node({"C", "Node C", StateRisk::Clean}));
    assert(dag.add_node({"D", "Node D", StateRisk::Clean}));

    assert(dag.add_edge("A", "B", 1.0, EdgeType::Lineage));
    assert(dag.add_edge("B", "C", 1.0, EdgeType::Lineage));
    assert(dag.add_edge("C", "D", 1.0, EdgeType::Lineage));

    assert(!dag.has_cycle());
    auto sorted = dag.topological_sort();
    assert(sorted.size() == 4);
    assert(sorted[0] == "A" && sorted[1] == "B" && sorted[2] == "C" && sorted[3] == "D");

    auto blast_a = dag.simulate_consequence_containment("A");
    assert(blast_a.size() == 4);

    auto blast_c = dag.simulate_consequence_containment("C");
    assert(blast_c.size() == 2);
    assert(std::find(blast_c.begin(), blast_c.end(), "C") != blast_c.end());
    assert(std::find(blast_c.begin(), blast_c.end(), "D") != blast_c.end());

    std::cout << "  [PASS] Scenario GRAPH-CHAIN-01: Linear chain topology and blast radius verified.\n";
}

void test_diamond_dag_fixture() {
    CausalDagEngine dag;
    assert(dag.add_node({"A", "Root", StateRisk::Clean}));
    assert(dag.add_node({"B", "Branch 1", StateRisk::Clean}));
    assert(dag.add_node({"C", "Branch 2", StateRisk::Clean}));
    assert(dag.add_node({"D", "Sink", StateRisk::Clean}));

    assert(dag.add_edge("A", "B", 1.0, EdgeType::Lineage));
    assert(dag.add_edge("A", "C", 1.0, EdgeType::Lineage));
    assert(dag.add_edge("B", "D", 1.0, EdgeType::Lineage));
    assert(dag.add_edge("C", "D", 1.0, EdgeType::Lineage));

    assert(!dag.has_cycle());
    auto sorted = dag.topological_sort();
    assert(sorted.size() == 4);
    assert(sorted.front() == "A");
    assert(sorted.back() == "D");

    auto blast_a = dag.simulate_consequence_containment("A");
    assert(blast_a.size() == 4);

    auto blast_b = dag.simulate_consequence_containment("B");
    assert(blast_b.size() == 2);
    assert(std::find(blast_b.begin(), blast_b.end(), "B") != blast_b.end());
    assert(std::find(blast_b.begin(), blast_b.end(), "D") != blast_b.end());

    std::cout << "  [PASS] Scenario GRAPH-DIAMOND-01: Diamond DAG topology and branch containment verified.\n";
}

void test_cycle_isolation_no_silent_deletion() {
    // Architectural rule: Real-world cycles (feedback loops) must be detected and isolated, NOT silently deleted!
    IncrementalEvidenceGraph graph(50, 200);
    ProcessAnchor a{};
    TemporalCoordinate t{100, 110, 120, 130, 2000, 10};

    auto h_a = *graph.add_node("node-A", a, t, "peer-1", "PROCESS", "proc-a", 1.0);
    auto h_b = *graph.add_node("node-B", a, t, "peer-1", "PROCESS", "proc-b", 1.0);
    auto h_c = *graph.add_node("node-C", a, t, "peer-1", "PROCESS", "proc-c", 1.0);

    // Form feedback cycle A -> B -> C -> A
    assert(graph.add_edge(h_a, h_b, EdgeRelation::SUPPORTS, 1.0));
    assert(graph.add_edge(h_b, h_c, EdgeRelation::SUPPORTS, 1.0));
    assert(graph.add_edge(h_c, h_a, EdgeRelation::SUPPORTS, 1.0));

    // Tarjan SCC isolation
    DeclarativeDAGEngine engine(2);
    auto sccs = engine.isolate_cycles(graph);
    assert(sccs.size() == 1);
    assert(sccs[0].size() == 3);

    // Execution must report CYCLE_DETECTED, NOT delete feedback edges
    auto res = engine.execute_graph(graph);
    assert(res.status == DAGStatus::CYCLE_DETECTED);
    assert(res.cycles_isolated.size() == 1);
    assert(graph.edge_count() == 3); // Graph edges preserved, not deleted!

    std::cout << "  [PASS] Scenario GRAPH-CYCLE-01: Cycle detected and isolated via Tarjan SCC without silent deletion.\n";
}

void test_generational_handle_reuse() {
    // Generational slot arena test: Generation counters prevent ABA aliasing & unsynchronized reclamation
    IncrementalEvidenceGraph graph(10, 50);
    BoundedQueryWindow window(graph, 10, 60'000'000'000ULL);

    ProcessAnchor a{};
    TemporalCoordinate t1{100, 100, 100, 100, 500, 5};

    auto h1 = *graph.add_node("msg-orig", a, t1, "peer-1", "EXEC", "orig-val", 1.0);
    assert(h1.slot_index == 0);
    assert(h1.generation == 1);

    // Evict node at slot 0
    size_t pruned = window.evict_expired(1000); // 1000 > t_v (500)
    assert(pruned == 1);
    assert(graph.active_node_count() == 0);

    // Stale handle h1 must return nullptr
    assert(graph.get_node(h1) == nullptr);

    // Allocate new node; should reuse slot 0 with incremented generation
    TemporalCoordinate t2{1000, 1000, 1000, 1000, 5000, 5};
    auto h2 = *graph.add_node("msg-new", a, t2, "peer-1", "EXEC", "new-val", 1.0);
    assert(h2.slot_index == 0);
    assert(h2.generation == 2); // Generation incremented!

    // Crucial Invariant: Stale handle h1 still returns nullptr despite slot 0 being active!
    assert(graph.get_node(h1) == nullptr);

    // New handle h2 returns new node
    const auto* new_slot = graph.get_node(h2);
    assert(new_slot != nullptr);
    assert(new_slot->message_id == "msg-new");
    assert(new_slot->claim_value == "new-val");

    std::cout << "  [PASS] Scenario GRAPH-REUSE-01: Generational handle slot reuse prevented ABA aliasing.\n";
}

void test_missing_parent_robustness() {
    CausalDagEngine dag;
    // Child references unobserved parent
    DagNode child{"node-child", "worker", StateRisk::Clean, 2000, 0, 501, 1000, "/usr/bin/worker",
                  false, false, 400, "node-unobserved-parent"};
    assert(dag.add_node(child));

    // Invariant: Missing parent does not crash, returns nullopt
    auto parent_node = dag.get_node("node-unobserved-parent");
    assert(!parent_node.has_value());

    auto lineage_parent = dag.get_lineage_parent("node-child");
    assert(!lineage_parent.has_value());

    auto parents = dag.get_parents("node-child");
    assert(parents.empty());

    // Blast radius simulation survives missing parent
    auto blast = dag.simulate_consequence_containment("node-child");
    assert(blast.size() == 1 && blast[0] == "node-child");

    std::cout << "  [PASS] Scenario GRAPH-MISSING-PARENT-01: Missing parent handled gracefully with zero crashes.\n";
}

void test_out_of_order_temporal_causality() {
    IncrementalEvidenceGraph graph(50, 200);
    ProcessAnchor a{};

    // Later event arrives first (t_e = 2000)
    TemporalCoordinate t_late{2000, 2010, 2020, 2030, 5000, 10};
    auto h_late = *graph.add_node("ev-late", a, t_late, "peer-1", "EXEC", "late-proc", 1.0);

    // Earlier event arrives second (t_e = 1000)
    TemporalCoordinate t_early{1000, 1010, 1020, 1030, 5000, 10};
    auto h_early = *graph.add_node("ev-early", a, t_early, "peer-1", "EXEC", "early-proc", 1.0);

    // Connecting early -> late with CAUSAL_TEMPORAL succeeds (1000 <= 2000)
    assert(graph.add_edge(h_early, h_late, EdgeRelation::CAUSAL_TEMPORAL, 1.0));

    // Attempting inverted edge late -> early with CAUSAL_TEMPORAL fails (2000 > 1000 by 1000 ns, exceeds dispersion budget 20 ns)
    assert(!graph.add_edge(h_late, h_early, EdgeRelation::CAUSAL_TEMPORAL, 1.0));

    std::cout << "  [PASS] Scenario GRAPH-OUT-OF-ORDER-01: Relativistic causality guard rejected inverted temporal edge.\n";
}

void test_saturation_bounded_refusal() {
    // Engine must refuse allocation at capacity with std::nullopt / false, preventing unbounded heap expansion
    IncrementalEvidenceGraph graph(5, 10);
    ProcessAnchor a{};
    TemporalCoordinate t{100, 100, 100, 100, 5000, 5};

    for (int i = 0; i < 5; ++i) {
        auto h = graph.add_node("node-" + std::to_string(i), a, t, "p1", "EXEC", "v", 1.0);
        assert(h.has_value());
    }
    assert(graph.active_node_count() == 5);

    // 6th node must be rejected due to capacity saturation
    auto h6 = graph.add_node("node-over-1", a, t, "p1", "EXEC", "v", 1.0);
    assert(!h6.has_value());

    // 7th node must also be rejected
    auto h7 = graph.add_node("node-over-2", a, t, "p1", "EXEC", "v", 1.0);
    assert(!h7.has_value());

    assert(graph.active_node_count() == 5);

    std::cout << "  [PASS] Scenario GRAPH-SATURATION-01: Arena saturation yielded bounded refusal (zero reallocations).\n";
}

void test_ppid_service_dependency_separation() {
    // Architectural rule: PPID establishing OS process Lineage does NOT infer logical ServiceDependence!
    CausalDagEngine dag;
    assert(dag.add_node({"init-daemon", "systemd", StateRisk::Clean, 1000, 0, 1, 0, "/sbin/init", true}));
    assert(dag.add_node({"web-worker", "nginx", StateRisk::Clean, 2000, 0, 500, 1000, "/usr/sbin/nginx", false}));
    assert(dag.add_node({"backend-db", "mysqld", StateRisk::Clean, 1500, 0, 300, 1001, "/usr/sbin/mysqld", false}));

    // Lineage edge: init spawned web-worker (PPID = 1)
    assert(dag.add_edge("init-daemon", "web-worker", 1.0, EdgeType::Lineage));

    // Service dependency edge: web-worker communicates with backend-db via socket
    assert(dag.add_service_dependency("web-worker", "backend-db"));

    // Verify Lineage parent is init-daemon
    auto lin_parent = dag.get_lineage_parent("web-worker");
    assert(lin_parent.has_value() && lin_parent.value() == "init-daemon");

    // Invariant: PPID does NOT create a service dependency on init!
    assert(!dag.has_service_dependency("web-worker", "init-daemon"));
    assert(dag.get_service_dependencies("init-daemon").empty());

    // But explicit service dependency to backend-db exists
    assert(dag.has_service_dependency("web-worker", "backend-db"));
    auto services = dag.get_service_dependencies("web-worker");
    assert(services.size() == 1 && services[0] == "backend-db");

    // Verify view filtering
    auto lineage_edges = dag.get_edges_by_type(EdgeType::Lineage);
    assert(lineage_edges.size() == 1);
    assert(lineage_edges[0].source == "init-daemon" && lineage_edges[0].target == "web-worker");

    auto svc_edges = dag.get_edges_by_type(EdgeType::ServiceDependence);
    assert(svc_edges.size() == 1);
    assert(svc_edges[0].source == "web-worker" && svc_edges[0].target == "backend-db");

    std::cout << "  [PASS] Scenario GRAPH-PPID-SERVICE-SEPARATION-01: Lineage and ServiceDependence strictly separated.\n";
}

int main() {
    std::cout << "======================================================================\n";
    std::cout << "  K-ARGUS Zone 2 Graph View Separation & Bounded State Tests (C04-B03)\n";
    std::cout << "======================================================================\n";
    test_linear_chain_fixture();
    test_diamond_dag_fixture();
    test_cycle_isolation_no_silent_deletion();
    test_generational_handle_reuse();
    test_missing_parent_robustness();
    test_out_of_order_temporal_causality();
    test_saturation_bounded_refusal();
    test_ppid_service_dependency_separation();
    std::cout << "======================================================================\n";
    std::cout << "  All Graph View Separation Tests Passed (100%)\n";
    std::cout << "======================================================================\n";
    return 0;
}
