#include "kargus/assess/dag_engine.hpp"
#include <cassert>
#include <iostream>

using namespace kargus::assess;

void test_clean_dag_topological_sort() {
    IncrementalEvidenceGraph graph(100, 500);

    ProcessAnchor a{};
    TemporalCoordinate t{100, 110, 120, 130, 200, 5};

    // A -> B -> D
    // A -> C -> D
    auto nA = *graph.add_node("A", a, t, "p", "E", "vA", 1.0);
    auto nB = *graph.add_node("B", a, t, "p", "E", "vB", 1.0);
    auto nC = *graph.add_node("C", a, t, "p", "E", "vC", 1.0);
    auto nD = *graph.add_node("D", a, t, "p", "E", "vD", 1.0);
    (void)nB; (void)nC;

    assert(graph.add_edge(nA, nB, EdgeRelation::DERIVES_FROM, 1.0));
    assert(graph.add_edge(nA, nC, EdgeRelation::DERIVES_FROM, 1.0));
    assert(graph.add_edge(nB, nD, EdgeRelation::DERIVES_FROM, 1.0));
    assert(graph.add_edge(nC, nD, EdgeRelation::DERIVES_FROM, 1.0));

    DeclarativeDAGEngine engine(4);
    auto res = engine.execute_graph(graph);

    assert(res.status == DAGStatus::SUCCESS);
    assert(res.execution_order.size() == 4);
    assert(res.execution_order[0] == nA);
    assert(res.execution_order[3] == nD);
    assert(res.cycles_isolated.empty());
    (void)nA; (void)nD;

    std::cout << "  [PASS] Clean DAG topological execution and diamond dependency resolved.\n";
}

void test_cycle_detection_and_scc_isolation() {
    IncrementalEvidenceGraph graph(100, 500);

    ProcessAnchor a{};
    TemporalCoordinate t{100, 110, 120, 130, 200, 5};

    // Cyclic dependency: A -> B -> C -> A
    auto nA = *graph.add_node("A", a, t, "p", "E", "vA", 1.0);
    auto nB = *graph.add_node("B", a, t, "p", "E", "vB", 1.0);
    auto nC = *graph.add_node("C", a, t, "p", "E", "vC", 1.0);
    (void)nA; (void)nB; (void)nC;

    assert(graph.add_edge(nA, nB, EdgeRelation::DERIVES_FROM, 1.0));
    assert(graph.add_edge(nB, nC, EdgeRelation::DERIVES_FROM, 1.0));
    assert(graph.add_edge(nC, nA, EdgeRelation::DERIVES_FROM, 1.0));

    DeclarativeDAGEngine engine(4);
    auto res = engine.execute_graph(graph);

    assert(res.status == DAGStatus::CYCLE_DETECTED);
    assert(!res.cycles_isolated.empty());
    assert(res.cycles_isolated[0].size() == 3);

    std::cout << "  [PASS] Circular dependency (A -> B -> C -> A) detected and isolated via Tarjan SCC.\n";
}

void test_self_loop_cycle_detection() {
    IncrementalEvidenceGraph graph(100, 500);

    ProcessAnchor a{};
    TemporalCoordinate t{100, 110, 120, 130, 200, 5};

    // Node A with self-loop: A -> A
    auto nA = *graph.add_node("A", a, t, "p", "E", "vA", 1.0);
    assert(graph.add_edge(nA, nA, EdgeRelation::DERIVES_FROM, 1.0));

    DeclarativeDAGEngine engine(4);
    auto res = engine.execute_graph(graph);

    assert(res.status == DAGStatus::CYCLE_DETECTED);
    assert(!res.cycles_isolated.empty());
    assert(res.cycles_isolated[0].size() == 1);
    assert(res.cycles_isolated[0][0] == nA);
    (void)nA;

    std::cout << "  [PASS] Self-loop (A -> A) detected and isolated safely.\n";
}

void test_scm_intervention_graph_surgery() {
    IncrementalEvidenceGraph graph(100, 500);

    ProcessAnchor a{};
    TemporalCoordinate t{100, 110, 120, 130, 200, 5};

    // Cause C1 and C2 lead to Action A, which leads to Outcome O
    // C1 -> A -> O
    // C2 -> A
    auto nC1 = *graph.add_node("C1", a, t, "p", "E", "vC1", 1.0);
    auto nC2 = *graph.add_node("C2", a, t, "p", "E", "vC2", 1.0);
    auto nA  = *graph.add_node("A",  a, t, "p", "E", "vA",  1.0);
    auto nO  = *graph.add_node("O",  a, t, "p", "E", "vO",  1.0);
    (void)nC1; (void)nC2; (void)nO;

    assert(graph.add_edge(nC1, nA, EdgeRelation::DERIVES_FROM, 1.0));
    assert(graph.add_edge(nC2, nA, EdgeRelation::DERIVES_FROM, 1.0));
    assert(graph.add_edge(nA,  nO, EdgeRelation::DERIVES_FROM, 1.0));

    const size_t initial_edge_count = graph.edge_count();

    // SCM Graph Surgery: do(A = FORCED_CONTAINMENT)
    // Severs all incoming edges into A (C1 -> A and C2 -> A)
    DeclarativeDAGEngine engine(4);
    auto sim_res = engine.simulate_intervention(graph, nA, "FORCED_CONTAINMENT");

    assert(sim_res.status == DAGStatus::SUCCESS);
    assert(sim_res.execution_order.size() == 4);

    // Live graph remains completely immutable (FM-07-08)
    assert(graph.edge_count() == initial_edge_count);
    (void)initial_edge_count;
    const auto* slotA = graph.get_node(nA);
    assert(slotA != nullptr);
    assert(slotA->incoming_edge_count == 2);
    (void)slotA;

    std::cout << "  [PASS] Non-destructive SCM do(A) intervention surgery verified.\n";
}

void test_deep_chain_stack_safety() {
    const size_t N = 5000;
    IncrementalEvidenceGraph graph(N + 10, N + 10);

    ProcessAnchor a{};
    TemporalCoordinate t{100, 110, 120, 130, 200, 5};

    std::vector<NodeHandle> handles;
    handles.reserve(N);

    for (size_t i = 0; i < N; ++i) {
        auto h = graph.add_node("msg-" + std::to_string(i), a, t, "p", "E", "v", 1.0);
        assert(h.has_value());
        handles.push_back(*h);
        if (i > 0) {
            assert(graph.add_edge(handles[i - 1], handles[i], EdgeRelation::DERIVES_FROM, 1.0));
        }
    }

    DeclarativeDAGEngine engine(4);
    // Execute deep 5,000 node chain: must complete without call-stack overflow (FM-07-04)
    auto res = engine.execute_graph(graph);
    assert(res.status == DAGStatus::SUCCESS);
    assert(res.execution_order.size() == N);

    // Tarjan SCC on deep chain: must complete without recursion overflow
    auto cycles = engine.isolate_cycles(graph);
    assert(cycles.empty());

    std::cout << "  [PASS] Deep 5,000-node linear chain executed without stack overflow (FM-07-04).\n";
}

int main() {
    std::cout << "=== Running Declarative DAG Engine Tests (ENG-07-B04) ===\n";
    test_clean_dag_topological_sort();
    test_cycle_detection_and_scc_isolation();
    test_self_loop_cycle_detection();
    test_scm_intervention_graph_surgery();
    test_deep_chain_stack_safety();
    std::cout << "All Declarative DAG Engine tests passed successfully!\n";
    return 0;
}
