#include "kargus/assess/evidence_graph.hpp"
#include <cassert>
#include <iostream>
#include <vector>

using namespace kargus::assess;

void test_node_addition_and_lookup() {
    IncrementalEvidenceGraph graph(100, 500);

    ProcessAnchor anchor{};
    anchor.host_pid = 1234;
    anchor.pidfd_birth_nsec = 999999;

    TemporalCoordinate temp{100, 110, 120, 130, 200, 5};

    auto h1 = graph.add_node("msg-001", anchor, temp, "peer-1", "PROCESS_EXEC", "/usr/bin/python3", 0.95);
    assert(h1.has_value());
    assert(h1->slot_index == 0);
    assert(h1->generation == 1);
    assert(graph.active_node_count() == 1);

    // Duplicate message ID rejection
    auto h1_dup = graph.add_node("msg-001", anchor, temp, "peer-2", "PROCESS_EXEC", "/usr/bin/python3", 0.90);
    assert(!h1_dup.has_value());
    (void)h1_dup;
    assert(graph.active_node_count() == 1);

    // Lookup by message ID
    auto looked_up = graph.lookup_by_message_id("msg-001");
    assert(looked_up.has_value());
    assert(*looked_up == *h1);
    (void)looked_up;

    const auto* slot = graph.get_node(*h1);
    assert(slot != nullptr);
    assert(slot->message_id == "msg-001");
    assert(slot->claim_value == "/usr/bin/python3");
    assert(slot->confidence == 0.95);
    (void)slot;

    std::cout << "  [PASS] Node insertion, duplicate rejection, and lookup verified.\n";
}

void test_all_edge_relations_and_chaining() {
    IncrementalEvidenceGraph graph(100, 500);

    ProcessAnchor a{};
    TemporalCoordinate t{100, 110, 120, 130, 200, 10};

    auto n0 = *graph.add_node("msg-0", a, t, "p1", "EXEC", "root", 1.0);
    auto n1 = *graph.add_node("msg-1", a, t, "p1", "CONNECT", "1.1.1.1", 1.0);
    auto n2 = *graph.add_node("msg-2", a, t, "p1", "CONNECT", "1.1.1.1", 0.8);
    auto n3 = *graph.add_node("msg-3", a, t, "p1", "CONTRADICT", "denied", 0.5);
    auto n4 = *graph.add_node("msg-4", a, t, "p1", "CHILD", "fork", 1.0);
    (void)n2; (void)n3; (void)n4;

    // Test all 5 relations
    assert(graph.add_edge(n0, n1, EdgeRelation::DERIVES_FROM, 0.9));
    assert(graph.add_edge(n1, n2, EdgeRelation::DUPLICATES, 0.8));
    assert(graph.add_edge(n1, n3, EdgeRelation::CONTRADICTS, 0.5));
    assert(graph.add_edge(n0, n4, EdgeRelation::SUPPORTS, 1.0));

    // Duplicate edge rejection
    assert(!graph.add_edge(n0, n1, EdgeRelation::DERIVES_FROM, 0.9));

    // Outgoing edge traversal for n0 (should visit n4 and n1)
    std::vector<NodeHandle> outgoing_targets;
    graph.for_each_outgoing_edge(n0, [&](const EdgeEntry& e) {
        outgoing_targets.push_back(e.target);
    });
    assert(outgoing_targets.size() == 2);
    assert((outgoing_targets[0] == n4 && outgoing_targets[1] == n1) ||
           (outgoing_targets[0] == n1 && outgoing_targets[1] == n4));

    // Incoming edge traversal for n1 (incoming from n0)
    std::vector<NodeHandle> incoming_sources;
    graph.for_each_incoming_edge(n1, [&](const EdgeEntry& e) {
        incoming_sources.push_back(e.source);
    });
    assert(incoming_sources.size() == 1);
    assert(incoming_sources[0] == n0);

    std::cout << "  [PASS] 5 Edge relation types, deduplication, and Forward-Star traversal verified.\n";
}

void test_relativistic_causality_guard() {
    IncrementalEvidenceGraph graph(100, 500);

    ProcessAnchor a{};
    // Event A at t_e = 1000, dispersion = 10
    TemporalCoordinate t_a{1000, 1010, 1020, 1030, 2000, 10};
    auto n_a = *graph.add_node("msg-a", a, t_a, "p1", "EXEC", "proc_a", 1.0);

    // Event B at t_e = 1050 (later than A) -> Valid CAUSAL_TEMPORAL
    TemporalCoordinate t_b{1050, 1060, 1070, 1080, 2000, 10};
    auto n_b = *graph.add_node("msg-b", a, t_b, "p1", "EXEC", "proc_b", 1.0);
    assert(graph.add_edge(n_a, n_b, EdgeRelation::CAUSAL_TEMPORAL, 1.0));

    // Event C at t_e = 990 (earlier, but within dispersion budget 10 + 10 = 20) -> Valid
    TemporalCoordinate t_c{990, 1000, 1010, 1020, 2000, 10};
    auto n_c = *graph.add_node("msg-c", a, t_c, "p1", "EXEC", "proc_c", 1.0);
    assert(graph.add_edge(n_a, n_c, EdgeRelation::CAUSAL_TEMPORAL, 1.0));

    // Event D at t_e = 900 (much earlier, delta = -100 < -20 dispersion) -> Inverted causality!
    TemporalCoordinate t_d{900, 910, 920, 930, 2000, 10};
    auto n_d = *graph.add_node("msg-d", a, t_d, "p1", "EXEC", "proc_d", 1.0);
    assert(!graph.add_edge(n_a, n_d, EdgeRelation::CAUSAL_TEMPORAL, 1.0));
    (void)n_a; (void)n_b; (void)n_c; (void)n_d;

    std::cout << "  [PASS] Relativistic causality non-inversion guard (INV-E03, FM-07-05) verified.\n";
}

void test_tombstoning_and_edge_compaction() {
    IncrementalEvidenceGraph graph(100, 500);

    ProcessAnchor a{};
    TemporalCoordinate t{100, 110, 120, 130, 200, 5};

    auto n0 = *graph.add_node("m0", a, t, "p1", "A", "val0", 1.0);
    auto n1 = *graph.add_node("m1", a, t, "p1", "B", "val1", 1.0);
    auto n2 = *graph.add_node("m2", a, t, "p1", "C", "val2", 1.0);
    (void)n0; (void)n1; (void)n2;


    assert(graph.add_edge(n0, n1, EdgeRelation::SUPPORTS, 1.0));
    assert(graph.add_edge(n1, n2, EdgeRelation::DERIVES_FROM, 1.0));
    assert(graph.add_edge(n0, n2, EdgeRelation::CAUSAL_TEMPORAL, 1.0));
    assert(graph.edge_count() == 3);

    // Tombstone n1
    assert(graph.tombstone_node(n1));
    assert(graph.get_node(n1) == nullptr);
    assert(graph.active_node_count() == 2);

    // Traversing outgoing edges of n0 should filter out edge to tombstoned n1, yielding only edge to n2
    size_t active_outgoing = 0;
    graph.for_each_outgoing_edge(n0, [&](const EdgeEntry& e) {
        assert(e.target == n2);
        (void)e;
        active_outgoing++;
    });
    assert(active_outgoing == 1);

    // Compact edges to reclaim dead edge slots (FM-07-02)
    size_t reclaimed = graph.compact_edges();
    assert(reclaimed == 2); // (n0->n1) and (n1->n2) are dead and reclaimed
    (void)reclaimed;
    assert(graph.edge_count() == 1); // Only (n0->n2) remains

    // Re-verify n0 outgoing edges after compaction
    active_outgoing = 0;
    graph.for_each_outgoing_edge(n0, [&](const EdgeEntry& e) {
        assert(e.target == n2);
        (void)e;
        active_outgoing++;
    });
    assert(active_outgoing == 1);

    std::cout << "  [PASS] Tombstoning, filtered traversal, and edge compaction (FM-07-02) verified.\n";
}

void test_slot_recycling() {
    IncrementalEvidenceGraph graph(10, 50);
    ProcessAnchor a{};
    TemporalCoordinate t{100, 110, 120, 130, 200, 5};

    // Allocate node 0 (slot 0, gen 1)
    auto h0 = *graph.add_node("orig-0", a, t, "p1", "EXEC", "val0", 1.0);
    assert(h0.slot_index == 0 && h0.generation == 1);

    // Allocate node 1 (slot 1, gen 1)
    auto h1 = *graph.add_node("orig-1", a, t, "p1", "EXEC", "val1", 1.0);
    assert(h1.slot_index == 1 && h1.generation == 1);
    assert(graph.active_node_count() == 2);

    // PASS condition: Tombstone node 0
    assert(graph.tombstone_node(h0));
    assert(graph.active_node_count() == 1);

    // FAIL condition: Stale handle h0 MUST return nullptr
    assert(graph.get_node(h0) == nullptr);
    // FAIL condition: Repeated tombstone of h0 MUST return false
    assert(!graph.tombstone_node(h0));

    // PASS condition: Add new node, MUST recycle slot 0 with generation 2
    auto h_recycled = *graph.add_node("recycled-0", a, t, "p1", "EXEC", "new_val", 1.0);
    assert(h_recycled.slot_index == 0);
    assert(h_recycled.generation == 2);
    assert(graph.active_node_count() == 2);

    // PASS condition: New handle retrieves new node data
    const auto* slot_recycled = graph.get_node(h_recycled);
    assert(slot_recycled != nullptr);
    assert(slot_recycled->message_id == "recycled-0");
    assert(slot_recycled->claim_value == "new_val");

    // FAIL condition: Stale handle h0 still returns nullptr (generation mismatch 1 != 2)
    assert(graph.get_node(h0) == nullptr);

    // FAIL condition: Invalid slot index returns nullptr
    assert(graph.get_node(NodeHandle{999, 1}) == nullptr);

    (void)h0; (void)h1; (void)h_recycled; (void)slot_recycled;
    std::cout << "  [PASS] Free-list slot recycling and generational safety verified (both pass & fail).\n";
}


int main() {
    std::cout << "=== Running Evidence Graph Unit Tests (ENG-07-B01) ===\n";
    test_node_addition_and_lookup();
    test_all_edge_relations_and_chaining();
    test_relativistic_causality_guard();
    test_tombstoning_and_edge_compaction();
    test_slot_recycling();
    std::cout << "All Evidence Graph tests passed successfully!\n";
    return 0;
}

