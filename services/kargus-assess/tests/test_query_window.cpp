#include "kargus/assess/query_window.hpp"
#include <cassert>
#include <iostream>

using namespace kargus::assess;

void test_epoch_eviction_and_tombstones() {
    IncrementalEvidenceGraph graph(100, 500);
    // 60-second retention window = 60,000,000,000 ns
    BoundedQueryWindow window(graph, 10, 60'000'000'000ULL);

    ProcessAnchor a{};
    // Node 1: Created at t_o = 10s, validity t_v = 50s
    TemporalCoordinate t1{10'000'000'000ULL, 10'000'000'000ULL, 10'000'000'000ULL, 10'000'000'000ULL, 50'000'000'000ULL, 5};
    auto h1 = *graph.add_node("m-1", a, t1, "p1", "EXEC", "val1", 1.0);

    // Node 2: Created at t_o = 20s, validity t_v = 100s
    TemporalCoordinate t2{20'000'000'000ULL, 20'000'000'000ULL, 20'000'000'000ULL, 20'000'000'000ULL, 100'000'000'000ULL, 5};
    auto h2 = *graph.add_node("m-2", a, t2, "p1", "EXEC", "val2", 1.0);

    assert(graph.add_edge(h1, h2, EdgeRelation::SUPPORTS, 1.0));
    assert(graph.edge_count() == 1);

    // Evaluate integrity at t = 30s -> Complete
    auto integ = window.evaluate_integrity({h1, h2}, 30'000'000'000ULL);
    assert(integ == ContextIntegrity::COMPLETE_UNPRUNED_CONTEXT);

    // Evaluate integrity at t = 55s -> Node 1 is expired (t_v = 50s)
    integ = window.evaluate_integrity({h1, h2}, 55'000'000'000ULL);
    assert(integ == ContextIntegrity::EXPIRED_HORIZON_CONTAMINATED);

    // Evict at t = 55s: Node 1 should be evicted and tombstoned
    size_t pruned = window.evict_expired(55'000'000'000ULL);
    assert(pruned == 1);
    (void)pruned;
    assert(graph.active_node_count() == 1);
    assert(graph.get_node(h1) == nullptr);
    assert(graph.get_node(h2) != nullptr);

    // Edge from h1 to h2 was compacted away upon eviction (FM-07-02)
    assert(graph.edge_count() == 0);

    // Query tombstone registry
    auto tomb = window.lookup_tombstone("m-1");
    assert(tomb.has_value());
    assert(tomb->message_id == "m-1");
    assert(tomb->slot_index == h1.slot_index);
    assert(tomb->evicted_generation == h1.generation);
    assert(tomb->reason == "VALIDITY_HORIZON_EXPIRED");
    // Verify ADR-0005 cryptographic 32-byte BLAKE3 digest
    assert(tomb->payload_digest.size() == 32);
    bool non_zero = false;
    for (uint8_t b : tomb->payload_digest) {
        if (b != 0) non_zero = true;
    }
    assert(non_zero);
    (void)non_zero;

    // Lookup tombstone by handle
    auto tomb_by_handle = window.lookup_tombstone_by_handle(h1);
    assert(tomb_by_handle.has_value());
    assert(tomb_by_handle->message_id == "m-1");

    // Integrity after pruning should be INCOMPLETE_PRUNED_CONTEXT
    integ = window.evaluate_integrity({h1, h2}, 55'000'000'000ULL);
    assert(integ == ContextIntegrity::INCOMPLETE_PRUNED_CONTEXT);
    (void)integ;

    std::cout << "  [PASS] Epoch eviction, edge reclamation, and tombstone tracking verified.\n";
}

void test_capacity_pruning() {
    IncrementalEvidenceGraph graph(100, 500);
    // Max window capacity = 3 nodes
    BoundedQueryWindow window(graph, 3, 60'000'000'000ULL);

    ProcessAnchor a{};
    TemporalCoordinate t{100, 100, 100, 100, 1'000'000'000ULL, 5};

    auto h1 = *graph.add_node("cap-1", a, t, "p1", "E", "v1", 1.0);
    auto h2 = *graph.add_node("cap-2", a, t, "p1", "E", "v2", 1.0);
    auto h3 = *graph.add_node("cap-3", a, t, "p1", "E", "v3", 1.0);
    auto h4 = *graph.add_node("cap-4", a, t, "p1", "E", "v4", 1.0);
    auto h5 = *graph.add_node("cap-5", a, t, "p1", "E", "v5", 1.0);
    (void)h1; (void)h2; (void)h3; (void)h4; (void)h5;

    assert(graph.active_node_count() == 5);

    // Evict with capacity limit 3
    size_t pruned = window.evict_expired(200);
    assert(pruned == 2); // cap-1 and cap-2 pruned
    (void)pruned;
    assert(graph.active_node_count() == 3);
    assert(graph.get_node(h1) == nullptr);
    assert(graph.get_node(h2) == nullptr);
    assert(graph.get_node(h3) != nullptr);
    assert(graph.get_node(h4) != nullptr);
    assert(graph.get_node(h5) != nullptr);

    auto t1 = window.lookup_tombstone("cap-1");
    assert(t1.has_value());
    assert(t1->reason == "CAPACITY_LIMIT_EXCEEDED");

    std::cout << "  [PASS] Sliding window capacity pruning verified.\n";
}

void test_ring_buffer_overwrite_eviction() {
    IncrementalEvidenceGraph graph(1100, 1100);
    BoundedQueryWindow window(graph, 1100, 1000); // 1000ns retention
    ProcessAnchor a{};

    // Insert 1050 nodes (exceeding TOMBSTONE_CAPACITY = 1024)
    for (size_t i = 0; i < 1050; ++i) {
        TemporalCoordinate t{100, 100, 100, 100, 500, 5}; // expired at 500ns
        graph.add_node("msg-tomb-" + std::to_string(i), a, t, "p", "E", "v", 1.0);
    }
    assert(graph.active_node_count() == 1050);

    // Evict all expired nodes at 600ns -> 1050 nodes tombstoned
    size_t pruned = window.evict_expired(600);
    assert(pruned == 1050);
    assert(graph.active_node_count() == 0);
    (void)pruned;

    // First (1050 - 1024) = 26 items (indices 0..25) MUST be overwritten and return nullopt!
    // FAIL condition: Overwritten tombstone must NOT be found
    assert(!window.lookup_tombstone("msg-tomb-0").has_value());
    assert(!window.lookup_tombstone("msg-tomb-10").has_value());
    assert(!window.lookup_tombstone("msg-tomb-25").has_value());

    // FAIL condition: Non-existent message ID must return nullopt
    assert(!window.lookup_tombstone("nonexistent-message-id").has_value());

    // PASS condition: Recent items (indices 26..1049) MUST still be present in the ring buffer
    auto t_recent = window.lookup_tombstone("msg-tomb-1049");
    assert(t_recent.has_value());
    assert(t_recent->message_id == "msg-tomb-1049");
    assert(t_recent->reason == "VALIDITY_HORIZON_EXPIRED");

    std::cout << "  [PASS] Tombstone ring buffer overwrite cleanup verified (both pass & fail).\n";
}

int main() {
    std::cout << "=== Running Bounded Query Window Unit Tests (ENG-07-B02) ===\n";
    test_epoch_eviction_and_tombstones();
    test_capacity_pruning();
    test_ring_buffer_overwrite_eviction();
    std::cout << "All Bounded Query Window tests passed successfully!\n";
    return 0;
}

