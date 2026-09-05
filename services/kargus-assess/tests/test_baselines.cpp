#include "kargus/assess/baselines.hpp"
#include <cassert>
#include <iostream>

using namespace kargus::assess;

void test_mathematical_guards() {
    // Division by zero guard in safe_score
    assert(safe_score(5.0, 0.0) == 0.0);
    assert(safe_score(0.0, 0.0) == 0.0);
    assert(safe_score(3.0, 6.0) == 0.5);

    // Negative and zero weight guards in compute_conflict_mass
    assert(compute_conflict_mass(0.0, 0.0) == 0.0);
    assert(compute_conflict_mass(-1.0, 2.0) == 0.0);
    assert(compute_conflict_mass(2.0, -1.0) == 0.0);

    // Conflict mass bounds: m_c in [0.0, 1.0]
    // 100% agreement -> m_c = 0.0
    assert(compute_conflict_mass(1.0, 0.0) == 0.0);
    // 50/50 split -> maximal conflict m_c = 1.0 (Belnap-Dunn Top)
    assert(compute_conflict_mass(0.5, 0.5) == 1.0);
    // 3 positive, 1 negative -> m_c = 2 * min(3, 1) / 4 = 2 / 4 = 0.5
    assert(compute_conflict_mass(3.0, 1.0) == 0.5);

    std::cout << "  [PASS] Division-by-zero and conflict mass mathematical guards verified.\n";
}

void test_baseline_evaluations() {
    IncrementalEvidenceGraph graph(100, 500);

    ProcessAnchor a{};
    TemporalCoordinate t{100, 110, 120, 130, 200, 5};

    // Node 1: Local node reports SUSPICIOUS
    graph.add_node("m-1", a, t, "local-node", "ALERT", "SUSPICIOUS", 0.90);

    // Node 2: CentralAuthorityRoot reports CLEAN
    graph.add_node("m-2", a, t, "CentralAuthorityRoot", "ALERT", "CLEAN", 0.95);

    // Node 3, 4, 5: Remote untrusted peers report SUSPICIOUS
    graph.add_node("m-3", a, t, "peer-alpha", "ALERT", "SUSPICIOUS", 0.80);
    graph.add_node("m-4", a, t, "peer-beta", "ALERT", "SUSPICIOUS", 0.85);
    graph.add_node("m-5", a, t, "peer-gamma", "ALERT", "SUSPICIOUS", 0.80);

    MultiBaselineRunner runner;
    auto results = runner.run_all(graph, "ALERT", "SUSPICIOUS");

    assert(results.size() == 4);

    // B0: Evaluates ONLY local-node. local-node reported SUSPICIOUS -> ADMIT
    const auto& b0 = results[0];
    assert(b0.baseline_id == "B0");
    assert(b0.evidence_considered == 1);
    assert(b0.score == 1.0);
    assert(b0.decision == "ADMIT");
    (void)b0;

    // B1: Evaluates ONLY CentralAuthorityRoot. CentralAuthorityRoot reported CLEAN (not SUSPICIOUS) -> REJECT
    const auto& b1 = results[1];
    assert(b1.baseline_id == "B1");
    assert(b1.evidence_considered == 1);
    assert(b1.decision == "REJECT");
    (void)b1;

    // B2: Majority voting (N=5: 4 SUSPICIOUS vs 1 CLEAN) -> 4/5 = 0.80 >= 2/3 -> ADMIT
    const auto& b2 = results[2];
    assert(b2.baseline_id == "B2");
    assert(b2.evidence_considered == 5);
    assert(b2.score == 0.80);
    assert(b2.decision == "ADMIT");
    // Notice conflict mass is non-zero: 2 * min(4, 1) / 5 = 2/5 = 0.40
    assert(b2.conflict_mass == 0.40);
    (void)b2;

    // B3: Trust-weighted: default trust 1.0 -> 4.0 weight pos vs 0.95 neg -> ADMIT
    const auto& b3 = results[3];
    assert(b3.baseline_id == "B3");
    assert(b3.decision == "ADMIT");
    (void)b3;

    // Validate latency: all evaluators ran in microsecond timescale (< 5ms)
    for (const auto& r : results) {
        assert(r.evaluation_duration_ns < 5'000'000ULL); // L_assess <= 5ms
        (void)r;
    }

    std::cout << "  [PASS] Multi-baseline comparative ladder B0-B3 verified.\n";
}

int main() {
    std::cout << "=== Running Fair Multi-Baseline Evaluation Tests (ENG-07-B03) ===\n";
    test_mathematical_guards();
    test_baseline_evaluations();
    std::cout << "All Baseline tests passed successfully!\n";
    return 0;
}
