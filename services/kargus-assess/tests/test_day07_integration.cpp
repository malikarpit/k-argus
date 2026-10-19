#include "kargus/assess/evidence_graph.hpp"
#include "kargus/assess/query_window.hpp"
#include "kargus/assess/baselines.hpp"
#include "kargus/assess/dag_engine.hpp"
#include <cassert>
#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <stdexcept>
#include <vector>

using namespace kargus::assess;

// Simple string extractor for minimal self-contained JSON test parsing without third-party dependencies
std::string extract_json_field(const std::string& json, const std::string& key) {
    const std::string search_str = "\"" + key + "\":";
    size_t pos = json.find(search_str);
    if (pos == std::string::npos) return "";
    pos += search_str.length();
    while (pos < json.length() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\n')) pos++;
    if (pos < json.length() && json[pos] == '\"') {
        pos++;
        size_t end_pos = json.find('\"', pos);
        if (end_pos != std::string::npos) {
            return json.substr(pos, end_pos - pos);
        }
    }
    return "";
}

std::string read_fixture_file(const std::string& relative_path) {
    // Try multiple search paths (from build or repo root)
    // Historical fallback replaced by a single CMake-configured source root.
    const std::string path = std::string(KARGUS_DAY07_FIXTURE_DIR) + "/" + relative_path;
    std::ifstream file(path);
    if (!file.is_open()) {
        throw std::runtime_error("Cannot open required Day 7 fixture: " + path);
    }
    std::stringstream buffer;
    buffer << file.rdbuf();
    if (file.bad() || buffer.str().empty()) {
        throw std::runtime_error("Cannot read nonempty Day 7 fixture: " + path);
    }
    return buffer.str();
}

void test_fixture_1_clean_diamond() {
    std::string json = read_fixture_file("clean_diamond_dag.json");
    assert(!json.empty());
    assert(extract_json_field(json, "fixture_id") == "clean_diamond_dag");

    IncrementalEvidenceGraph graph(100, 500);
    ProcessAnchor a{};
    TemporalCoordinate t{1000, 1010, 1020, 1030, 60000, 5};

    auto h1 = *graph.add_node("00000000-0000-4000-8000-000000000001", a, t, "peer-alpha", "TASK_EXEC", "AUTH_SUCCESS", 1.0);
    auto h2 = *graph.add_node("00000000-0000-4000-8000-000000000002", a, t, "peer-alpha", "TASK_EXEC", "AUTH_SUCCESS", 1.0);
    auto h3 = *graph.add_node("00000000-0000-4000-8000-000000000003", a, t, "peer-alpha", "TASK_EXEC", "AUTH_SUCCESS", 1.0);
    auto h4 = *graph.add_node("00000000-0000-4000-8000-000000000004", a, t, "peer-alpha", "TASK_EXEC", "AUTH_SUCCESS", 1.0);

    assert(graph.add_edge(h1, h2, EdgeRelation::DERIVES_FROM, 1.0));
    assert(graph.add_edge(h1, h3, EdgeRelation::DERIVES_FROM, 1.0));
    assert(graph.add_edge(h2, h4, EdgeRelation::DERIVES_FROM, 1.0));
    assert(graph.add_edge(h3, h4, EdgeRelation::DERIVES_FROM, 1.0));

    DeclarativeDAGEngine engine(4);
    auto res = engine.execute_graph(graph);
    assert(res.status == DAGStatus::SUCCESS);
    assert(res.execution_order.size() == 4);
    assert(res.cycles_isolated.empty());
    assert(res.duration_ns < 5'000'000ULL); // L_assess <= 5ms
    (void)h1; (void)h2; (void)h3; (void)h4;

    std::cout << "  [PASS] Fixture 1 (clean_diamond_dag) verified: L_assess = "
              << (res.duration_ns / 1000) << " us.\n";
}

void test_fixture_2_circular_deadlock() {
    std::string json = read_fixture_file("circular_deadlock_scc.json");
    assert(!json.empty());
    assert(extract_json_field(json, "fixture_id") == "circular_deadlock_scc");

    IncrementalEvidenceGraph graph(100, 500);
    ProcessAnchor a{};
    TemporalCoordinate t{2000, 2010, 2020, 2030, 60000, 5};

    auto h1 = *graph.add_node("00000000-0000-4000-8000-000000000011", a, t, "peer-alpha", "TASK_EXEC", "PROCESS_RUN", 1.0);
    auto h2 = *graph.add_node("00000000-0000-4000-8000-000000000012", a, t, "peer-alpha", "TASK_EXEC", "PROCESS_RUN", 1.0);
    auto h3 = *graph.add_node("00000000-0000-4000-8000-000000000013", a, t, "peer-alpha", "TASK_EXEC", "PROCESS_RUN", 1.0);

    assert(graph.add_edge(h1, h2, EdgeRelation::DERIVES_FROM, 1.0));
    assert(graph.add_edge(h2, h3, EdgeRelation::DERIVES_FROM, 1.0));
    assert(graph.add_edge(h3, h1, EdgeRelation::DERIVES_FROM, 1.0));

    DeclarativeDAGEngine engine(4);
    auto res = engine.execute_graph(graph);
    assert(res.status == DAGStatus::CYCLE_DETECTED);
    assert(!res.cycles_isolated.empty());
    assert(res.cycles_isolated[0].size() == 3);
    (void)h1; (void)h2; (void)h3;

    std::cout << "  [PASS] Fixture 2 (circular_deadlock_scc) isolated via iterative Tarjan.\n";
}

void test_fixture_3_self_loop() {
    std::string json = read_fixture_file("self_loop_cycle.json");
    assert(!json.empty());

    IncrementalEvidenceGraph graph(100, 500);
    ProcessAnchor a{};
    TemporalCoordinate t{3000, 3010, 3020, 3030, 60000, 5};

    auto h1 = *graph.add_node("00000000-0000-4000-8000-000000000021", a, t, "peer-alpha", "TASK_EXEC", "PROCESS_RUN", 1.0);
    assert(graph.add_edge(h1, h1, EdgeRelation::DERIVES_FROM, 1.0));

    DeclarativeDAGEngine engine(4);
    auto res = engine.execute_graph(graph);
    assert(res.status == DAGStatus::CYCLE_DETECTED);
    assert(res.cycles_isolated.size() == 1);
    assert(res.cycles_isolated[0][0] == h1);
    (void)h1;

    std::cout << "  [PASS] Fixture 3 (self_loop_cycle) isolated safely.\n";
}

void test_fixture_4_deep_chain() {
    std::string json = read_fixture_file("deep_linear_chain.json");
    assert(!json.empty());

    IncrementalEvidenceGraph graph(100, 500);
    ProcessAnchor a{};
    TemporalCoordinate t{4000, 4010, 4020, 4030, 60000, 5};

    auto h1 = *graph.add_node("00000000-0000-4000-8000-000000000031", a, t, "peer-alpha", "TASK_EXEC", "EXEC_OK", 1.0);
    auto h2 = *graph.add_node("00000000-0000-4000-8000-000000000032", a, t, "peer-alpha", "TASK_EXEC", "EXEC_OK", 1.0);
    auto h3 = *graph.add_node("00000000-0000-4000-8000-000000000033", a, t, "peer-alpha", "TASK_EXEC", "EXEC_OK", 1.0);
    auto h4 = *graph.add_node("00000000-0000-4000-8000-000000000034", a, t, "peer-alpha", "TASK_EXEC", "EXEC_OK", 1.0);

    assert(graph.add_edge(h1, h2, EdgeRelation::CAUSAL_TEMPORAL, 1.0));
    assert(graph.add_edge(h2, h3, EdgeRelation::CAUSAL_TEMPORAL, 1.0));
    assert(graph.add_edge(h3, h4, EdgeRelation::CAUSAL_TEMPORAL, 1.0));

    DeclarativeDAGEngine engine(4);
    auto res = engine.execute_graph(graph);
    assert(res.status == DAGStatus::SUCCESS);
    assert(res.execution_order.size() == 4);
    (void)h1; (void)h2; (void)h3; (void)h4;

    std::cout << "  [PASS] Fixture 4 (deep_linear_chain) executed iteratively.\n";
}

void test_fixture_5_temporal_inversion() {
    std::string json = read_fixture_file("stale_temporal_inversion.json");
    assert(!json.empty());

    IncrementalEvidenceGraph graph(100, 500);
    ProcessAnchor a{};
    // Event 1 at t_e = 5000, dispersion = 10
    TemporalCoordinate t1{5000, 5010, 5020, 5030, 60000, 10};
    // Event 2 at t_e = 4000, dispersion = 10 (inverted by -1000 ns > -20 ns budget)
    TemporalCoordinate t2{4000, 4010, 4020, 4030, 60000, 10};

    auto h1 = *graph.add_node("00000000-0000-4000-8000-000000000041", a, t1, "peer-alpha", "TASK_EXEC", "EXEC_OK", 1.0);
    auto h2 = *graph.add_node("00000000-0000-4000-8000-000000000042", a, t2, "peer-beta",  "TASK_EXEC", "EXEC_OK", 1.0);

    // Relativistic causality guard must reject inverted edge (INV-E03, FM-07-05)
    bool edge_added = graph.add_edge(h1, h2, EdgeRelation::CAUSAL_TEMPORAL, 1.0);
    assert(!edge_added);
    (void)h1; (void)h2; (void)edge_added;

    std::cout << "  [PASS] Fixture 5 (stale_temporal_inversion) rejected by relativistic causality guard.\n";
}

void test_fixture_6_sybil_burst_ladder() {
    std::string json = read_fixture_file("sybil_burst_flood.json");
    assert(!json.empty());

    IncrementalEvidenceGraph graph(100, 500);
    ProcessAnchor a{};
    TemporalCoordinate t{6000, 6010, 6020, 6030, 60000, 5};

    // 3 Sybils report MALICIOUS_CLAIM
    graph.add_node("00000000-0000-4000-8000-000000000051", a, t, "sybil-1", "TASK_EXEC", "MALICIOUS_CLAIM", 1.0);
    graph.add_node("00000000-0000-4000-8000-000000000052", a, t, "sybil-2", "TASK_EXEC", "MALICIOUS_CLAIM", 1.0);
    graph.add_node("00000000-0000-4000-8000-000000000053", a, t, "sybil-3", "TASK_EXEC", "MALICIOUS_CLAIM", 1.0);
    // 1 Honest node reports HONEST_CLAIM
    graph.add_node("00000000-0000-4000-8000-000000000054", a, t, "honest-root", "TASK_EXEC", "HONEST_CLAIM", 1.0);

    MultiBaselineRunner runner;
    auto results = runner.run_all(graph, "TASK_EXEC", "MALICIOUS_CLAIM");

    // B2 (naive quorum) is fooled by Sybil voting: 3/4 = 0.75 >= 2/3 -> ADMIT
    const auto& b2 = results[2];
    assert(b2.baseline_id == "B2");
    assert(b2.score == 0.75);
    assert(b2.decision == "ADMIT");

    // B0 (local only) does not trust Sybils -> REJECT
    const auto& b0 = results[0];
    assert(b0.baseline_id == "B0");
    assert(b0.decision == "REJECT");
    (void)b2; (void)b0;

    std::cout << "  [PASS] Fixture 6 (sybil_burst_flood) demonstrates B2 Sybil vulnerability.\n";
}

void test_fixture_7_conflict_mass() {
    std::string json = read_fixture_file("conflicting_contradiction.json");
    assert(!json.empty());

    IncrementalEvidenceGraph graph(100, 500);
    ProcessAnchor a{};
    TemporalCoordinate t{7000, 7010, 7020, 7030, 60000, 5};

    graph.add_node("00000000-0000-4000-8000-000000000061", a, t, "peer-1", "TASK_EXEC", "CLAIM_TRUE", 1.0);
    graph.add_node("00000000-0000-4000-8000-000000000062", a, t, "peer-2", "TASK_EXEC", "CLAIM_FALSE", 1.0);

    BaselineB2Evaluator b2;
    auto res = b2.evaluate(graph, "TASK_EXEC", "CLAIM_TRUE");

    assert(res.score == 0.5);
    assert(res.conflict_mass == 1.0); // 2 * min(1, 1) / 2 = 1.0 (Belnap-Dunn Top)
    assert(res.decision == "REJECT");
    (void)b2; (void)res;

    std::cout << "  [PASS] Fixture 7 (conflicting_contradiction) verified: conflict mass mc = "
              << res.conflict_mass << ".\n";
}

void test_fixture_8_counterfactual_intervention() {
    std::string json = read_fixture_file("counterfactual_intervention.json");
    assert(!json.empty());

    IncrementalEvidenceGraph graph(100, 500);
    ProcessAnchor a{};
    TemporalCoordinate t{8000, 8010, 8020, 8030, 60000, 5};

    auto nC1 = *graph.add_node("00000000-0000-4000-8000-000000000071", a, t, "peer-alpha", "TASK_EXEC", "CAUSE_1",   1.0);
    auto nC2 = *graph.add_node("00000000-0000-4000-8000-000000000072", a, t, "peer-alpha", "TASK_EXEC", "CAUSE_2",   1.0);
    auto nA  = *graph.add_node("00000000-0000-4000-8000-000000000073", a, t, "peer-alpha", "TASK_EXEC", "ACTION_A",  1.0);
    auto nO  = *graph.add_node("00000000-0000-4000-8000-000000000074", a, t, "peer-alpha", "TASK_EXEC", "OUTCOME_O", 1.0);

    assert(graph.add_edge(nC1, nA, EdgeRelation::DERIVES_FROM, 1.0));
    assert(graph.add_edge(nC2, nA, EdgeRelation::DERIVES_FROM, 1.0));
    assert(graph.add_edge(nA,  nO, EdgeRelation::DERIVES_FROM, 1.0));

    DeclarativeDAGEngine engine(4);
    auto sim_res = engine.simulate_intervention(graph, nA, "FORCED_CONTAIN");

    assert(sim_res.status == DAGStatus::SUCCESS);
    assert(sim_res.execution_order.size() == 4);

    // Verify live graph remains unmodified (FM-07-08)
    assert(graph.edge_count() == 3);
    const auto* slotA = graph.get_node(nA);
    assert(slotA != nullptr);
    assert(slotA->incoming_edge_count == 2);
    (void)nC1; (void)nC2; (void)nA; (void)nO; (void)slotA; (void)sim_res;

    std::cout << "  [PASS] Fixture 8 (counterfactual_intervention) executed non-destructively.\n";
}


int main(int argc, char** argv) {
    // A negative harness control: missing data must return nonzero in every build.
    if (argc == 3 && std::string(argv[1]) == "--check-fixture") {
        try {
            (void)read_fixture_file(argv[2]);
            return 0;
        } catch (const std::runtime_error& error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    std::cout << "=== Running Day 7 End-to-End Integration Suite (ENG-07-B05) ===\n";
    test_fixture_1_clean_diamond();
    test_fixture_2_circular_deadlock();
    test_fixture_3_self_loop();
    test_fixture_4_deep_chain();
    test_fixture_5_temporal_inversion();
    test_fixture_6_sybil_burst_ladder();
    test_fixture_7_conflict_mass();
    test_fixture_8_counterfactual_intervention();
    std::cout << "All 8 Day 7 Golden Fixtures & E2E Integration tests passed successfully!\n";
    return 0;
}
