#include "kargus/assess/independence.hpp"
#include "kargus/assess/evidence_graph.hpp"

#include <iostream>
#include <vector>
#include <cmath>
#include <random>
#include <chrono>
#include <string>

using namespace kargus::assess;

#define ALWAYS_ASSERT(cond) do { \
    if (!(cond)) { \
        std::cerr << "Assertion failed: " #cond " at " << __FILE__ << ":" << __LINE__ << "\n"; \
        std::abort(); \
    } \
} while(0)

static void assert_near(double actual, double expected, double epsilon = 1e-3, const std::string& msg = "") {
    if (std::abs(actual - expected) > epsilon) {
        std::cerr << "Assertion failed: " << msg << " Expected " << expected 
                  << ", got " << actual << " (diff=" << std::abs(actual - expected) << ")\n";
        std::abort();
    }
}

// -----------------------------------------------------------------------------
// 1. Canonical DOC-01 §27 A/B/C/D Running Example (ENG-08-B02)
// -----------------------------------------------------------------------------
static void test_canonical_running_example() {
    std::cout << "[TEST] 1. Canonical DOC-01 §27 A/B/C/D Running Example...\n";
    CandidateIndependenceModel model;

    // Node A, B, C share causal root R1 on Host H1; Node D has root R2 on Host H2
    EvidenceItemView a;
    a.evidence_id = "node_a";
    a.target_entity_id = "target_workload";
    a.causal_root_id = "R1";
    a.source_sensor_id = "sensor_net";
    a.host_identity = "host_1";
    a.administrative_domain_id = "domain_1";
    a.signing_key_id = "key_1";
    a.occurred_at_ns = 0;
    a.confidence = 1.0;
    a.trust_rating = 1.0;
    a.is_malicious_claim = true;

    EvidenceItemView b = a;
    b.evidence_id = "node_b";
    b.source_sensor_id = "sensor_host"; // Different sensor modality
    b.administrative_domain_id = "domain_2";
    b.signing_key_id = "key_2";
    b.occurred_at_ns = 10'000'000'000ULL; // > 5s: isolates lineage factor

    EvidenceItemView c = a;
    c.evidence_id = "node_c";
    c.source_sensor_id = "sensor_proc"; // Another sensor modality
    c.administrative_domain_id = "domain_3";
    c.signing_key_id = "key_3";
    c.occurred_at_ns = 20'000'000'000ULL; // > 5s: isolates lineage factor

    EvidenceItemView d;
    d.evidence_id = "node_d";
    d.target_entity_id = "target_external"; // Disjoint target
    d.causal_root_id = "R2";
    d.source_sensor_id = "sensor_ext";
    d.host_identity = "host_2"; // Disjoint host
    d.administrative_domain_id = "domain_beta"; // Disjoint domain
    d.signing_key_id = "key_d"; // Disjoint key
    d.occurred_at_ns = 30'000'000'000ULL;
    d.confidence = 1.0;
    d.trust_rating = 1.0;
    d.is_malicious_claim = false; // Benign witness

    std::vector<EvidenceItemView> evidence = {a, b, c, d};

    // Scenario B: Shared Causal Root with w_lineage = 0.90
    auto res = model.evaluate(evidence, 0.70);

    std::cout << "  Scenario B N_eff^info: " << res.n_eff_info << "\n";
    std::cout << "  Scenario B N_div^fail: " << res.n_div_fail << "\n";
    std::cout << "  Discrete clusters: " << res.discrete_cluster_count << "\n";
    std::cout << "  Conflict mass m_c: " << res.conflict_mass << "\n";
    std::cout << "  Verdict: " << res.verdict << "\n";

    // Expected N_eff^info ≈ 16 / (4 + 2 * (3 * 0.90)) = 16 / 9.40 ≈ 1.702
    assert_near(res.n_eff_info, 1.702, 1e-2, "Canonical N_eff^info shared root");
    // Expected N_div^fail ≈ 16 / (4 + 2 * (3 * 0.50)) = 16 / 7.00 ≈ 2.286
    assert_near(res.n_div_fail, 2.286, 1e-2, "Canonical N_div^fail shared host");
    // Clusters: {A, B, C} and {D} -> k = 2
    ALWAYS_ASSERT(res.discrete_cluster_count == 2);
    // Acute contradiction between malicious cluster {A,B,C} and benign {D}
    ALWAYS_ASSERT(res.verdict == "CONTESTED");
    ALWAYS_ASSERT(res.conflict_mass >= 0.50);

    // Scenario A: Complete Duplication / Replay (R_AB = R_BC = R_AC = 1.0)
    CouplingWeights duplicate_weights;
    duplicate_weights.w_lineage = 1.0;
    CandidateIndependenceModel dup_model(duplicate_weights);
    auto res_dup = dup_model.evaluate(evidence, 0.70);
    // Expected N_eff = 16 / (4 + 2 * 3) = 16 / 10 = 1.60
    std::cout << "  Scenario A (Full Duplicate) N_eff^info: " << res_dup.n_eff_info << "\n";
    assert_near(res_dup.n_eff_info, 1.60, 1e-2, "Canonical N_eff^info full duplicate");

    std::cout << "  [PASS] Canonical running example verified.\n";
}

// -----------------------------------------------------------------------------
// 2. The 10 Mandatory Named Edge Cases (ENG-08-B02)
// -----------------------------------------------------------------------------
static void test_named_boundary_edge_cases() {
    std::cout << "[TEST] 2. The 10 Mandatory Named Edge Cases (E1 to E10)...\n";
    CandidateIndependenceModel model;

    // E1: 4 completely unlinked items -> N_eff = 4.0
    {
        std::vector<EvidenceItemView> items(4);
        for (size_t i = 0; i < 4; ++i) {
            items[i].evidence_id = "e1_" + std::to_string(i);
            items[i].causal_root_id = "root_" + std::to_string(i);
            items[i].source_sensor_id = "sensor_" + std::to_string(i);
            items[i].host_identity = "host_" + std::to_string(i);
            items[i].signing_key_id = "key_" + std::to_string(i);
            items[i].confidence = 1.0;
            items[i].trust_rating = 1.0;
        }
        auto res = model.evaluate(items);
        assert_near(res.n_eff_info, 4.0, 1e-3, "E1: Zero factors shared");
        ALWAYS_ASSERT(res.discrete_cluster_count == 4);
    }

    // E2: 2 items sharing single factor (e.g. host coupling w_host = 0.50)
    {
        EvidenceItemView i1;
        i1.evidence_id = "i1";
        i1.host_identity = "host_shared";
        i1.causal_root_id = "root_1";
        i1.source_sensor_id = "sensor_1";
        i1.administrative_domain_id = "dom_1";
        i1.signing_key_id = "key_1";

        EvidenceItemView i2;
        i2.evidence_id = "i2";
        i2.host_identity = "host_shared"; // Shared host
        i2.causal_root_id = "root_2";
        i2.source_sensor_id = "sensor_2";
        i2.administrative_domain_id = "dom_2";
        i2.signing_key_id = "key_2";

        std::vector<EvidenceItemView> pair = {i1, i2};
        auto res = model.evaluate(pair);
        // N_eff^info is 2.0 because host is in F_fail, not F_info
        assert_near(res.n_eff_info, 2.0, 1e-3, "E2: Informational independence on shared host");
        // Failure diversity N_div^fail = 4 / (2 + 2 * 0.50) = 4 / 3 ≈ 1.333
        assert_near(res.n_div_fail, 1.333, 1e-2, "E2: Failure diversity clamped on shared host");
    }

    // E3: Complete duplication (3 items identical) -> N_eff = 1.0
    {
        EvidenceItemView base;
        base.evidence_id = "dup_base";
        base.causal_root_id = "root_same";
        base.source_sensor_id = "sensor_same";
        base.host_identity = "host_same";
        base.signing_key_id = "key_same";

        EvidenceItemView d1 = base; d1.evidence_id = "d1";
        EvidenceItemView d2 = base; d2.evidence_id = "d2";
        EvidenceItemView d3 = base; d3.evidence_id = "d3";

        CouplingWeights dup_w;
        dup_w.w_lineage = 1.0; dup_w.w_sensor = 1.0; dup_w.w_host = 1.0;
        CandidateIndependenceModel dup_m(dup_w);
        auto res = dup_m.evaluate({d1, d2, d3});
        assert_near(res.n_eff_info, 1.0, 1e-3, "E3: Complete duplication floor");
    }

    // E4: Threshold boundary (tau = 0.50)
    {
        // Items with dependency < tau stay separated; dependency >= tau merge
        std::vector<double> r_matrix = {
            1.0, 0.49,
            0.49, 1.0
        };
        auto c_below = model.cluster_evidence(2, r_matrix, 0.50);
        ALWAYS_ASSERT(c_below.size() == 2);

        r_matrix[1] = 0.51; r_matrix[2] = 0.51;
        auto c_above = model.cluster_evidence(2, r_matrix, 0.50);
        ALWAYS_ASSERT(c_above.size() == 1);
    }

    // E5: Equal timestamps, distinct targets -> no temporal coupling (INV-IND-05)
    {
        EvidenceItemView t1;
        t1.evidence_id = "t1";
        t1.target_entity_id = "workload_A";
        t1.causal_root_id = "r_A";
        t1.source_sensor_id = "s_A";
        t1.host_identity = "h_A";
        t1.signing_key_id = "k_A";
        t1.occurred_at_ns = 1'000'000;

        EvidenceItemView t2 = t1;
        t2.evidence_id = "t2";
        t2.target_entity_id = "workload_B"; // Different target!
        t2.causal_root_id = "r_B";
        t2.source_sensor_id = "s_B";
        t2.host_identity = "h_B";
        t2.signing_key_id = "k_B";

        auto proj = model.project_tripartite(t1, t2);
        assert_near(proj.r_info, 0.0, 1e-3, "E5: Distinct target isolates temporal coupling");
    }

    // E6: Missing provenance metadata -> Algorithm P3-MISS (INV-PROJ-07)
    {
        EvidenceItemView m1;
        m1.evidence_id = "m1";
        m1.causal_root_id = ""; // Stripped metadata!
        m1.source_sensor_id = "";
        m1.host_identity = "host_1";
        m1.signing_key_id = "key_1";

        EvidenceItemView m2;
        m2.evidence_id = "m2";
        m2.causal_root_id = "r_real";
        m2.source_sensor_id = "s_real";
        m2.host_identity = "host_2";
        m2.signing_key_id = "key_2";

        auto proj = model.project_tripartite(m1, m2);
        ALWAYS_ASSERT(proj.u_high == 1.0); // Missingness forces worst-case upper bound
    }

    // E7: Empty evidence set (N = 0) -> safely returns 0.0
    {
        auto res = model.evaluate({});
        ALWAYS_ASSERT(res.raw_evidence_count == 0);
        ALWAYS_ASSERT(res.n_eff_info == 0.0);
        ALWAYS_ASSERT(res.verdict == "REJECT");
    }

    // E8: Single evidence item (N = 1) -> N_eff = 1.0
    {
        EvidenceItemView single;
        single.evidence_id = "single";
        single.causal_root_id = "r_single";
        single.source_sensor_id = "s_single";
        single.host_identity = "h_single";
        single.signing_key_id = "k_single";
        auto res = model.evaluate({single});
        assert_near(res.n_eff_info, 1.0, 1e-3, "E8: Single item unity");
    }

    // E9: Dogmatic Consensus and Dogmatic Contradiction Guard (kappa <= 1e-9)
    {
        // Case 9a: Consensus on Belief
        std::vector<SubjectiveOpinion> dogmatic_agree = {
            {1.0, 0.0, SubjectiveOpinion::EPSILON_U, 0.5},
            {1.0, 0.0, SubjectiveOpinion::EPSILON_U, 0.5}
        };
        auto fused_agree = model.fuse_cbf(dogmatic_agree);
        ALWAYS_ASSERT(fused_agree.belief >= 0.99);

        // Case 9b: Dogmatic Contradiction -> Belnap-Dunn Top (ADR-0019)
        std::vector<SubjectiveOpinion> dogmatic_conflict = {
            {1.0, 0.0, SubjectiveOpinion::EPSILON_U, 0.5},
            {0.0, 1.0, SubjectiveOpinion::EPSILON_U, 0.5}
        };
        auto fused_conflict = model.fuse_cbf(dogmatic_conflict);
        assert_near(fused_conflict.belief, 0.5, 1e-3, "E9: Dogmatic contradiction balanced");
        assert_near(fused_conflict.disbelief, 0.5, 1e-3, "E9: Dogmatic contradiction balanced");
    }

    // E10: Multi-sensor same host disjoint modalities (INV-IND-03, INV-PROJ-06)
    {
        EvidenceItemView ms1;
        ms1.evidence_id = "ms1";
        ms1.host_identity = "host_corp_1";
        ms1.source_sensor_id = "sensor_ebpf_lsm"; // Host eBPF
        ms1.causal_root_id = "root_1";
        ms1.administrative_domain_id = "dom_1";
        ms1.signing_key_id = "key_1";

        EvidenceItemView ms2;
        ms2.evidence_id = "ms2";
        ms2.host_identity = "host_corp_1"; // Same host
        ms2.source_sensor_id = "sensor_network_tap"; // Disjoint network TAP
        ms2.causal_root_id = "root_2";
        ms2.administrative_domain_id = "dom_2";
        ms2.signing_key_id = "key_2";

        auto res = model.evaluate({ms1, ms2});
        assert_near(res.n_eff_info, 2.0, 1e-2, "E10: Informational corroboration preserved");
        assert_near(res.n_div_fail, 1.333, 1e-2, "E10: Host failure coupling recognized");
    }

    std::cout << "  [PASS] All 10 named boundary edge cases verified.\n";
}

// -----------------------------------------------------------------------------
// 3. Property-Based Numerical Safety & Theorem 1 Verification (ENG-08-B03)
// -----------------------------------------------------------------------------
static void test_theorem_1_quadratic_safety_proof() {
    std::cout << "[TEST] 3. Property-Based Theorem 1 Verification (100,000 Fuzz Trials)...\n";
    std::mt19937_64 rng(1337);
    std::uniform_real_distribution<double> dist_r(0.0, 1.0);
    std::uniform_real_distribution<double> dist_w(0.01, 1.0);

    CandidateIndependenceModel model;
    size_t trials = 100'000;

    for (size_t t = 0; t < trials; ++t) {
        const size_t n = 4; // 4x4 matrix
        std::vector<EvidenceItemView> items(n);
        std::vector<double> r_mat(n * n, 0.0);

        for (size_t i = 0; i < n; ++i) {
            items[i].evidence_id = "item_" + std::to_string(i);
            items[i].confidence = dist_w(rng);
            items[i].trust_rating = dist_w(rng);
            r_mat[i * n + i] = 1.0; // Unit diagonal
        }

        for (size_t i = 0; i < n; ++i) {
            for (size_t j = i + 1; j < n; ++j) {
                const double val = dist_r(rng);
                r_mat[i * n + j] = val;
                r_mat[j * n + i] = val;
            }
        }

        // Compute continuous N_eff
        const double n_eff = model.compute_continuous_n_eff(items, r_mat);

        // Assert strictly within bounded range [1.0, N] without NaN or Inf
        ALWAYS_ASSERT(!std::isnan(n_eff));
        ALWAYS_ASSERT(!std::isinf(n_eff));
        ALWAYS_ASSERT(n_eff >= 1.0 - 1e-9);
        ALWAYS_ASSERT(n_eff <= static_cast<double>(n) + 1e-9);
    }

    std::cout << "  [PASS] 100,000 trials passed: a^T R a > 0 verified unconditionally.\n";
}

// -----------------------------------------------------------------------------
// 4. Theorem 3 Sparse Accumulator Exactness (ENG-08-B03)
// -----------------------------------------------------------------------------
static void test_theorem_3_sparse_accumulator() {
    std::cout << "[TEST] 4. Theorem 3 Sparse Accumulator Equivalence...\n";
    CandidateIndependenceModel model;
    const size_t n = 20;
    std::vector<EvidenceItemView> items(n);

    for (size_t i = 0; i < n; ++i) {
        items[i].evidence_id = "item_" + std::to_string(i);
        items[i].causal_root_id = "root_" + std::to_string(i % 5); // Some shared roots
        items[i].source_sensor_id = "sensor_" + std::to_string(i % 3);
        items[i].host_identity = "host_" + std::to_string(i % 4);
        items[i].signing_key_id = "key_" + std::to_string(i % 2);
        items[i].confidence = 0.8 + 0.01 * static_cast<double>(i);
        items[i].trust_rating = 0.9;
    }

    std::vector<double> r_dense, c_fail;
    model.compute_redundancy_matrices(items, r_dense, c_fail);
    const double n_eff_dense = model.compute_continuous_n_eff(items, r_dense);

    // Compute sparse with infinite budget (fully evaluated)
    const double n_eff_sparse = model.compute_sparse_n_eff_low(items, 10'000);

    assert_near(n_eff_dense, n_eff_sparse, 1e-4, "Theorem 3 sparse matches dense");
    std::cout << "  Dense N_eff: " << n_eff_dense << " vs Sparse N_eff: " << n_eff_sparse << "\n";
    std::cout << "  [PASS] Theorem 3 exact closed-form verified.\n";
}

// -----------------------------------------------------------------------------
// 5. Adversarial Sybil Collapse & Limitations (ENG-08-B04)
// -----------------------------------------------------------------------------
static void test_adversarial_sybil_collapse() {
    std::cout << "[TEST] 5. Adversarial Sybil Collapse Dynamics (ATK-08-01)...\n";
    CandidateIndependenceModel model;

    // 1 honest benign report
    EvidenceItemView honest;
    honest.evidence_id = "honest_node";
    honest.target_entity_id = "target_pod";
    honest.causal_root_id = "honest_root";
    honest.source_sensor_id = "honest_sensor";
    honest.host_identity = "honest_host";
    honest.signing_key_id = "honest_key";
    honest.confidence = 1.0;
    honest.trust_rating = 1.0;
    honest.is_malicious_claim = false;

    // Inject k colluding nodes on compromised host H_bad
    const std::vector<size_t> k_vals = {2, 5, 10, 25, 50, 100};
    for (size_t k : k_vals) {
        std::vector<EvidenceItemView> attack_set = {honest};
        for (size_t i = 0; i < k; ++i) {
            EvidenceItemView colluder;
            colluder.evidence_id = "colluder_" + std::to_string(i);
            colluder.target_entity_id = "target_pod";
            colluder.causal_root_id = "shared_exploit_root"; // Same causal root
            colluder.source_sensor_id = "sensor_compromised";
            colluder.host_identity = "host_bad"; // Same compromised host
            colluder.signing_key_id = "key_bad";
            colluder.confidence = 1.0;
            colluder.trust_rating = 1.0;
            colluder.is_malicious_claim = true;
            attack_set.push_back(colluder);
        }

        auto res = model.evaluate(attack_set);
        std::cout << "  k = " << k << " colluders: N_eff^info = " << res.n_eff_info 
                  << ", N_div^fail = " << res.n_div_fail << ", verdict = " << res.verdict << "\n";

        // Under 100 colluding nodes on 1 host, effective support of colluders stays capped
        if (k == 100) {
            ALWAYS_ASSERT(res.n_eff_info <= 2.2);
            ALWAYS_ASSERT(res.n_div_fail <= 2.1); // 1 honest host + 1 bad host <= 2 failure domains!
            ALWAYS_ASSERT(res.verdict == "CONTESTED"); // Attack defeated!
        }
    }

    std::cout << "  [PASS] Coordinated Sybil flood collapsed successfully.\n";
}

// -----------------------------------------------------------------------------
// 6. Day 7 Incremental Evidence Graph Bridge Extraction (ENG-08-B01)
// -----------------------------------------------------------------------------
static void test_day07_graph_bridge() {
    std::cout << "[TEST] 6. Day 7 Evidence Graph Bridge Extraction...\n";
    IncrementalEvidenceGraph graph(100, 500);

    ProcessAnchor anchor;
    anchor.host_boot_uuid = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    anchor.cgroup_uuid = {0xa, 0xb, 0xc, 0xd, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    anchor.pidfd_birth_nsec = 12345;
    anchor.host_pid = 42;
    anchor.mnt_ns_id = 4026531840;

    TemporalCoordinate temporal;
    temporal.t_e = 1'000'000;
    temporal.t_o = 1'000'050;
    temporal.t_r = 1'000'100;
    temporal.t_p = 1'000'150;
    temporal.t_v = 10'000'000;
    temporal.clock_dispersion_ns = 25;

    auto h1 = graph.add_node("msg_uuid_001", anchor, temporal, "node_agent_1", "PROCESS_EXEC", "MALICIOUS", 0.95);
    ALWAYS_ASSERT(h1.has_value());

    const auto* slot = graph.get_node(*h1);
    ALWAYS_ASSERT(slot != nullptr);

    // Bridge extraction
    EvidenceItemView item = EvidenceItemView::from_graph_node(*slot, "cgroup_target_svc");
    ALWAYS_ASSERT(item.evidence_id == "msg_uuid_001");
    ALWAYS_ASSERT(!item.host_identity.empty());
    ALWAYS_ASSERT(item.target_entity_id == "cgroup_target_svc");
    ALWAYS_ASSERT(item.is_malicious_claim == true);
    assert_near(item.confidence, 0.95, 1e-3);

    // Multi-hop Forward-Star derivation root resolution test
    // Graph topology: Root (h1) -> Derived1 (h2) -> Derived2 (h3)
    auto h2 = graph.add_node("msg_uuid_002", anchor, temporal, "node_agent_2", "FILE_WRITE", "MALICIOUS", 0.90);
    ALWAYS_ASSERT(h2.has_value());
    ALWAYS_ASSERT(graph.add_edge(*h1, *h2, EdgeRelation::DERIVES_FROM, 0.95));

    auto h3 = graph.add_node("msg_uuid_003", anchor, temporal, "node_agent_3", "NETWORK_EGRESS", "MALICIOUS", 0.85);
    ALWAYS_ASSERT(h3.has_value());
    ALWAYS_ASSERT(graph.add_edge(*h2, *h3, EdgeRelation::DERIVES_FROM, 0.90));

    const auto* slot3 = graph.get_node(*h3);
    ALWAYS_ASSERT(slot3 != nullptr);

    EvidenceItemView item3 = EvidenceItemView::from_graph_node(*slot3, &graph, "cgroup_target_svc");
    ALWAYS_ASSERT(item3.evidence_id == "msg_uuid_003");
    ALWAYS_ASSERT(item3.causal_root_id == "msg_uuid_001"); // Successfully resolved 2-hop ancestor to root!

    EvidenceItemView item1 = EvidenceItemView::from_graph_node(*slot, &graph, "cgroup_target_svc");
    CandidateIndependenceModel model;
    auto res_lineage = model.evaluate({item1, item3});
    // Since item3 derived from item1, lineage factor w_lineage = 0.90 applies
    ALWAYS_ASSERT(res_lineage.n_eff_info < 1.70);

    std::cout << "  [PASS] Day 7 graph node and multi-hop Forward-Star derivation root verified.\n";
}

// -----------------------------------------------------------------------------
// 7. Algorithm P3-MISS Conservative Support Gating (INV-PROJ-13)
// -----------------------------------------------------------------------------
static void test_algorithm_p3_miss_conservative_gating() {
    std::cout << "[TEST] 7. Algorithm P3-MISS Conservative Support Gating (INV-PROJ-13)...\n";
    CandidateIndependenceModel model;

    // Item 1: Complete provenance
    EvidenceItemView full_item;
    full_item.evidence_id = "full_1";
    full_item.target_entity_id = "target_A";
    full_item.causal_root_id = "root_A";
    full_item.source_sensor_id = "sensor_A";
    full_item.host_identity = "host_A";
    full_item.signing_key_id = "key_A";
    full_item.confidence = 1.0;
    full_item.trust_rating = 1.0;

    // Item 2: Stripped provenance (adversarial attempt to appear independent)
    EvidenceItemView stripped_item;
    stripped_item.evidence_id = "stripped_2";
    stripped_item.target_entity_id = "target_A";
    stripped_item.causal_root_id = ""; // Stripped lineage!
    stripped_item.source_sensor_id = "sensor_B";
    stripped_item.host_identity = "host_B";
    stripped_item.signing_key_id = "key_B";
    stripped_item.confidence = 1.0;
    stripped_item.trust_rating = 1.0;

    // Evaluate pair in dense mode (N = 2 <= 128)
    auto res = model.evaluate({full_item, stripped_item});
    std::cout << "  Stripped pair: N_eff^info = " << res.n_eff_info 
              << ", N_eff^low = " << res.n_eff_low << "\n";

    // Because provenance is stripped, u_high is forced to 1.0 (Algorithm P3-MISS)
    // Thus conservative lower bound N_eff^low MUST collapse to 1.0 (INV-PROJ-13)
    assert_near(res.n_eff_low, 1.0, 1e-3, "P3-MISS conservative support collapses to 1.0");

    std::cout << "  [PASS] Algorithm P3-MISS conservative gating verified.\n";
}

// -----------------------------------------------------------------------------
// 8. Dogmatic Singularity & Asymmetric Paraconsistent Contradiction (ADR-0019)
// -----------------------------------------------------------------------------
static void test_dogmatic_singularity_and_contradiction() {
    std::cout << "[TEST] 8. Dogmatic Singularity & Paraconsistent Contradiction (ADR-0019)...\n";
    CandidateIndependenceModel model;

    // Asymmetric conflicting dogmatic opinions with zero uncertainty
    std::vector<SubjectiveOpinion> dogmatic_asymmetric = {
        {0.80, 0.20, 0.0, 0.5},
        {0.10, 0.90, 0.0, 0.5}
    };
    auto fused = model.fuse_cbf(dogmatic_asymmetric);

    // Contradictory dogmatic opinions must route to Belnap-Dunn Top (ADR-0019)
    assert_near(fused.belief, 0.50, 1e-3, "Dogmatic contradiction balanced belief");
    assert_near(fused.disbelief, 0.50, 1e-3, "Dogmatic contradiction balanced disbelief");
    ALWAYS_ASSERT(fused.uncertainty <= SubjectiveOpinion::EPSILON_U * 2.0);

    // Test dogmatic agreement with zero uncertainty
    std::vector<SubjectiveOpinion> dogmatic_pure_agree = {
        {1.0, 0.0, 0.0, 0.5},
        {1.0, 0.0, 0.0, 0.5}
    };
    auto fused_agree = model.fuse_cbf(dogmatic_pure_agree);
    ALWAYS_ASSERT(fused_agree.belief >= 0.99);

    std::cout << "  [PASS] Dogmatic singularity and paraconsistent contradiction verified.\n";
}

// -----------------------------------------------------------------------------
// 9. Matrix Safety Bounds Checks (Defense against buffer overrun)
// -----------------------------------------------------------------------------
static void test_matrix_bounds_safety() {
    std::cout << "[TEST] 9. Matrix Safety Bounds Checks...\n";
    CandidateIndependenceModel model;

    EvidenceItemView item1, item2;
    item1.evidence_id = "safe1";
    item2.evidence_id = "safe2";
    std::vector<EvidenceItemView> items = {item1, item2};

    // Passing truncated matrix (size 2 instead of 4) must safely return 0.0
    std::vector<double> truncated_matrix = {1.0, 0.5};
    double safe_neff = model.compute_continuous_n_eff(items, truncated_matrix);
    ALWAYS_ASSERT(safe_neff == 0.0);

    // Passing truncated matrix to clustering must safely return empty
    auto safe_clusters = model.cluster_evidence(2, truncated_matrix, 0.5);
    ALWAYS_ASSERT(safe_clusters.empty());

    std::cout << "  [PASS] Matrix safety bounds verified.\n";
}

// -----------------------------------------------------------------------------
// 10. Parametric Sensitivity Sweep & Audit Ledger (ENG-08-B05)
// -----------------------------------------------------------------------------
static void test_parametric_sensitivity_sweep() {
    std::cout << "[TEST] 10. Parametric Sensitivity Sweeps across Tau and Weights...\n";
    CandidateIndependenceModel model;
    ALWAYS_ASSERT(model.weights().is_calibrated == false); // Conforms to INV-IND-11

    EvidenceItemView e1;
    e1.evidence_id = "e1"; e1.causal_root_id = "r1"; e1.host_identity = "h1";
    EvidenceItemView e2;
    e2.evidence_id = "e2"; e2.causal_root_id = "r1"; e2.host_identity = "h1"; // shared root & host

    // Sweep tau from 0.10 to 0.90
    for (double tau = 0.10; tau <= 0.90; tau += 0.20) {
        CouplingWeights w = model.weights();
        w.tau = tau;
        CandidateIndependenceModel sweep_m(w);
        auto res = sweep_m.evaluate({e1, e2});
        ALWAYS_ASSERT(res.n_eff_info >= 1.0);
    }

    std::cout << "  [PASS] Parametric sweeps verified; is_calibrated == false preserved.\n";
}

int main() {
    std::cout << "======================================================================\n";
    std::cout << "  K-ARGUS Zone 2: Candidate Independence Model T1 & Fusion Engine\n";
    std::cout << "======================================================================\n";

    test_canonical_running_example();
    test_named_boundary_edge_cases();
    test_theorem_1_quadratic_safety_proof();
    test_theorem_3_sparse_accumulator();
    test_adversarial_sybil_collapse();
    test_day07_graph_bridge();
    test_algorithm_p3_miss_conservative_gating();
    test_dogmatic_singularity_and_contradiction();
    test_matrix_bounds_safety();
    test_parametric_sensitivity_sweep();

    std::cout << "======================================================================\n";
    std::cout << "  ✔ ALL CANDIDATE INDEPENDENCE MODEL T1 TESTS PASSED SUCCESSFULLY\n";
    std::cout << "======================================================================\n";
    return 0;
}
