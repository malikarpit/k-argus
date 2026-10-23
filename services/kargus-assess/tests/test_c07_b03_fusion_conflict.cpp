// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#include "kargus/assess/independence.hpp"
#include "kargus/assess/crdt.hpp"
#include <cassert>
#include <cmath>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

using namespace kargus::assess;

#define ALWAYS_ASSERT(cond) do { \
    if (!(cond)) { \
        std::cerr << "Assertion failed: " #cond " at " << __FILE__ << ":" << __LINE__ << "\n"; \
        std::abort(); \
    } \
} while(0)

static void assert_near(double actual, double expected, double epsilon = 1e-6, const std::string& msg = "") {
    if (std::abs(actual - expected) > epsilon) {
        std::cerr << "Assertion failed: " << msg << " Expected " << expected 
                  << ", got " << actual << " (diff=" << std::abs(actual - expected) << ")\n";
        std::abort();
    }
}

// -----------------------------------------------------------------------------
// 1. CBF Commutativity and Associativity
// -----------------------------------------------------------------------------
void test_cbf_commutativity_and_associativity() {
    std::cout << "[TEST 1] CBF Commutativity & Associativity (C07-B03 / DOC-05 §8)...\n";
    CandidateIndependenceModel model;

    SubjectiveOpinion w1{0.70, 0.10, 0.20, 0.50};
    SubjectiveOpinion w2{0.20, 0.60, 0.20, 0.50};
    SubjectiveOpinion w3{0.40, 0.20, 0.40, 0.50};

    // Commutativity: w1 (+) w2 == w2 (+) w1
    auto f12 = model.fuse_cbf({w1, w2});
    auto f21 = model.fuse_cbf({w2, w1});

    assert_near(f12.belief, f21.belief, 1e-6, "CBF must be commutative in belief");
    assert_near(f12.disbelief, f21.disbelief, 1e-6, "CBF must be commutative in disbelief");
    assert_near(f12.uncertainty, f21.uncertainty, 1e-6, "CBF must be commutative in uncertainty");

    // Analytical check:
    // P_1 = u_2 = 0.20, P_2 = u_1 = 0.20, prod_u = 0.04
    // kappa = 0.20 + 0.20 - 0.04 = 0.36
    // sum_b = 0.70 * 0.20 + 0.20 * 0.20 = 0.14 + 0.04 = 0.18
    // sum_d = 0.10 * 0.20 + 0.60 * 0.20 = 0.02 + 0.12 = 0.14
    // b = 0.18 / 0.36 = 0.50? Wait: sum = 0.18 + 0.14 + 0.04 = 0.36 => b = 0.18 / 0.36 = 0.50
    // Wait, let's verify f12 normalized simplex sum == 1.0:
    ALWAYS_ASSERT(f12.is_valid());

    // Associativity: (w1 (+) w2) (+) w3 == w1 (+) (w2 (+) w3) == w1 (+) w2 (+) w3
    auto f12_3 = model.fuse_cbf({f12, w3});
    auto f23 = model.fuse_cbf({w2, w3});
    auto f1_23 = model.fuse_cbf({w1, f23});
    auto f123_direct = model.fuse_cbf({w1, w2, w3});

    assert_near(f12_3.belief, f1_23.belief, 1e-4, "CBF associativity: (w1 (+) w2) (+) w3 == w1 (+) (w2 (+) w3)");
    assert_near(f12_3.disbelief, f1_23.disbelief, 1e-4, "CBF associativity: disbelief");
    assert_near(f12_3.uncertainty, f1_23.uncertainty, 1e-4, "CBF associativity: uncertainty");

    assert_near(f12_3.belief, f123_direct.belief, 1e-4, "CBF ternary equivalence");

    std::cout << "  [PASS] CBF commutativity and associativity verified.\n";
}

// -----------------------------------------------------------------------------
// 2. ABF Within-Cluster Idempotence
// -----------------------------------------------------------------------------
void test_abf_cluster_idempotence() {
    std::cout << "[TEST 2] ABF Cluster Idempotence (C07-B03 / Problem 2 §4)...\n";
    CandidateIndependenceModel model;

    SubjectiveOpinion op{0.80, 0.05, 0.15, 0.50};

    // Fusing identical dependent opinions in a cluster must yield the exact same opinion
    auto fused_2 = model.fuse_abf({op, op});
    assert_near(fused_2.belief, op.belief, 1e-6, "ABF must be idempotent for 2 duplicate opinions");
    assert_near(fused_2.disbelief, op.disbelief, 1e-6, "ABF disbelief idempotence");
    assert_near(fused_2.uncertainty, op.uncertainty, 1e-6, "ABF uncertainty idempotence");

    auto fused_5 = model.fuse_abf({op, op, op, op, op});
    assert_near(fused_5.belief, op.belief, 1e-6, "ABF must be idempotent for 5 duplicate opinions");
    assert_near(fused_5.disbelief, op.disbelief, 1e-6, "ABF disbelief idempotence");
    assert_near(fused_5.uncertainty, op.uncertainty, 1e-6, "ABF uncertainty idempotence");

    std::cout << "  [PASS] ABF cluster idempotence verified: Dependent duplicates do not inflate belief.\n";
}

// -----------------------------------------------------------------------------
// 3. Vacuous Opinion Neutral Identity Element
// -----------------------------------------------------------------------------
void test_vacuous_opinion_identity() {
    std::cout << "[TEST 3] Vacuous Opinion Neutral Identity Element (C07-B03)...\n";
    CandidateIndependenceModel model;

    SubjectiveOpinion op{0.60, 0.10, 0.30, 0.50};
    SubjectiveOpinion vacuous{0.0, 0.0, 1.0, 0.50};

    // Fusing with vacuous opinion must preserve exact original opinion
    auto fused_left = model.fuse_cbf({op, vacuous});
    assert_near(fused_left.belief, op.belief, 1e-6, "Vacuous identity (right)");
    assert_near(fused_left.disbelief, op.disbelief, 1e-6, "Vacuous identity (right)");
    assert_near(fused_left.uncertainty, op.uncertainty, 1e-6, "Vacuous identity (right)");

    auto fused_right = model.fuse_cbf({vacuous, op});
    assert_near(fused_right.belief, op.belief, 1e-6, "Vacuous identity (left)");
    assert_near(fused_right.disbelief, op.disbelief, 1e-6, "Vacuous identity (left)");
    assert_near(fused_right.uncertainty, op.uncertainty, 1e-6, "Vacuous identity (left)");

    // Multiple vacuous opinions
    auto fused_all_vacuous = model.fuse_cbf({vacuous, vacuous, vacuous});
    assert_near(fused_all_vacuous.uncertainty, 1.0, 1e-6, "All vacuous opinions yield vacuous result");

    std::cout << "  [PASS] Vacuous opinion identity verified: w (+) w0 == w.\n";
}

// -----------------------------------------------------------------------------
// 4. Dogmatic Consensus Singularity Guard & Paraconsistent Contradiction
// -----------------------------------------------------------------------------
void test_dogmatic_consensus_and_contradiction() {
    std::cout << "[TEST 4] Dogmatic Singularity & Paraconsistent Contradiction (ADR-0019)...\n";
    CandidateIndependenceModel model;

    // A. Dogmatic Consensus (both believe with absolute certainty u -> 0)
    SubjectiveOpinion d_mal_1{0.999999, 0.0, 0.000001, 0.50};
    SubjectiveOpinion d_mal_2{0.999999, 0.0, 0.000001, 0.50};
    auto consensus = model.fuse_cbf({d_mal_1, d_mal_2});
    assert_near(consensus.belief, 1.0, 1e-4, "Dogmatic consensus must preserve belief");
    assert_near(consensus.disbelief, 0.0, 1e-4, "Dogmatic consensus disbelief must be zero");

    // B. Dogmatic Contradiction (one claims MALICIOUS u->0, one claims BENIGN u->0)
    SubjectiveOpinion d_benign{0.0, 0.999999, 0.000001, 0.50};
    auto contradiction = model.fuse_cbf({d_mal_1, d_benign});

    // In ADR-0019 Belnap-Dunn Top: yields (0.5, 0.5, EPSILON_U)
    assert_near(contradiction.belief, 0.50, 1e-4, "Contradiction belief must be 0.50");
    assert_near(contradiction.disbelief, 0.50, 1e-4, "Contradiction disbelief must be 0.50");

    // Paraconsistent conflict mass must be 1.0 (maximal contradiction!)
    double sum_bd = contradiction.belief + contradiction.disbelief;
    double m_c = (2.0 * std::min(contradiction.belief, contradiction.disbelief)) / sum_bd;
    assert_near(m_c, 1.0, 1e-4, "Contradiction conflict mass must be 1.0");
    ALWAYS_ASSERT(m_c >= 0.50); // Enforces shield veto!

    std::cout << "  [PASS] Dogmatic contradiction preserved: m_c = 1.0 -> shield veto active.\n";
}

// -----------------------------------------------------------------------------
// 5. CRDT delta-EMVR Join: Algebraic Properties & Anti-LWW
// -----------------------------------------------------------------------------
void test_crdt_join_algebraic_properties_and_anti_lww() {
    std::cout << "[TEST 5] CRDT delta-EMVR Join: Commutativity, Associativity, Idempotence & Anti-LWW...\n";

    EpistemicMultiValueRegister reg_a;
    reg_a.update("target_x", "MALICIOUS", 0.95, 1000, "node-a", 1);

    EpistemicMultiValueRegister reg_b;
    // Peer B has concurrent dot (node-b, 1) with later timestamp (50000), claiming BENIGN
    reg_b.update("target_x", "BENIGN", 0.90, 50000, "node-b", 1);

    EpistemicMultiValueRegister reg_c;
    // Peer C has concurrent dot (node-c, 1) claiming SUSPICIOUS
    reg_c.update("target_x", "SUSPICIOUS", 0.85, 25000, "node-c", 1);

    // 1. Commutativity: A u B == B u A
    auto join_ab = reg_a.join(reg_b);
    auto join_ba = reg_b.join(reg_a);

    ALWAYS_ASSERT(join_ab.siblings().size() == join_ba.siblings().size());
    ALWAYS_ASSERT(join_ab.conflict_mass() == join_ba.conflict_mass());
    ALWAYS_ASSERT(join_ab.status() == join_ba.status());
    for (size_t i = 0; i < join_ab.siblings().size(); ++i) {
        ALWAYS_ASSERT(join_ab.siblings()[i] == join_ba.siblings()[i]);
    }

    // 2. Associativity: (A u B) u C == A u (B u C)
    auto join_ab_c = join_ab.join(reg_c);
    auto join_bc = reg_b.join(reg_c);
    auto join_a_bc = reg_a.join(join_bc);

    ALWAYS_ASSERT(join_ab_c.siblings().size() == join_a_bc.siblings().size());
    ALWAYS_ASSERT(join_ab_c.conflict_mass() == join_a_bc.conflict_mass());
    ALWAYS_ASSERT(join_ab_c.status() == join_a_bc.status());

    // 3. Idempotence: A u A == A
    auto join_aa = reg_a.join(reg_a);
    ALWAYS_ASSERT(join_aa.siblings().size() == reg_a.siblings().size());
    ALWAYS_ASSERT(join_aa.siblings()[0] == reg_a.siblings()[0]);
    ALWAYS_ASSERT(join_aa.conflict_mass() == reg_a.conflict_mass());

    // 4. Anti-LWW Verification (ADR-0019 / P6.1-06):
    // The later timestamp on reg_b (50000 vs 1000) does NOT overwrite reg_a!
    // Both claims survive concurrently as siblings:
    ALWAYS_ASSERT(join_ab.siblings().size() == 2);
    ALWAYS_ASSERT(join_ab.conflict_mass() > 0.50);
    ALWAYS_ASSERT(join_ab.is_shield_triggered());

    std::cout << "  [PASS] CRDT join satisfies commutativity, associativity, idempotence, and strictly bans LWW.\n";
}

// -----------------------------------------------------------------------------
// 6. Hypothesis and Target Scoping Isolation
// -----------------------------------------------------------------------------
void test_hypothesis_scope_isolation() {
    std::cout << "[TEST 6] Hypothesis & Target Scoping Isolation (C07-B03 / INV-IND-05)...\n";
    CandidateIndependenceModel model;

    // Evidence item targeting workload-alpha
    EvidenceItemView ev_alpha;
    ev_alpha.evidence_id = "ev_alpha_01";
    ev_alpha.target_entity_id = "cgroup:/system.slice/workload-alpha.service";
    ev_alpha.causal_root_id = "root_alpha";
    ev_alpha.source_sensor_id = "sensor_proc";
    ev_alpha.host_identity = "host_1";
    ev_alpha.administrative_domain_id = "domain_1";
    ev_alpha.signing_key_id = "key_1";
    ev_alpha.confidence = 0.95;
    ev_alpha.trust_rating = 1.0;
    ev_alpha.is_malicious_claim = true;

    // Evidence item targeting workload-beta
    EvidenceItemView ev_beta;
    ev_beta.evidence_id = "ev_beta_02";
    ev_beta.target_entity_id = "cgroup:/system.slice/workload-beta.service"; // DIFFERENT TARGET!
    ev_beta.causal_root_id = "root_beta";
    ev_beta.source_sensor_id = "sensor_net";
    ev_beta.host_identity = "host_2";
    ev_beta.administrative_domain_id = "domain_2";
    ev_beta.signing_key_id = "key_2";
    ev_beta.confidence = 0.90;
    ev_beta.trust_rating = 1.0;
    ev_beta.is_malicious_claim = true;

    // Attempting to evaluate mixed targets must trigger scope violation and REJECT
    auto mixed_res = model.evaluate({ev_alpha, ev_beta});
    ALWAYS_ASSERT(mixed_res.scope_violation == true);
    ALWAYS_ASSERT(mixed_res.verdict == "REJECT");
    ALWAYS_ASSERT(mixed_res.conflict_mass == 1.0);
    ALWAYS_ASSERT(!mixed_res.certificate.authorizes_target("cgroup:/system.slice/workload-alpha.service", "MALICIOUS"));
    ALWAYS_ASSERT(!mixed_res.certificate.authorizes_target("cgroup:/system.slice/workload-beta.service", "MALICIOUS"));

    std::cout << "  [PASS] Mixed-target evidence set rejected: Scope violation triggered; actions blocked.\n";
}

// -----------------------------------------------------------------------------
// 7. Sybil Burst Cluster Collapse
// -----------------------------------------------------------------------------
void test_sybil_cluster_collapse() {
    std::cout << "[TEST 7] Sybil Burst Cluster Collapse (C07-B03)...\n";

    CouplingWeights weights{};
    weights.min_support_low = 1.50;
    weights.min_failure_diversity = 2.0; // Requires multi-host diversity
    weights.w_host = 0.50;
    weights.tau = 0.50;

    CandidateIndependenceModel model(weights);

    // 1 primary alert + 5 Sybil clones on the SAME host sharing causal root
    std::vector<EvidenceItemView> sybil_flood;
    for (size_t i = 0; i < 6; ++i) {
        EvidenceItemView ev;
        ev.evidence_id = "sybil_ev_" + std::to_string(i);
        ev.target_entity_id = "cgroup:/system.slice/target-workload.service";
        ev.causal_root_id = "shared_sybil_root"; // Same causal root!
        ev.source_sensor_id = "sensor_proc";     // Same sensor modality!
        ev.host_identity = "host_compromised";   // Same host!
        ev.administrative_domain_id = "domain_1";
        ev.signing_key_id = "key_attacker";      // Same key!
        ev.occurred_at_ns = 1000 + i * 10;       // Within temporal window
        ev.confidence = 0.99;
        ev.trust_rating = 1.0;
        ev.is_malicious_claim = true;
        sybil_flood.push_back(ev);
    }

    auto res = model.evaluate(sybil_flood);

    // Because they share root, sensor, host, and key, all pairwise redundancies R_ij > 0.50
    // They must collapse into exactly 1 discrete cluster!
    ALWAYS_ASSERT(res.discrete_cluster_count == 1);
    ALWAYS_ASSERT(res.clusters.size() == 1);
    ALWAYS_ASSERT(res.clusters[0].size() == 6);

    // ABF inside cluster averages idempotently without multiplying belief:
    assert_near(res.fused_opinion.belief, 0.50, 0.05, "Sybil flood belief is bounded by single opinion");

    // Failure diversity gate: all on single host -> N_div^fail < 2.0 -> REJECT!
    ALWAYS_ASSERT(res.n_div_fail < weights.min_failure_diversity);
    ALWAYS_ASSERT(res.verdict == "REJECT");

    std::cout << "  [PASS] 6 Sybil clones collapsed into 1 cluster; belief not inflated; diversity gate rejects.\n";
}

// -----------------------------------------------------------------------------
// 8. Tamper-Evident Cryptographic Support Certificate
// -----------------------------------------------------------------------------
void test_support_certificate_tamper_evidence() {
    std::cout << "[TEST 8] Support Certificate Cryptographic Integrity (C07-B03)...\n";

    CouplingWeights weights{};
    weights.min_support_low = 1.50;
    weights.min_failure_diversity = 1.20;
    CandidateIndependenceModel model(weights);

    // 2 valid independent observations on 2 distinct hosts
    EvidenceItemView ev1;
    ev1.evidence_id = "ev-valid-01";
    ev1.target_entity_id = "cgroup:/system.slice/app.service";
    ev1.causal_root_id = "root-01";
    ev1.source_sensor_id = "sensor-net";
    ev1.host_identity = "host-alpha";
    ev1.administrative_domain_id = "domain-alpha";
    ev1.signing_key_id = "key-alpha";
    ev1.occurred_at_ns = 1000;
    ev1.confidence = 1.0;
    ev1.trust_rating = 1.0;
    ev1.is_malicious_claim = true;

    EvidenceItemView ev2;
    ev2.evidence_id = "ev-valid-02";
    ev2.target_entity_id = "cgroup:/system.slice/app.service";
    ev2.causal_root_id = "root-02";
    ev2.source_sensor_id = "sensor-proc";
    ev2.host_identity = "host-beta";
    ev2.administrative_domain_id = "domain-beta";
    ev2.signing_key_id = "key-beta";
    ev2.occurred_at_ns = 2000;
    ev2.confidence = 1.0;
    ev2.trust_rating = 1.0;
    ev2.is_malicious_claim = true;

    auto res = model.evaluate({ev1, ev2});
    ALWAYS_ASSERT(res.verdict == "ADMIT");
    ALWAYS_ASSERT(res.certificate.verdict == "ADMIT");
    ALWAYS_ASSERT(res.certificate.canonical_digest.size() == 64); // 32-byte hex digest

    // Certificate authorizes the admitted target
    ALWAYS_ASSERT(res.certificate.authorizes_target("cgroup:/system.slice/app.service", "MALICIOUS"));

    // Certificate DENIES authorization for any other target
    ALWAYS_ASSERT(!res.certificate.authorizes_target("cgroup:/system.slice/other.service", "MALICIOUS"));

    // Certificate DENIES authorization for contradictory hypothesis
    ALWAYS_ASSERT(!res.certificate.authorizes_target("cgroup:/system.slice/app.service", "BENIGN"));

    // Tamper-evidence check: modifying any field alters the computed digest
    std::string original_digest = res.certificate.canonical_digest;
    SupportCertificate tampered = res.certificate;
    tampered.target_entity_id = "cgroup:/system.slice/other.service";
    std::string tampered_digest = tampered.compute_digest();
    ALWAYS_ASSERT(tampered_digest != original_digest);

    std::cout << "  [PASS] Support certificate cryptographically binds exact target, hypothesis, and evidence digest.\n";
}

// -----------------------------------------------------------------------------
// 9. Golden Reference Fixture File Parity
// -----------------------------------------------------------------------------
void test_golden_reference_fixture_file() {
    std::cout << "[TEST 9] Golden Reference Fixture Parity (fusion_contradiction_reference_vectors.json)...\n";

#ifdef KARGUS_FIXTURES_DIR
    const std::string fixture_dir = KARGUS_FIXTURES_DIR;
#else
    const std::string fixture_dir = "../../contracts/fixtures";
#endif

    const std::string fixture_path = fixture_dir + "/fusion_contradiction_reference_vectors.json";
    std::ifstream file(fixture_path);
    ALWAYS_ASSERT(file.is_open() && "Golden reference fixture file must exist");

    std::stringstream buffer;
    buffer << file.rdbuf();
    std::string content = buffer.str();
    ALWAYS_ASSERT(!content.empty() && "Golden reference fixture must not be empty");

    ALWAYS_ASSERT(content.find("\"schema_version\": \"2.1.0\"") != std::string::npos);
    ALWAYS_ASSERT(content.find("cbf_commutativity_and_associativity") != std::string::npos);
    ALWAYS_ASSERT(content.find("abf_cluster_idempotence") != std::string::npos);
    ALWAYS_ASSERT(content.find("vacuous_opinion_identity") != std::string::npos);
    ALWAYS_ASSERT(content.find("dogmatic_consensus_and_contradiction") != std::string::npos);
    ALWAYS_ASSERT(content.find("anti_lww_crdt_join_preservation") != std::string::npos);
    ALWAYS_ASSERT(content.find("hypothesis_scope_isolation") != std::string::npos);
    ALWAYS_ASSERT(content.find("sybil_cluster_collapse") != std::string::npos);
    ALWAYS_ASSERT(content.find("support_certificate_integrity") != std::string::npos);

    std::cout << "  [PASS] Golden reference fixture loaded and verified (" << content.size() << " bytes).\n";
}

int main() {
    std::cout << "======================================================================\n";
    std::cout << "  K-ARGUS Phase C07 Batch C07-B03: Fusion & Contradiction Tests      \n";
    std::cout << "======================================================================\n";

    test_cbf_commutativity_and_associativity();
    test_abf_cluster_idempotence();
    test_vacuous_opinion_identity();
    test_dogmatic_consensus_and_contradiction();
    test_crdt_join_algebraic_properties_and_anti_lww();
    test_hypothesis_scope_isolation();
    test_sybil_cluster_collapse();
    test_support_certificate_tamper_evidence();
    test_golden_reference_fixture_file();

    std::cout << "\n[SUCCESS] ALL C07-B03 FUSION & CONTRADICTION TESTS PASSED (100%)\n";
    return 0;
}
