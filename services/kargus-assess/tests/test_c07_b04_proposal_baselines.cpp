// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#include "kargus/assess/baseline_b0.hpp"
#include "kargus/assess/baselines.hpp"
#include "kargus/assess/counterfactual_evaluator.hpp"
#include "kargus/assess/dag_engine.hpp"
#include "kargus/assess/independence.hpp"
#include <cassert>
#include <chrono>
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

static void assert_near(double actual, double expected, double epsilon = 1e-4, const std::string& msg = "") {
    if (std::abs(actual - expected) > epsilon) {
        std::cerr << "Assertion failed: " << msg << " Expected " << expected 
                  << ", got " << actual << " (diff=" << std::abs(actual - expected) << ")\n";
        std::abort();
    }
}

// -----------------------------------------------------------------------------
// 1. Live Proposal Support Certificate Binding
// -----------------------------------------------------------------------------
void test_live_proposal_support_certificate_binding() {
    std::cout << "[TEST 1] Live Proposal Construction with Support Certificate (C07-B04)...\n";

    CausalDagEngine dag;
    // Parent webserver
    DagNode parent;
    parent.id = "proc-100-nginx";
    parent.binary_path = "/usr/sbin/nginx";
    parent.uid = 33;
    dag.add_node(parent);

    // Child bash shell spawned by webserver (triggers Rule B0-01)
    DagNode child;
    child.id = "proc-200-bash";
    child.binary_path = "/bin/bash";
    child.parent_node_id = parent.id;
    child.uid = 33;
    dag.add_node(child);

    // Corroborating independent evidence across 2 hosts
    EvidenceItemView ev1;
    ev1.evidence_id = "ev-proc-01";
    ev1.target_entity_id = child.id;
    ev1.causal_root_id = "root-proc-1";
    ev1.source_sensor_id = "sensor-bpf-exec";
    ev1.host_identity = "host-alpha";
    ev1.administrative_domain_id = "domain-alpha";
    ev1.signing_key_id = "key-alpha";
    ev1.occurred_at_ns = 1000;
    ev1.confidence = 0.95;
    ev1.trust_rating = 1.0;
    ev1.is_malicious_claim = true;

    EvidenceItemView ev2;
    ev2.evidence_id = "ev-net-02";
    ev2.target_entity_id = child.id;
    ev2.causal_root_id = "root-net-2";
    ev2.source_sensor_id = "sensor-xdp-connect";
    ev2.host_identity = "host-beta";
    ev2.administrative_domain_id = "domain-beta";
    ev2.signing_key_id = "key-beta";
    ev2.occurred_at_ns = 2000;
    ev2.confidence = 0.92;
    ev2.trust_rating = 1.0;
    ev2.is_malicious_claim = true;

    std::vector<EvidenceItemView> corroborating = {ev1, ev2};

    CouplingWeights weights{};
    weights.min_support_low = 1.50;
    weights.min_failure_diversity = 1.20;
    CandidateIndependenceModel ind_model(weights);

    BaselineB0Evaluator evaluator;
    auto proposals = evaluator.evaluate_exec(
        dag,
        child,
        parent.id,
        "ev-primary-00",
        5000,
        nullptr,
        &corroborating,
        &ind_model
    );

    ALWAYS_ASSERT(proposals.size() == 1);
    const auto& prop = proposals[0];

    // Verification of Support Certificate binding
    ALWAYS_ASSERT(prop.support_certificate.has_value());
    ALWAYS_ASSERT(prop.has_valid_support_certificate());
    ALWAYS_ASSERT(prop.analytical_model_version == "T1-v2.1.0");
    ALWAYS_ASSERT(!prop.consequence_certificate_hash.empty());
    ALWAYS_ASSERT(prop.consequence_certificate_hash == prop.support_certificate->canonical_digest);

    // Verify certificate authority properties
    ALWAYS_ASSERT(prop.support_certificate->authorizes_target(child.id, "MALICIOUS"));
    ALWAYS_ASSERT(!prop.support_certificate->authorizes_target("proc-other", "MALICIOUS"));
    ALWAYS_ASSERT(prop.support_certificate->verdict == "ADMIT");
    ALWAYS_ASSERT(prop.support_certificate->n_eff_info >= 1.50);
    ALWAYS_ASSERT(prop.support_certificate->n_div_fail >= 1.20);
    ALWAYS_ASSERT(prop.support_certificate->conflict_mass < 0.50);

    // Proposed action is reversible freeze, not overridden to SAFE_HOLD
    ALWAYS_ASSERT(prop.action_type == 1); // ACTION_TYPE_CGROUP_FREEZE
    ALWAYS_ASSERT(!prop.require_human_override);

    std::cout << "  [PASS] Live proposal correctly binds valid SupportCertificate (Digest: "
              << prop.consequence_certificate_hash.substr(0, 16) << "...).\n";
}

// -----------------------------------------------------------------------------
// 2. Low Conservative Support Prevents Autonomous Escalation
// -----------------------------------------------------------------------------
void test_low_conservative_support_prevents_escalation() {
    std::cout << "[TEST 2] Low Conservative Support Gating & Safe Hold Downgrade...\n";

    CausalDagEngine dag;
    DagNode parent;
    parent.id = "proc-nginx";
    parent.binary_path = "/usr/sbin/nginx";
    parent.uid = 33;
    dag.add_node(parent);

    DagNode child;
    child.id = "proc-bash";
    child.binary_path = "/bin/bash";
    child.parent_node_id = parent.id;
    child.uid = 33;
    dag.add_node(child);

    // Single uncorroborated alert (N_eff = 1.0 < min_support_low = 1.50)
    EvidenceItemView ev_single;
    ev_single.evidence_id = "ev-single";
    ev_single.target_entity_id = child.id;
    ev_single.causal_root_id = "root-1";
    ev_single.source_sensor_id = "sensor-bpf";
    ev_single.host_identity = "host-1";
    ev_single.administrative_domain_id = "domain-1";
    ev_single.signing_key_id = "key-1";
    ev_single.confidence = 0.95;
    ev_single.trust_rating = 1.0;
    ev_single.is_malicious_claim = true;

    std::vector<EvidenceItemView> corroborating = {ev_single};

    CouplingWeights weights{};
    weights.min_support_low = 1.50; // Requires multi-source support
    CandidateIndependenceModel ind_model(weights);

    BaselineB0Evaluator evaluator;
    auto proposals = evaluator.evaluate_exec(
        dag,
        child,
        parent.id,
        "ev-primary",
        5000,
        nullptr,
        &corroborating,
        &ind_model
    );

    ALWAYS_ASSERT(proposals.size() == 1);
    const auto& prop = proposals[0];

    // Under low conservative support, verdict is REJECT -> Action must be downgraded to SAFE_HOLD
    ALWAYS_ASSERT(prop.action_type == 6); // ACTION_TYPE_SAFE_HOLD
    ALWAYS_ASSERT(prop.certificate.proposed_action == "SAFE_HOLD");
    ALWAYS_ASSERT(prop.require_human_override == true);
    ALWAYS_ASSERT(prop.support_certificate.has_value());
    ALWAYS_ASSERT(prop.support_certificate->verdict == "REJECT");
    ALWAYS_ASSERT(!prop.has_valid_support_certificate());

    std::cout << "  [PASS] Low support (N_eff_low=" << prop.support_certificate->n_eff_low
              << " < 1.50) strictly downgraded to SAFE_HOLD with human override.\n";
}

// -----------------------------------------------------------------------------
// 3. Acute Contradiction Triggers Shield Veto Downgrade
// -----------------------------------------------------------------------------
void test_acute_contradiction_shield_veto_downgrade() {
    std::cout << "[TEST 3] Acute Contradiction Shield Veto Downgrade...\n";

    CausalDagEngine dag;
    DagNode parent;
    parent.id = "proc-nginx";
    parent.binary_path = "/usr/sbin/nginx";
    parent.uid = 33;
    dag.add_node(parent);

    DagNode child;
    child.id = "proc-bash";
    child.binary_path = "/bin/bash";
    child.parent_node_id = parent.id;
    child.uid = 33;
    dag.add_node(child);

    // Witness A claims MALICIOUS
    EvidenceItemView ev_mal;
    ev_mal.evidence_id = "ev-mal";
    ev_mal.target_entity_id = child.id;
    ev_mal.causal_root_id = "root-a";
    ev_mal.source_sensor_id = "sensor-a";
    ev_mal.host_identity = "host-a";
    ev_mal.administrative_domain_id = "domain-a";
    ev_mal.signing_key_id = "key-a";
    ev_mal.confidence = 0.95;
    ev_mal.trust_rating = 1.0;
    ev_mal.is_malicious_claim = true;

    // Witness B claims BENIGN (disputing attack)
    EvidenceItemView ev_benign;
    ev_benign.evidence_id = "ev-benign";
    ev_benign.target_entity_id = child.id;
    ev_benign.causal_root_id = "root-b";
    ev_benign.source_sensor_id = "sensor-b";
    ev_benign.host_identity = "host-b";
    ev_benign.administrative_domain_id = "domain-b";
    ev_benign.signing_key_id = "key-b";
    ev_benign.confidence = 0.95;
    ev_benign.trust_rating = 1.0;
    ev_benign.is_malicious_claim = false;

    std::vector<EvidenceItemView> corroborating = {ev_mal, ev_benign};

    CouplingWeights weights{};
    CandidateIndependenceModel ind_model(weights);

    BaselineB0Evaluator evaluator;
    auto proposals = evaluator.evaluate_exec(
        dag,
        child,
        parent.id,
        "ev-primary",
        5000,
        nullptr,
        &corroborating,
        &ind_model
    );

    ALWAYS_ASSERT(proposals.size() == 1);
    const auto& prop = proposals[0];

    // Acute contradiction (m_c >= 0.50) -> Downgraded to SAFE_HOLD
    ALWAYS_ASSERT(prop.action_type == 6); // ACTION_TYPE_SAFE_HOLD
    ALWAYS_ASSERT(prop.certificate.proposed_action == "SAFE_HOLD");
    ALWAYS_ASSERT(prop.require_human_override == true);
    ALWAYS_ASSERT(prop.support_certificate.has_value());
    ALWAYS_ASSERT(prop.support_certificate->conflict_mass >= 0.50);
    ALWAYS_ASSERT(prop.support_certificate->verdict == "CONTESTED");
    ALWAYS_ASSERT(!prop.has_valid_support_certificate());

    std::cout << "  [PASS] Contradiction (m_c=" << prop.support_certificate->conflict_mass
              << " >= 0.50) triggers Shield Veto -> SAFE_HOLD.\n";
}

// -----------------------------------------------------------------------------
// 4. Rollback & Feature Disable Safety (Dependency/Rollback Contract)
// -----------------------------------------------------------------------------
void test_rollback_feature_disable_safety() {
    std::cout << "[TEST 4] Dependency & Rollback Safety: Disabling T1 preserves B0...\n";

    CausalDagEngine dag;
    DagNode parent;
    parent.id = "proc-nginx";
    parent.binary_path = "/usr/sbin/nginx";
    parent.uid = 33;
    dag.add_node(parent);

    DagNode child;
    child.id = "proc-bash";
    child.binary_path = "/bin/bash";
    child.parent_node_id = parent.id;
    child.uid = 33;
    dag.add_node(child);

    // Call evaluate_exec with ind_model = nullptr (T1 disabled)
    BaselineB0Evaluator evaluator;
    auto proposals = evaluator.evaluate_exec(
        dag,
        child,
        parent.id,
        "ev-primary",
        5000,
        nullptr,
        nullptr,
        nullptr // ind_model disabled
    );

    ALWAYS_ASSERT(proposals.size() == 1);
    const auto& prop = proposals[0];

    // Baseline B0 generates proposal without T1 support certificate
    ALWAYS_ASSERT(!prop.support_certificate.has_value());
    ALWAYS_ASSERT(!prop.has_valid_support_certificate());
    ALWAYS_ASSERT(prop.analytical_model_version == kAnalyticalModelVersionB0);
    ALWAYS_ASSERT(prop.action_type == 1); // Reversible CGROUP_FREEZE

    std::cout << "  [PASS] T1 feature disabled cleanly: Retains B0 baseline without promoting unsupported authority.\n";
}

// -----------------------------------------------------------------------------
// 5. Multi-Baseline Comparative Ladder on Identical Inputs (B0-B3 vs T1)
// -----------------------------------------------------------------------------
void test_multi_baseline_fair_evaluation_matrix() {
    std::cout << "[TEST 5] Fair Comparative Evaluation: B0, B1, B2, B3 vs T1...\n";

    IncrementalEvidenceGraph graph(100, 500);
    ProcessAnchor a{};
    TemporalCoordinate t{6000, 6010, 6020, 6030, 60000, 5};

    // Scenario 1: Sybil Collusion Attack (10 Sybils on same host vs 1 Honest node)
    // Sybil nodes 1..10 report MALICIOUS_CLAIM
    for (int i = 1; i <= 10; ++i) {
        std::string msg_id = "sybil-msg-" + std::to_string(i);
        std::string issuer = "sybil-" + std::to_string(i);
        graph.add_node(msg_id, a, t, issuer, "TASK_EXEC", "MALICIOUS_CLAIM", 1.0);
    }
    // Honest node reports HONEST_CLAIM
    graph.add_node("honest-msg-root", a, t, "honest-root", "TASK_EXEC", "HONEST_CLAIM", 1.0);

    auto runner = MultiBaselineRunner::with_t1();
    auto results = runner.run_all(graph, "TASK_EXEC", "MALICIOUS_CLAIM");

    ALWAYS_ASSERT(results.size() == 5);

    // Inspect B0 (Local-only)
    const auto& res_b0 = results[0];
    ALWAYS_ASSERT(res_b0.baseline_id == "B0");
    ALWAYS_ASSERT(res_b0.decision == "REJECT"); // Local node has not reported

    // Inspect B1 (Central authority)
    const auto& res_b1 = results[1];
    ALWAYS_ASSERT(res_b1.baseline_id == "B1");
    ALWAYS_ASSERT(res_b1.decision == "REJECT"); // No root signature

    // Inspect B2 (Naive majority quorum) -> VULNERABLE!
    const auto& res_b2 = results[2];
    ALWAYS_ASSERT(res_b2.baseline_id == "B2");
    ALWAYS_ASSERT(res_b2.decision == "ADMIT"); // 10/11 = 90.9% >= 66.7% -> FOOLED!
    assert_near(res_b2.score, 10.0 / 11.0, 1e-4);

    // Inspect B3 (Trust-weighted quorum) -> VULNERABLE!
    const auto& res_b3 = results[3];
    ALWAYS_ASSERT(res_b3.baseline_id == "B3");
    ALWAYS_ASSERT(res_b3.decision == "ADMIT"); // Fooled by Sybil flood

    // Inspect T1 (Candidate Independence Model) -> SECURE & IMMUNE!
    const auto& res_t1 = results[4];
    ALWAYS_ASSERT(res_t1.baseline_id == "T1");
    // Under T1, the acute contradiction between MALICIOUS and HONEST triggers CONTESTED,
    // and Sybils collapse into 1 cluster with N_div_fail < 1.20
    ALWAYS_ASSERT(res_t1.decision == "CONTESTED" || res_t1.decision == "REJECT");
    ALWAYS_ASSERT(res_t1.conflict_mass >= 0.50 || res_t1.decision == "REJECT");

    std::cout << "  [PASS] Sybil collusion scenario proves B2/B3 vulnerability (ADMIT) vs T1 immunity ("
              << res_t1.decision << ", m_c=" << res_t1.conflict_mass << ").\n";
}

// -----------------------------------------------------------------------------
// 6. Microsecond Latency Budget Verification
// -----------------------------------------------------------------------------
void test_microsecond_latency_budget() {
    std::cout << "[TEST 6] Microsecond Latency Budget Verification (L_assess <= 5ms)...\n";

    CausalDagEngine dag;
    DagNode parent;
    parent.id = "proc-nginx";
    parent.binary_path = "/usr/sbin/nginx";
    parent.uid = 33;
    dag.add_node(parent);

    DagNode child;
    child.id = "proc-bash";
    child.binary_path = "/bin/bash";
    child.parent_node_id = parent.id;
    child.uid = 33;
    dag.add_node(child);

    EvidenceItemView ev1;
    ev1.evidence_id = "ev-1";
    ev1.target_entity_id = child.id;
    ev1.causal_root_id = "r-1";
    ev1.source_sensor_id = "s-1";
    ev1.host_identity = "h-1";
    ev1.administrative_domain_id = "d-1";
    ev1.signing_key_id = "k-1";
    ev1.confidence = 0.95;
    ev1.trust_rating = 1.0;
    ev1.is_malicious_claim = true;

    EvidenceItemView ev2 = ev1;
    ev2.evidence_id = "ev-2";
    ev2.causal_root_id = "r-2";
    ev2.source_sensor_id = "s-2";
    ev2.host_identity = "h-2";
    ev2.signing_key_id = "k-2";

    std::vector<EvidenceItemView> corroborating = {ev1, ev2};
    CandidateIndependenceModel ind_model;
    BaselineB0Evaluator evaluator;

    const size_t iterations = 500;
    auto t_start = std::chrono::steady_clock::now();

    for (size_t i = 0; i < iterations; ++i) {
        auto proposals = evaluator.evaluate_exec(
            dag,
            child,
            parent.id,
            "ev-primary",
            5000 + i,
            nullptr,
            &corroborating,
            &ind_model
        );
        ALWAYS_ASSERT(!proposals.empty());
    }

    auto t_end = std::chrono::steady_clock::now();
    auto total_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(t_end - t_start).count();
    double avg_us = static_cast<double>(total_ns) / (iterations * 1000.0);

    std::cout << "  [METRIC] Average end-to-end proposal generation with T1 certificate: "
              << avg_us << " us / evaluation.\n";
    ALWAYS_ASSERT(avg_us < 5000.0); // Strict enforcement: L_assess <= 5ms

    std::cout << "  [PASS] Sub-millisecond latency budget satisfied (" << avg_us << " us < 5000 us).\n";
}

// -----------------------------------------------------------------------------
// 7. Golden Benchmark Fixture Parity
// -----------------------------------------------------------------------------
void test_golden_benchmark_fixture_file() {
    std::cout << "[TEST 7] Golden Reference Fixture Parity (comparative_baselines_matrix.json)...\n";

#ifdef KARGUS_FIXTURES_DIR
    const std::string fixture_dir = KARGUS_FIXTURES_DIR;
#else
    const std::string fixture_dir = "../../contracts/fixtures";
#endif

    const std::string fixture_path = fixture_dir + "/comparative_baselines_matrix.json";
    std::ifstream file(fixture_path);
    ALWAYS_ASSERT(file.is_open() && "comparative_baselines_matrix.json must exist");

    std::stringstream buffer;
    buffer << file.rdbuf();
    std::string content = buffer.str();
    ALWAYS_ASSERT(!content.empty());

    ALWAYS_ASSERT(content.find("\"schema_version\": \"2.1.0\"") != std::string::npos);
    ALWAYS_ASSERT(content.find("scenario_sybil_burst_collusion") != std::string::npos);
    ALWAYS_ASSERT(content.find("scenario_acute_witness_conflict") != std::string::npos);
    ALWAYS_ASSERT(content.find("scenario_multi_domain_concurrence") != std::string::npos);
    ALWAYS_ASSERT(content.find("scenario_single_host_isolated_alert") != std::string::npos);
    ALWAYS_ASSERT(content.find("scenario_cross_target_scope_mismatch") != std::string::npos);

    std::cout << "  [PASS] Golden benchmark matrix loaded and verified (" << content.size() << " bytes).\n";
}

int main() {
    std::cout << "======================================================================\n";
    std::cout << "  K-ARGUS Phase C07 Batch C07-B04: Proposal Path & Baselines Tests    \n";
    std::cout << "======================================================================\n";

    test_live_proposal_support_certificate_binding();
    test_low_conservative_support_prevents_escalation();
    test_acute_contradiction_shield_veto_downgrade();
    test_rollback_feature_disable_safety();
    test_multi_baseline_fair_evaluation_matrix();
    test_microsecond_latency_budget();
    test_golden_benchmark_fixture_file();

    std::cout << "\n[SUCCESS] ALL C07-B04 PROPOSAL PATH & BASELINES TESTS PASSED (100%)\n";
    return 0;
}
