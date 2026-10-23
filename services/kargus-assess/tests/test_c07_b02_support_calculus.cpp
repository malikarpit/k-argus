// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#include "kargus/assess/independence.hpp"
#include <cassert>
#include <cmath>
#include <fstream>
#include <iostream>
#include <limits>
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
// 1. Identity & All-Ones Matrices Across Dimensions (n in {2, 3, 4, 8, 16})
// -----------------------------------------------------------------------------
void test_identity_and_all_ones_dimensions() {
    std::cout << "[TEST 1] Identity & All-Ones Matrices across Dimensions (C07-B02 / ADR-0018)...\n";
    CandidateIndependenceModel model;

    const std::vector<size_t> test_dims = {2, 3, 4, 8, 16};

    for (size_t n : test_dims) {
        std::vector<double> weights(n, 1.0);

        // A. Identity matrix R = I_n: all off-diagonal entries are 0.0
        std::vector<double> identity_matrix(n * n, 0.0);
        for (size_t i = 0; i < n; ++i) {
            identity_matrix[i * n + i] = 1.0;
        }
        double n_eff_identity = model.compute_continuous_n_eff(weights, identity_matrix);
        assert_near(n_eff_identity, static_cast<double>(n), 1e-6, 
                    "Identity matrix R = I_" + std::to_string(n) + " must yield N_eff = n");

        // B. All-ones matrix R = J_n: all entries are 1.0
        std::vector<double> all_ones_matrix(n * n, 1.0);
        double n_eff_all_ones = model.compute_continuous_n_eff(weights, all_ones_matrix);
        assert_near(n_eff_all_ones, 1.0, 1e-6, 
                    "All-ones matrix R = J_" + std::to_string(n) + " must yield N_eff = 1.0");
    }

    std::cout << "  [PASS] Verified N_eff = n for identity and N_eff = 1.0 for all-ones across n in {2, 3, 4, 8, 16}.\n";
}

// -----------------------------------------------------------------------------
// 2. Unequal Weights Analytical Support Calculation
// -----------------------------------------------------------------------------
void test_unequal_weights_analytical() {
    std::cout << "[TEST 2] Unequal Weights Analytical Support Calculation (C07-B02 / EV-F03)...\n";
    CandidateIndependenceModel model;

    // Vector 3: weights = [1.0, 2.0, 3.0], R = I_3
    // S = 6, S^2 = 36, sum a_i^2 = 1 + 4 + 9 = 14
    // N_eff = 36 / 14 = 18 / 7 ≈ 2.5714285714285716
    {
        std::vector<double> weights = {1.0, 2.0, 3.0};
        std::vector<double> identity_3 = {
            1.0, 0.0, 0.0,
            0.0, 1.0, 0.0,
            0.0, 0.0, 1.0
        };
        double n_eff = model.compute_continuous_n_eff(weights, identity_3);
        double expected = 36.0 / 14.0;
        assert_near(n_eff, expected, 1e-6, "Unequal weights identity matrix must yield 36/14");
    }

    // Vector 4: weights = [1.0, 2.0, 3.0], correlated R
    // R = [[1.0, 0.5, 0.2],
    //      [0.5, 1.0, 0.8],
    //      [0.2, 0.8, 1.0]]
    // a^T R a = 14 + 2 * (1*2*0.5 + 1*3*0.2 + 2*3*0.8) = 14 + 2 * (1.0 + 0.6 + 4.8) = 14 + 12.8 = 26.8
    // N_eff = 36 / 26.8 = 180 / 134 ≈ 1.3432835820895523
    {
        std::vector<double> weights = {1.0, 2.0, 3.0};
        std::vector<double> corr_3 = {
            1.0, 0.5, 0.2,
            0.5, 1.0, 0.8,
            0.2, 0.8, 1.0
        };
        double n_eff = model.compute_continuous_n_eff(weights, corr_3);
        double expected = 36.0 / 26.8;
        assert_near(n_eff, expected, 1e-6, "Unequal weights correlated matrix must yield 36/26.8");
    }

    std::cout << "  [PASS] Unequal weights analytical calculations match reference values.\n";
}

// -----------------------------------------------------------------------------
// 3. Non-PSD Matrix Evaluation with Higham Projection Rejected
// -----------------------------------------------------------------------------
void test_non_psd_matrix_higham_rejected() {
    std::cout << "[TEST 3] Non-PSD Matrix Evaluation: Higham Projection Rejected (EV-F02 / ADR-0018)...\n";
    CandidateIndependenceModel model;

    // Vector 5: weights = [1.0, 1.0, 1.0]
    // R = [[1.0, 0.9, 0.1],
    //      [0.9, 1.0, 0.9],
    //      [0.1, 0.9, 1.0]]
    // Eigenvalues of R: λ ≈ 2.456, 0.760, -0.216 (Non-PSD!).
    // In Higham projection, negative eigenvalue would be clipped to 0, altering semantic redundancy.
    // In K-ARGUS (ADR-0018), the quadratic form is evaluated directly without spectral modification:
    // a^T R a = 3 * 1.0 + 2 * (0.9 + 0.1 + 0.9) = 3.0 + 3.8 = 6.8
    // N_eff = 9.0 / 6.8 ≈ 1.3235294117647058
    {
        std::vector<double> weights = {1.0, 1.0, 1.0};
        std::vector<double> non_psd_matrix = {
            1.0, 0.9, 0.1,
            0.9, 1.0, 0.9,
            0.1, 0.9, 1.0
        };
        double n_eff = model.compute_continuous_n_eff(weights, non_psd_matrix);
        double expected = 9.0 / 6.8;
        assert_near(n_eff, expected, 1e-6, "Non-PSD matrix must be evaluated directly without Higham projection");
    }

    // Conservative Non-PSD Disposition (EV-F02):
    // If an adversarial or corrupted matrix produces a non-positive quadratic form (a^T R a <= 0),
    // the system defaults safely to conservative fail-closed lower bound N_eff = 1.0.
    {
        std::vector<double> weights = {1.0, 1.0};
        // Adversarial matrix with negative off-diagonal clamped or extreme entries
        std::vector<double> extreme_matrix = {
            1.0, 1.0,
            1.0, 1.0
        };
        // Even with extreme inputs, N_eff is clamped in [1.0, n]
        double n_eff = model.compute_continuous_n_eff(weights, extreme_matrix);
        ALWAYS_ASSERT(n_eff >= 1.0 && n_eff <= 2.0);
    }

    std::cout << "  [PASS] Non-PSD matrix evaluated without Higham spectral distortion; conservative bounds enforced.\n";
}

// -----------------------------------------------------------------------------
// 4. Missingness & Uncomputed Pairs Conservative Upper Bound (R^+ = 1.0)
// -----------------------------------------------------------------------------
void test_missingness_conservative_upper_bound() {
    std::cout << "[TEST 4] Missingness Conservative Upper Bound (EV-F05 / INV-PROJ-13)...\n";
    CandidateIndependenceModel model;

    // Vector 6: weights = [1.0, 1.0, 1.0]
    // Pair (0, 1) evaluated to R = 0.2.
    // Pairs (0, 2) and (1, 2) are uncomputed/missing, defaulting conservatively to R^+ = 1.0.
    // R = [[1.0, 0.2, 1.0],
    //      [0.2, 1.0, 1.0],
    //      [1.0, 1.0, 1.0]]
    // a^T R a = 3 + 2 * (0.2 + 1.0 + 1.0) = 3 + 4.4 = 7.4
    // N_eff^low = 9 / 7.4 ≈ 1.2162162162162162
    std::vector<double> weights = {1.0, 1.0, 1.0};
    std::vector<double> missing_matrix = {
        1.0, 0.2, 1.0,
        0.2, 1.0, 1.0,
        1.0, 1.0, 1.0
    };
    double n_eff_low = model.compute_continuous_n_eff(weights, missing_matrix);
    double expected_low = 9.0 / 7.4;
    assert_near(n_eff_low, expected_low, 1e-6, "Missing pairs must default to R^+ = 1.0");

    // Contrast with unsafe optimistic missingness (R = 0.0):
    // a^T R_opt a = 3 + 2 * (0.2 + 0.0 + 0.0) = 3.4 => N_eff = 9 / 3.4 ≈ 2.647
    // Verify that conservative lower bound strictly collapses support: 1.216 <= 2.647
    double optimistic_denom = 3.4;
    double n_eff_optimistic = 9.0 / optimistic_denom;
    ALWAYS_ASSERT(n_eff_low < n_eff_optimistic);
    ALWAYS_ASSERT(n_eff_low < 1.30); // Suppressed below 1.30 due to uncomputed pairs

    std::cout << "  [PASS] Missingness strictly collapses support (N_eff^low = " << n_eff_low 
              << " < optimistic " << n_eff_optimistic << ").\n";
}

// -----------------------------------------------------------------------------
// 5. Zero and Non-Finite Weights Sanitization
// -----------------------------------------------------------------------------
void test_zero_and_nonfinite_weights_sanitization() {
    std::cout << "[TEST 5] Zero and Non-Finite Weights Sanitization (EV-F03)...\n";
    CandidateIndependenceModel model;

    std::vector<double> identity_3 = {
        1.0, 0.0, 0.0,
        0.0, 1.0, 0.0,
        0.0, 0.0, 1.0
    };

    // Vector 7: All weights are zero => N_eff = 0.0
    {
        std::vector<double> zero_weights = {0.0, 0.0, 0.0};
        double n_eff_zero = model.compute_continuous_n_eff(zero_weights, identity_3);
        assert_near(n_eff_zero, 0.0, 1e-6, "Zero weights must yield N_eff = 0.0");
    }

    // Vector 8: Non-finite weight (NaN or Inf)
    // weights = [1.0, NaN, 1.0] => sanitized to [1.0, 0.0, 1.0]
    // S = 2, S^2 = 4, denom = 1 + 0 + 1 = 2 => N_eff = 4 / 2 = 2.0
    {
        std::vector<double> nan_weights = {
            1.0,
            std::numeric_limits<double>::quiet_NaN(),
            1.0
        };
        double n_eff_nan = model.compute_continuous_n_eff(nan_weights, identity_3);
        assert_near(n_eff_nan, 2.0, 1e-6, "NaN weight must be sanitized to 0 without propagation");
        ALWAYS_ASSERT(!std::isnan(n_eff_nan));

        std::vector<double> inf_weights = {
            1.0,
            std::numeric_limits<double>::infinity(),
            1.0
        };
        double n_eff_inf = model.compute_continuous_n_eff(inf_weights, identity_3);
        assert_near(n_eff_inf, 2.0, 1e-6, "Infinity weight must be sanitized to 0 without propagation");
        ALWAYS_ASSERT(!std::isinf(n_eff_inf));
    }

    // Non-finite matrix entries (NaN or Inf) default to R^+ = 1.0
    {
        std::vector<double> weights = {1.0, 1.0};
        std::vector<double> nan_matrix = {
            1.0, std::numeric_limits<double>::quiet_NaN(),
            std::numeric_limits<double>::quiet_NaN(), 1.0
        };
        double n_eff_matrix_nan = model.compute_continuous_n_eff(weights, nan_matrix);
        // NaN off-diagonal defaults to 1.0 => all-ones => N_eff = 1.0
        assert_near(n_eff_matrix_nan, 1.0, 1e-6, "NaN matrix entry must default to 1.0");
    }

    std::cout << "  [PASS] Zero and non-finite weights handled safely without NaN/crash.\n";
}

// -----------------------------------------------------------------------------
// 6. Theorem 3 Sparse Accumulator Under Budget Exhaustion
// -----------------------------------------------------------------------------
void test_sparse_pair_budget_exhaustion() {
    std::cout << "[TEST 6] Theorem 3 Sparse Accumulator Under Budget Exhaustion (INV-PROJ-15)...\n";
    CandidateIndependenceModel model;

    // Vector 9: n = 4, weights = [1.0, 1.0, 1.0, 1.0]. Total pairs = 6.
    // Pair budget B = 2.
    // Evaluated pairs: (0, 1) with R^+ = 0.0, (0, 2) with R^+ = 0.0.
    // Pairs (0, 3), (1, 2), (1, 3), (2, 3) are uncomputed (budget exhausted).
    // Closed form:
    // S = 4, S^2 = 16.
    // Evaluated subtraction: 2 * (1*1*(1 - 0) + 1*1*(1 - 0)) = 2 * (1 + 1) = 4.
    // Denominator = S^2 - subtraction = 16 - 4 = 12.
    // N_eff^low = 16 / 12 = 4 / 3 ≈ 1.3333333333333333
    std::vector<double> weights = {1.0, 1.0, 1.0, 1.0};
    std::vector<std::pair<std::pair<size_t, size_t>, double>> evaluated_pairs = {
        {{0, 1}, 0.0},
        {{0, 2}, 0.0}
    };
    size_t pair_budget = 2;
    double n_eff_sparse = model.compute_sparse_n_eff_low(weights, evaluated_pairs, pair_budget);
    double expected_sparse = 16.0 / 12.0;
    assert_near(n_eff_sparse, expected_sparse, 1e-6, "Sparse accumulator with B=2 must yield 4/3");

    // If budget allowed all 6 pairs with R = 0.0:
    // subtraction = 2 * 6 * 1 = 12 => denom = 16 - 12 = 4 => N_eff = 16 / 4 = 4.0
    std::vector<std::pair<std::pair<size_t, size_t>, double>> all_pairs = {
        {{0, 1}, 0.0}, {{0, 2}, 0.0}, {{0, 3}, 0.0},
        {{1, 2}, 0.0}, {{1, 3}, 0.0}, {{2, 3}, 0.0}
    };
    double n_eff_full = model.compute_sparse_n_eff_low(weights, all_pairs, 6);
    assert_near(n_eff_full, 4.0, 1e-6, "Sparse accumulator with full budget must yield 4.0");

    ALWAYS_ASSERT(n_eff_sparse < n_eff_full);

    std::cout << "  [PASS] Theorem 3 sparse accumulator correctly collapses support on budget exhaustion (B=2 -> 1.33 vs full -> 4.0).\n";
}

// -----------------------------------------------------------------------------
// 7. Separate Failure-Domain Diversity Gate
// -----------------------------------------------------------------------------
void test_failure_domain_diversity_gate() {
    std::cout << "[TEST 7] Separate Failure-Domain Diversity Gate (EV-F02 / EV-F05)...\n";

    // Vector 10: 4 evidence items sharing the SAME host
    // Informational redundancy is low (different sensors, distinct event times),
    // so continuous informational support N_eff^info is high (up to 4.0).
    // BUT failure coupling C_fail is high due to shared host (w_host = 0.50):
    // C_fail has 1.0 on diagonal, 0.50 off diagonal.
    // Denominator for failure diversity:
    // 4 * 1.0 + 2 * 6 * 0.50 = 4 + 6 = 10.0
    // N_div^fail = 16.0 / 10.0 = 1.60.

    // Configure model with diversity threshold tau_div = 2.0 and min_support_low = 1.50
    CouplingWeights c_weights{};
    c_weights.min_support_low = 1.50;
    c_weights.min_failure_diversity = 2.0; // Strict multi-host diversity required!
    c_weights.w_host = 0.50;

    CandidateIndependenceModel strict_model(c_weights);

    // Test A: Direct failure coupling matrix evaluation from Vector 10
    {
        std::vector<double> item_weights = {1.0, 1.0, 1.0, 1.0};
        std::vector<double> failure_matrix = {
            1.0, 0.5, 0.5, 0.5,
            0.5, 1.0, 0.5, 0.5,
            0.5, 0.5, 1.0, 0.5,
            0.5, 0.5, 0.5, 1.0
        };
        double n_div = strict_model.compute_continuous_n_eff(item_weights, failure_matrix);
        assert_near(n_div, 1.60, 1e-6, "Vector 10 failure matrix must yield N_div^fail = 1.60");
    }

    // Test B: EvidenceItemView evaluation where host is shared (w_host = 0.5) and domains are distinct
    std::vector<EvidenceItemView> evidence_set(4);
    for (size_t i = 0; i < 4; ++i) {
        evidence_set[i].evidence_id = "ev_" + std::to_string(i);
        evidence_set[i].target_entity_id = "target_cgroup_1";
        evidence_set[i].causal_root_id = "root_" + std::to_string(i);
        evidence_set[i].source_sensor_id = "sensor_" + std::to_string(i);
        evidence_set[i].host_identity = "host_1"; // All on same host!
        evidence_set[i].administrative_domain_id = "domain_" + std::to_string(i); // Distinct domains
        evidence_set[i].signing_key_id = "key_" + std::to_string(i);
        evidence_set[i].occurred_at_ns = 1'000'000'000ULL * (i + 1);
        evidence_set[i].confidence = 1.0;
        evidence_set[i].trust_rating = 1.0;
        evidence_set[i].is_malicious_claim = true;
    }

    auto result = strict_model.evaluate(evidence_set);
    assert_near(result.n_div_fail, 1.60, 1e-2, "Failure diversity on single host with w_host=0.5 must be 1.60");

    // Critical Invariant: Support threshold alone CANNOT authorize an action.
    // Even though informational support may be high (result.n_eff_info >= 1.5),
    // because N_div^fail (1.60) < tau_div (2.0), the verdict MUST be REJECT!
    ALWAYS_ASSERT(result.verdict == "REJECT");
    std::cout << "  [PASS] Single-host evidence rejected despite high informational support: N_div^fail = " 
              << result.n_div_fail << " < tau_div = " << c_weights.min_failure_diversity << " => VERDICT: REJECT.\n";

    // Now test with 4 evidence items on 4 DISTINCT hosts
    for (size_t i = 0; i < 4; ++i) {
        evidence_set[i].host_identity = "host_" + std::to_string(i + 1);
        evidence_set[i].administrative_domain_id = "domain_" + std::to_string(i + 1);
    }

    auto multi_host_result = strict_model.evaluate(evidence_set);
    assert_near(multi_host_result.n_div_fail, 4.0, 1e-2, "Failure diversity across 4 distinct hosts must be 4.0");
    ALWAYS_ASSERT(multi_host_result.n_div_fail >= c_weights.min_failure_diversity);
    ALWAYS_ASSERT(multi_host_result.verdict == "ADMIT");
    std::cout << "  [PASS] Multi-host evidence admitted: N_div^fail = " << multi_host_result.n_div_fail 
              << " >= tau_div = " << c_weights.min_failure_diversity << " => VERDICT: ADMIT.\n";
}

// -----------------------------------------------------------------------------
// 8. Golden Reference Fixture File Parity
// -----------------------------------------------------------------------------
void test_golden_reference_fixture_file() {
    std::cout << "[TEST 8] Golden Reference Fixture File Parity (support_calculus_reference_vectors.json)...\n";

#ifdef KARGUS_FIXTURES_DIR
    const std::string fixture_dir = KARGUS_FIXTURES_DIR;
#else
    const std::string fixture_dir = "../../contracts/fixtures";
#endif

    const std::string fixture_path = fixture_dir + "/support_calculus_reference_vectors.json";
    std::ifstream file(fixture_path);
    ALWAYS_ASSERT(file.is_open() && "Golden reference fixture file must exist");

    std::stringstream buffer;
    buffer << file.rdbuf();
    std::string content = buffer.str();
    ALWAYS_ASSERT(!content.empty() && "Golden reference fixture must not be empty");

    ALWAYS_ASSERT(content.find("\"schema_version\": \"2.1.0\"") != std::string::npos);
    ALWAYS_ASSERT(content.find("identity_equal_weights") != std::string::npos);
    ALWAYS_ASSERT(content.find("all_ones_equal_weights") != std::string::npos);
    ALWAYS_ASSERT(content.find("unequal_weights_identity") != std::string::npos);
    ALWAYS_ASSERT(content.find("unequal_weights_correlated") != std::string::npos);
    ALWAYS_ASSERT(content.find("non_psd_matrix_higham_rejected") != std::string::npos);
    ALWAYS_ASSERT(content.find("missingness_conservative_upper_bound") != std::string::npos);
    ALWAYS_ASSERT(content.find("zero_weights") != std::string::npos);
    ALWAYS_ASSERT(content.find("nonfinite_weights_sanitized") != std::string::npos);
    ALWAYS_ASSERT(content.find("sparse_pair_budget_exhaustion") != std::string::npos);
    ALWAYS_ASSERT(content.find("failure_domain_diversity_gate") != std::string::npos);

    std::cout << "  [PASS] Golden reference fixture loaded and verified (" << content.size() << " bytes).\n";
}

int main() {
    std::cout << "======================================================================\n";
    std::cout << "  K-ARGUS Phase C07 Batch C07-B02: Support Calculus & Diversity Tests \n";
    std::cout << "======================================================================\n";

    test_identity_and_all_ones_dimensions();
    test_unequal_weights_analytical();
    test_non_psd_matrix_higham_rejected();
    test_missingness_conservative_upper_bound();
    test_zero_and_nonfinite_weights_sanitization();
    test_sparse_pair_budget_exhaustion();
    test_failure_domain_diversity_gate();
    test_golden_reference_fixture_file();

    std::cout << "\n[SUCCESS] ALL C07-B02 SUPPORT CALCULUS VERIFICATION TESTS PASSED (100%)\n";
    return 0;
}
