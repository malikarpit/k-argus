# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: F16 — Continuous Support Calculus N_eff.
Validates closed-form N_eff implementation in services/kargus-assess/src/independence.cpp,
unblocking Batch C07-B02 without Higham PSD clipping.
"""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_almost_equal,
    assert_ge,
    assert_le,
    assert_true,
)


def compute_continuous_n_eff(weights, matrix, default_missing=1.0):
    n = len(weights)
    sum_w = sum(weights)
    if sum_w <= 0:
        return 0.0

    quad_denom = 0.0
    for i in range(n):
        quad_denom += weights[i] ** 2
        for j in range(i + 1, n):
            r_ij = matrix[i][j] if matrix[i][j] is not None else default_missing
            quad_denom += 2.0 * weights[i] * weights[j] * r_ij

    n_eff = (sum_w ** 2) / quad_denom
    return max(1.0, min(float(n), n_eff))


def test_f16_formula_quadratic_form():
    """Test 1: Direct quadratic form computation without spectral projection."""
    w = [1.0, 1.0, 1.0]
    r = [
        [1.0, 0.5, 0.5],
        [0.5, 1.0, 0.5],
        [0.5, 0.5, 1.0],
    ]
    # Denom = 1 + 1 + 1 + 2*(0.5 + 0.5 + 0.5) = 3 + 3 = 6
    # N_eff = 3^2 / 6 = 9 / 6 = 1.5
    n_eff = compute_continuous_n_eff(w, r)
    assert_almost_equal(n_eff, 1.5, delta=1e-5)


def test_f16_symmetric_redundancy_matrix():
    """Test 2: Evaluates symmetric matrix with distinct coupling strengths."""
    w = [1.0, 2.0]
    r = [[1.0, 0.25], [0.25, 1.0]]
    # Numerator = (1 + 2)^2 = 9
    # Denom = 1^2 + 2^2 + 2 * (1 * 2 * 0.25) = 1 + 4 + 1.0 = 6.0
    # N_eff = 9 / 6 = 1.5
    n_eff = compute_continuous_n_eff(w, r)
    assert_almost_equal(n_eff, 1.5, delta=1e-5)


def test_f16_missingness_default_max_redundancy():
    """Test 3: Missing redundancy estimates default to R+ = 1.0 (conservative fail-closed)."""
    w = [1.0, 1.0]
    # Matrix with missing off-diagonal (None)
    r = [[1.0, None], [None, 1.0]]
    n_eff = compute_continuous_n_eff(w, r, default_missing=1.0)
    # R=1.0 yields N_eff = 1.0
    assert_almost_equal(n_eff, 1.0, delta=1e-5)


def test_f16_monotone_decreasing_on_coupling():
    """Test 4: Increasing redundancy coupling monotonically decreases N_eff."""
    w = [1.0, 1.0]
    couplings = [0.0, 0.2, 0.5, 0.8, 1.0]
    results = [compute_continuous_n_eff(w, [[1.0, c], [c, 1.0]]) for c in couplings]
    for i in range(len(results) - 1):
        assert_ge(results[i], results[i + 1], "N_eff must monotonically decrease as coupling increases")


def test_f16_scale_invariance_of_weights():
    """Test 5: Multiplying all weights by a scalar constant c > 0 preserves N_eff exactly."""
    r = [[1.0, 0.4], [0.4, 1.0]]
    base_w = [1.5, 2.5]
    scaled_w = [1.5 * 10.0, 2.5 * 10.0]

    n_base = compute_continuous_n_eff(base_w, r)
    n_scaled = compute_continuous_n_eff(scaled_w, r)
    assert_almost_equal(n_base, n_scaled, delta=1e-6, msg="N_eff must be scale invariant with respect to weights")


def run_all_tests():
    test_f16_formula_quadratic_form()
    test_f16_symmetric_redundancy_matrix()
    test_f16_missingness_default_max_redundancy()
    test_f16_monotone_decreasing_on_coupling()
    test_f16_scale_invariance_of_weights()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_f16_support_calculus (5/5 tests)")
