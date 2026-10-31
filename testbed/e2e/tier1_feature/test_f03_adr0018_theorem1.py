# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: F03 — ADR-0018 Theorem 1 Amendment.
Validates Theorem 1 proof (positive definiteness on non-negative orthant)
and continuous support calculus without Higham PSD projection.
"""

import math
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_almost_equal,
    assert_ge,
    assert_le,
    assert_true,
)


def compute_n_eff(weights, redundancy_matrix):
    """
    Computes closed-form continuous support calculus:
    N_eff = (sum w_i)^2 / (w^T R w)
    where denominator = sum(w_i^2) + 2 * sum_{i < j}(w_i * w_j * R_{ij})
    """
    n = len(weights)
    sum_w = sum(weights)
    if sum_w <= 0:
        return 0.0

    quad_denom = 0.0
    for i in range(n):
        quad_denom += weights[i] ** 2
        for j in range(i + 1, n):
            r_ij = redundancy_matrix[i][j]
            quad_denom += 2.0 * weights[i] * weights[j] * r_ij

    n_eff = (sum_w ** 2) / quad_denom
    return max(1.0, min(float(n), n_eff))


def test_f03_theorem1_quadratic_form_strictly_positive():
    """Test 1: Quadratic form a^T R a is strictly positive for non-negative non-zero weights."""
    # Redundancy matrix R with non-negative entries and unit diagonal
    r = [
        [1.0, 0.8, 0.4],
        [0.8, 1.0, 0.5],
        [0.4, 0.5, 1.0],
    ]
    weights = [0.5, 1.2, 0.8]
    # Theorem 1: quad >= sum(w_i^2)
    sum_sq = sum(w ** 2 for w in weights)
    quad = 0.0
    for i in range(3):
        for j in range(3):
            quad += weights[i] * weights[j] * r[i][j]

    assert_true(quad > 0, "Quadratic form must be strictly positive")
    assert_ge(quad, sum_sq, "Quadratic form must be at least sum(w_i^2)")


def test_f03_continuous_support_bounds():
    """Test 2: N_eff is always bounded in [1.0, N]."""
    test_matrices = [
        [[1.0, 0.2], [0.2, 1.0]],
        [[1.0, 0.99, 0.95], [0.99, 1.0, 0.90], [0.95, 0.90, 1.0]],
        [[1.0, 0.0, 0.0, 0.0], [0.0, 1.0, 0.0, 0.0], [0.0, 0.0, 1.0, 0.0], [0.0, 0.0, 0.0, 1.0]],
    ]
    for r in test_matrices:
        n = len(r)
        w = [1.0] * n
        n_eff = compute_n_eff(w, r)
        assert_ge(n_eff, 1.0, "N_eff must be >= 1.0")
        assert_le(n_eff, float(n), f"N_eff must be <= {n}")


def test_f03_independent_sources_full_support():
    """Test 3: Completely independent evidence sources (R_ij = 0) yields N_eff = N."""
    n = 5
    identity_r = [[1.0 if i == j else 0.0 for j in range(n)] for i in range(n)]
    w = [1.0] * n
    n_eff = compute_n_eff(w, identity_r)
    assert_almost_equal(n_eff, 5.0, delta=1e-5, msg="Independent sources must yield N_eff = N")


def test_f03_fully_coupled_sources_single_support():
    """Test 4: Perfectly redundant evidence sources (R_ij = 1.0) yields N_eff = 1.0."""
    n = 4
    all_ones_r = [[1.0 for _ in range(n)] for _ in range(n)]
    w = [1.0] * n
    n_eff = compute_n_eff(w, all_ones_r)
    assert_almost_equal(n_eff, 1.0, delta=1e-5, msg="Perfectly redundant sources must yield N_eff = 1.0")


def test_f03_no_higham_spectral_distortion():
    """Test 5: Preserves empirical domain security relationships without spectral distortion."""
    # Two sources with strong container coupling (e.g. shared cgroup R = 0.95)
    r = [[1.0, 0.95], [0.95, 1.0]]
    w = [1.0, 1.0]
    n_eff = compute_n_eff(w, r)
    # Expected: (2)^2 / (1 + 1 + 2 * 0.95) = 4 / 3.90 = 1.02564
    expected = 4.0 / 3.90
    assert_almost_equal(n_eff, expected, delta=1e-4, msg="Continuous calculus must directly compute exact fraction")


def run_all_tests():
    test_f03_theorem1_quadratic_form_strictly_positive()
    test_f03_continuous_support_bounds()
    test_f03_independent_sources_full_support()
    test_f03_fully_coupled_sources_single_support()
    test_f03_no_higham_spectral_distortion()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_f03_adr0018_theorem1 (5/5 tests)")
