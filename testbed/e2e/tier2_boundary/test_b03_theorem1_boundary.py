# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Tier 2 Boundary & Corner Cases: F03 — ADR-0018 Theorem 1 Amendment."""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_almost_equal,
    assert_equal,
    assert_ge,
    assert_le,
    assert_true,
)


def compute_n_eff(weights, redundancy_matrix):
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


def test_b03_single_evidence_source_dimension_1():
    """B3.1: N = 1 yields exactly N_eff = 1.0."""
    n_eff = compute_n_eff([42.0], [[1.0]])
    assert_equal(n_eff, 1.0)


def test_b03_extreme_weight_imbalance():
    """B3.2: Severe weight imbalance (10^6 vs 10^-3) collapses support to ~1.0."""
    r = [[1.0, 0.0], [0.0, 1.0]]
    n_eff = compute_n_eff([1e6, 1e-3], r)
    assert_almost_equal(n_eff, 1.0, delta=1e-4)


def test_b03_high_dimension_scalability_64_sources():
    """B3.3: High dimension (N = 64) evaluates within bounds without numerical underflow."""
    n = 64
    w = [1.0] * n
    # R_ij = 0.1 for off-diagonal
    r = [[1.0 if i == j else 0.1 for j in range(n)] for i in range(n)]
    n_eff = compute_n_eff(w, r)
    assert_ge(n_eff, 1.0)
    assert_le(n_eff, 64.0)


def test_b03_all_zero_weights():
    """B3.4: All zero weights handled safely without division by zero."""
    n_eff = compute_n_eff([0.0, 0.0], [[1.0, 0.5], [0.5, 1.0]])
    assert_equal(n_eff, 0.0)


def test_b03_redundancy_values_at_boundary_0_and_1():
    """B3.5: Boundary values of R_ij (exactly 0.0 and exactly 1.0) handled precisely."""
    r_zero = [[1.0, 0.0], [0.0, 1.0]]
    r_one = [[1.0, 1.0], [1.0, 1.0]]
    assert_almost_equal(compute_n_eff([1.0, 1.0], r_zero), 2.0, delta=1e-6)
    assert_almost_equal(compute_n_eff([1.0, 1.0], r_one), 1.0, delta=1e-6)


def run_all_tests():
    test_b03_single_evidence_source_dimension_1()
    test_b03_extreme_weight_imbalance()
    test_b03_high_dimension_scalability_64_sources()
    test_b03_all_zero_weights()
    test_b03_redundancy_values_at_boundary_0_and_1()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_b03_theorem1_boundary (5/5 tests)")
