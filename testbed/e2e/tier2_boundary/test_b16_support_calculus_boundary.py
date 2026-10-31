# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Tier 2 Boundary & Corner Cases: F16 — Continuous Support Calculus N_eff."""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_almost_equal,
    assert_ge,
    assert_le,
    assert_true,
)


def compute_continuous_n_eff(weights, matrix):
    n = len(weights)
    sum_w = sum(weights)
    if sum_w <= 0:
        return 0.0

    quad_denom = 0.0
    for i in range(n):
        quad_denom += weights[i] ** 2
        for j in range(i + 1, n):
            val = matrix[i][j]
            # Sanitize boundaries: clamp to [0.0, 1.0]
            r_ij = max(0.0, min(1.0, val))
            quad_denom += 2.0 * weights[i] * weights[j] * r_ij

    n_eff = (sum_w ** 2) / quad_denom
    return max(1.0, min(float(n), n_eff))


def test_b16_epsilon_coupling_near_zero():
    """B16.1: Coupling near zero (10^-9) approaches full N=2."""
    n_eff = compute_continuous_n_eff([1.0, 1.0], [[1.0, 1e-9], [1e-9, 1.0]])
    assert_almost_equal(n_eff, 2.0, delta=1e-5)


def test_b16_epsilon_coupling_near_one():
    """B16.2: Coupling near one (1 - 10^-9) approaches single support 1.0."""
    n_eff = compute_continuous_n_eff([1.0, 1.0], [[1.0, 1.0 - 1e-9], [1.0 - 1e-9, 1.0]])
    assert_almost_equal(n_eff, 1.0, delta=1e-5)


def test_b16_matrix_with_negative_input_sanitized():
    """B16.3: Accidental negative input in matrix clamped to 0.0 (non-negative orthant)."""
    n_eff = compute_continuous_n_eff([1.0, 1.0], [[1.0, -0.5], [-0.5, 1.0]])
    # Clamped to 0.0, yields N_eff = 2.0
    assert_almost_equal(n_eff, 2.0, delta=1e-5)


def test_b16_matrix_with_coupling_above_one_sanitized():
    """B16.4: Coupling > 1.0 clamped to 1.0."""
    n_eff = compute_continuous_n_eff([1.0, 1.0], [[1.0, 1.5], [1.5, 1.0]])
    # Clamped to 1.0, yields N_eff = 1.0
    assert_almost_equal(n_eff, 1.0, delta=1e-5)


def test_b16_large_disparity_in_weights():
    """B16.5: Disparity of 10^6 and 1.0 computes without float overflow."""
    n_eff = compute_continuous_n_eff([1e6, 1.0], [[1.0, 0.5], [0.5, 1.0]])
    assert_almost_equal(n_eff, 1.0, delta=1e-3)


def run_all_tests():
    test_b16_epsilon_coupling_near_zero()
    test_b16_epsilon_coupling_near_one()
    test_b16_matrix_with_negative_input_sanitized()
    test_b16_matrix_with_coupling_above_one_sanitized()
    test_b16_large_disparity_in_weights()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_b16_support_calculus_boundary (5/5 tests)")
