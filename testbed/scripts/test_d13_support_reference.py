#!/usr/bin/env python3
"""Exact, independent reference vectors for D13/M1 numeric support calculus.

The oracle uses Python's standard-library Fraction arithmetic. The explicit
--probe command compares the reference vectors with the public native numeric
overloads through a separately compiled test executable.
"""

from __future__ import annotations

import argparse
from fractions import Fraction
import math
from pathlib import Path
import subprocess
import unittest


F = Fraction


def _f(value: int | str | Fraction) -> Fraction:
    if isinstance(value, Fraction):
        return value
    return Fraction(value)


def _validate_weights(weights: tuple[Fraction, ...]) -> None:
    if any(weight < 0 for weight in weights):
        raise ValueError("weights must be non-negative")


def dense_reference(
    weights: tuple[Fraction, ...], matrix: tuple[tuple[Fraction, ...], ...]
) -> Fraction | None:
    """Return exact N_eff, or None when no positive-weight basis exists."""
    n = len(weights)
    _validate_weights(weights)
    if len(matrix) != n or any(len(row) != n for row in matrix):
        raise ValueError("matrix dimensions must match weights")
    for i in range(n):
        if matrix[i][i] != 1:
            raise ValueError("redundancy diagonal must equal one")
        for j in range(n):
            if not 0 <= matrix[i][j] <= 1:
                raise ValueError("redundancy entries must be within [0,1]")
            if matrix[i][j] != matrix[j][i]:
                raise ValueError("redundancy matrix must be symmetric")
    total = sum(weights, F(0))
    if total == 0:
        return None
    denominator = sum(
        (left * entry * right
         for left, row in zip(weights, matrix)
         for entry, right in zip(row, weights)), F(0)
    )
    return total * total / denominator


def sparse_lower_reference(
    weights: tuple[Fraction, ...],
    evaluated_upper: tuple[tuple[int, int, Fraction], ...],
    pair_budget: int,
) -> Fraction | None:
    """Exact sparse N_eff^low; omitted pairs retain worst-case R^+=1."""
    n = len(weights)
    _validate_weights(weights)
    if pair_budget < 0 or len(evaluated_upper) > pair_budget:
        raise ValueError("evaluated pair set exceeds its non-negative budget")
    # Complete the small reference matrix explicitly with worst-case bounds.
    upper = [[F(1)] * n for _ in weights]
    seen: set[tuple[int, int]] = set()
    for i, j, r_high in evaluated_upper:
        if not (0 <= i < j < n):
            raise ValueError("evaluated pairs must be unique unordered indices i<j")
        if (i, j) in seen:
            raise ValueError("evaluated pair set contains a duplicate")
        seen.add((i, j))
        if not 0 <= r_high <= 1:
            raise ValueError("R+ entries must be within [0,1]")
        upper[i][j] = upper[j][i] = r_high
    return dense_reference(weights, tuple(tuple(row) for row in upper))


def support_interval(
    weights: tuple[Fraction, ...],
    lower: tuple[tuple[Fraction, ...], ...],
    upper: tuple[tuple[Fraction, ...], ...],
) -> tuple[Fraction, Fraction] | None:
    """Return (N_eff^low, N_eff^high) from elementwise pair bounds."""
    n = len(weights)
    low = dense_reference(weights, upper)
    high = dense_reference(weights, lower)
    for i in range(n):
        for j in range(i + 1, n):
            if not 0 <= lower[i][j] <= upper[i][j] <= 1:
                raise ValueError("pair interval must satisfy 0 <= R- <= R+ <= 1")
    if low is None or high is None:
        return None
    if low > high:
        raise AssertionError("support interval monotonicity violated")
    return low, high


def _matrix(rows: tuple[tuple[int | str, ...], ...]):
    return tuple(tuple(_f(value) for value in row) for row in rows)


IDENTITY_3 = _matrix(((1, 0, 0), (0, 1, 0), (0, 0, 1)))
ALL_ONES_3 = _matrix(((1, 1, 1), (1, 1, 1), (1, 1, 1)))
PARTIAL_3 = _matrix(((1, "1/2", "1/5"), ("1/2", 1, "4/5"), ("1/5", "4/5", 1)))
NON_PSD_3 = _matrix(((1, "9/10", "1/10"), ("9/10", 1, "9/10"), ("1/10", "9/10", 1)))
SYBIL_4 = _matrix(((1, 1, 1, 0), (1, 1, 1, 0), (1, 1, 1, 0), (0, 0, 0, 1)))

DENSE_VECTORS = (
    ("weighted_independent", (F(1), F(2), F(3)), IDENTITY_3, F(18, 7)),
    ("weighted_partial", (F(1), F(2), F(3)), PARTIAL_3, F(90, 67)),
    ("fully_redundant", (F(1), F(1), F(1)), ALL_ONES_3, F(1)),
    ("valid_non_psd_semantic_matrix", (F(1), F(1), F(1)), NON_PSD_3, F(45, 34)),
    ("three_colluding_plus_one_independent", (F(1),) * 4, SYBIL_4, F(8, 5)),
)

SPARSE_VECTORS = (
    ("all_pairs_unknown", (F(1),) * 3, 0, (), F(1)),
    ("one_resolved_pair_rest_unknown", (F(1),) * 3, 1,
     ((0, 1, F(0)),), F(9, 7)),
    ("budget_exhaustion_keeps_unresolved_pairs_redundant", (F(1),) * 4, 1,
     ((0, 1, F(0)),), F(8, 7)),
    ("full_pairs_match_dense_non_psd", (F(1),) * 3, 3,
     ((0, 1, F(9, 10)), (0, 2, F(1, 10)), (1, 2, F(9, 10))), F(45, 34)),
)


def _float_token(value: Fraction) -> str:
    return format(float(value), ".17g")


class NativeProbe:
    def __init__(self, path: Path):
        self.path = path

    def dense(self, weights, matrix) -> float:
        n = len(weights)
        argv = [str(self.path), "dense", str(n)]
        argv.extend(_float_token(value) for value in weights)
        argv.extend(_float_token(matrix[i][j]) for i in range(n) for j in range(n))
        return self._run(argv)

    def sparse(self, weights, budget, pairs) -> float:
        argv = [str(self.path), "sparse", str(len(weights)), str(budget), str(len(pairs))]
        argv.extend(_float_token(value) for value in weights)
        for i, j, high in pairs:
            argv.extend((str(i), str(j), _float_token(high)))
        return self._run(argv)

    @staticmethod
    def _run(argv) -> float:
        result = subprocess.run(argv, text=True, capture_output=True, check=True, timeout=5)
        return float(result.stdout.strip())


class SupportReferenceTests(unittest.TestCase):
    def test_dense_golden_vectors_are_exact(self):
        for name, weights, matrix, expected in DENSE_VECTORS:
            with self.subTest(vector=name):
                self.assertEqual(dense_reference(weights, matrix), expected)

    def test_non_psd_vector_is_semantically_valid_and_unmodified(self):
        determinant = F(1) + 2 * F(9, 10) * F(9, 10) * F(1, 10) \
            - F(9, 10) ** 2 - F(1, 10) ** 2 - F(9, 10) ** 2
        self.assertEqual(determinant, F(-117, 250))
        self.assertEqual(dense_reference((F(1),) * 3, NON_PSD_3), F(45, 34))

    def test_dense_permutation_and_positive_rescaling_preserve_support(self):
        weights = (F(1), F(2), F(3))
        order = (2, 0, 1)
        permuted_weights = tuple(weights[i] for i in order)
        permuted_matrix = tuple(tuple(PARTIAL_3[i][j] for j in order) for i in order)
        base = dense_reference(weights, PARTIAL_3)
        self.assertEqual(dense_reference(permuted_weights, permuted_matrix), base)
        self.assertEqual(dense_reference(tuple(2 * x for x in weights), PARTIAL_3), base)

    def test_zero_weight_is_neutral_and_no_positive_basis_is_not_a_metric(self):
        base = dense_reference((F(1), F(2)), _matrix(((1, "1/2"), ("1/2", 1))))
        with_zero = dense_reference((F(1), F(0), F(2)), _matrix(
            ((1, 0, "1/2"), (0, 1, 0), ("1/2", 0, 1))))
        self.assertEqual(with_zero, base)
        self.assertIsNone(dense_reference((F(0), F(0)), _matrix(((1, 0), (0, 1)))))

    def test_sparse_golden_vectors_are_exact(self):
        for name, weights, budget, pairs, expected in SPARSE_VECTORS:
            with self.subTest(vector=name):
                self.assertEqual(sparse_lower_reference(weights, pairs, budget), expected)

    def test_sparse_budget_and_unknown_bounds_are_conservative_monotone(self):
        weights = (F(1),) * 4
        only_one = sparse_lower_reference(weights, ((0, 1, F(0)),), 1)
        two_resolved = sparse_lower_reference(weights, ((0, 1, F(0)), (0, 2, F(0))), 2)
        all_unknown = sparse_lower_reference(weights, (), 0)
        self.assertEqual((all_unknown, only_one, two_resolved), (F(1), F(8, 7), F(4, 3)))
        self.assertLessEqual(all_unknown, only_one)
        self.assertLessEqual(only_one, two_resolved)

    def test_interval_support_uses_upper_redundancy_for_lower_bound(self):
        weights = (F(1),) * 3
        lower = _matrix(((1, 0, "1/5"), (0, 1, "1/2"), ("1/5", "1/2", 1)))
        upper = _matrix(((1, "1/2", 1), ("1/2", 1, 1), (1, 1, 1)))
        self.assertEqual(support_interval(weights, lower, upper), (F(9, 8), F(45, 22)))

    def test_reference_rejects_out_of_domain_weights_matrices_and_pair_sets(self):
        with self.assertRaises(ValueError):
            dense_reference((F(1), F(-1)), _matrix(((1, 0), (0, 1))))
        with self.assertRaises(ValueError):
            dense_reference((F(1), F(1)), _matrix(((1, "1/2"), (0, 1))))
        with self.assertRaises(ValueError):
            dense_reference((F(1), F(1)), _matrix(((1, 0), (0, 0))))
        with self.assertRaises(ValueError):
            sparse_lower_reference((F(1), F(1)), ((0, 1, F(0)), (0, 1, F(0))), 2)
        with self.assertRaises(ValueError):
            sparse_lower_reference((F(1), F(1)), ((1, 0, F(0)),), 1)


def compare_native(probe: NativeProbe) -> None:
    def check(name, actual, expected):
        if not math.isclose(actual, float(expected), rel_tol=2e-12, abs_tol=2e-12):
            raise AssertionError(f"{name}: native {actual}, exact reference {expected}")
        print(f"{name}: native={actual:.17g} exact={expected}")

    for name, weights, matrix, expected in DENSE_VECTORS:
        check(name, probe.dense(weights, matrix), expected)
    for name, weights, budget, pairs, expected in SPARSE_VECTORS:
        check(name, probe.sparse(weights, budget, pairs), expected)
    weights = (F(1), F(2), F(3))
    order = (2, 0, 1)
    permuted = tuple(tuple(PARTIAL_3[i][j] for j in order) for i in order)
    exact = dense_reference(weights, PARTIAL_3)
    check("permuted", probe.dense(tuple(weights[i] for i in order), permuted), exact)
    check("rescaled", probe.dense(tuple(2 * w for w in weights), PARTIAL_3), exact)
    check("zero_basis_native_sentinel", probe.dense((F(0),) * 3, IDENTITY_3), 0)
    pairs = ((0, 1, F(0)), (0, 2, F(0)))
    weights = (F(1),) * 4
    check("budget_limited_prefix", probe.sparse(weights, 1, pairs),
          sparse_lower_reference(weights, pairs[:1], 1))
    check("budget_expanded", probe.sparse(weights, 2, pairs),
          sparse_lower_reference(weights, pairs, 2))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", required=True, type=Path)
    args = parser.parse_args()
    probe = args.probe.resolve()
    if not probe.is_file():
        parser.error("--probe must be a built D13 reference executable")
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SupportReferenceTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful():
        return 1
    compare_native(NativeProbe(probe))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
