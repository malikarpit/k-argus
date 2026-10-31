# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Common assertion and validation primitives for K-ARGUS E2E test suites.
"""

from typing import Any, Callable, Type


class E2EAssertionError(AssertionError):
    """Custom assertion error preserving failure diagnostics."""
    pass


def assert_true(condition: bool, msg: str = "Expected condition to be True") -> None:
    if not condition:
        raise E2EAssertionError(f"[FAIL] {msg}")


def assert_false(condition: bool, msg: str = "Expected condition to be False") -> None:
    if condition:
        raise E2EAssertionError(f"[FAIL] {msg}")


def assert_equal(actual: Any, expected: Any, msg: str = "") -> None:
    if actual != expected:
        detail = f"\n  Expected: {expected!r}\n  Actual:   {actual!r}"
        raise E2EAssertionError(f"[FAIL] {msg}{detail}")


def assert_not_equal(actual: Any, not_expected: Any, msg: str = "") -> None:
    if actual == not_expected:
        detail = f"\n  Value was equal to unexpected: {not_expected!r}"
        raise E2EAssertionError(f"[FAIL] {msg}{detail}")


def assert_in(item: Any, container: Any, msg: str = "") -> None:
    if item not in container:
        raise E2EAssertionError(f"[FAIL] {msg}\n  Item {item!r} not found in container")


def assert_not_in(item: Any, container: Any, msg: str = "") -> None:
    if item in container:
        raise E2EAssertionError(f"[FAIL] {msg}\n  Item {item!r} unexpectedly found in container")


def assert_raises(expected_exception: Type[BaseException], func: Callable, *args: Any, **kwargs: Any) -> BaseException:
    try:
        func(*args, **kwargs)
    except expected_exception as e:
        return e
    except BaseException as e:
        raise E2EAssertionError(
            f"[FAIL] Expected {expected_exception.__name__}, but caught {type(e).__name__}: {e}"
        )
    raise E2EAssertionError(f"[FAIL] Expected {expected_exception.__name__}, but no exception was raised")


def assert_almost_equal(actual: float, expected: float, delta: float = 1e-6, msg: str = "") -> None:
    diff = abs(actual - expected)
    if diff > delta:
        raise E2EAssertionError(
            f"[FAIL] {msg}\n  Actual:   {actual}\n  Expected: {expected}\n  Diff:     {diff} > {delta}"
        )


def assert_le(actual: Any, bound: Any, msg: str = "") -> None:
    if actual > bound:
        raise E2EAssertionError(f"[FAIL] {msg}\n  Actual: {actual!r} > Upper bound: {bound!r}")


def assert_ge(actual: Any, bound: Any, msg: str = "") -> None:
    if actual < bound:
        raise E2EAssertionError(f"[FAIL] {msg}\n  Actual: {actual!r} < Lower bound: {bound!r}")
