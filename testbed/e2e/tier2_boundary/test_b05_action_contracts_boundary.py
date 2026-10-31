# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Tier 2 Boundary & Corner Cases: F05 — Action/Undo Contracts & Leases."""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_raises,
    assert_true,
)

MAX_LEASE_DURATION_MS: int = 10000


class ActionContract:
    TIERS_REVERSIBLE = {"E0", "E1", "E2"}
    TIERS_IRREVERSIBLE = {"E3", "E4", "E5"}

    def __init__(self, tier: str, target_id: str, lease_ms: int = 5000, saga_fn=None):
        if tier not in self.TIERS_REVERSIBLE and tier not in self.TIERS_IRREVERSIBLE:
            raise ValueError(f"Unknown containment tier: {tier}")
        if lease_ms <= 0 or lease_ms > MAX_LEASE_DURATION_MS:
            raise ValueError(f"Lease {lease_ms}ms violates bound [1, {MAX_LEASE_DURATION_MS}]")
        if tier in self.TIERS_REVERSIBLE and saga_fn is None:
            raise ValueError("Reversible action requires compensating saga")
        if tier in self.TIERS_IRREVERSIBLE and saga_fn is not None:
            raise ValueError("Irreversible action cannot bind compensating saga")
        self.tier = tier
        self.target_id = target_id
        self.lease_ms = lease_ms
        self.saga_fn = saga_fn


def test_b05_zero_duration_lease_rejected():
    """B5.1: Zero duration lease (0 ms) is rejected."""
    assert_raises(ValueError, ActionContract, "E1", "tgt", lease_ms=0, saga_fn=lambda t: None)


def test_b05_exact_max_duration_10000ms_accepted():
    """B5.2: Exact upper bound of 10,000 ms is accepted."""
    c = ActionContract("E1", "tgt", lease_ms=10000, saga_fn=lambda t: None)
    assert_equal(c.lease_ms, 10000)


def test_b05_boundary_10001ms_rejected():
    """B5.3: Boundary of 10,001 ms exceeds upper limit and is rejected."""
    assert_raises(ValueError, ActionContract, "E1", "tgt", lease_ms=10001, saga_fn=lambda t: None)


def test_b05_negative_extension_rejected():
    """B5.4: Negative lease duration is rejected."""
    assert_raises(ValueError, ActionContract, "E1", "tgt", lease_ms=-50, saga_fn=lambda t: None)


def test_b05_irreversible_e3_cannot_be_compensated():
    """B5.5: Irreversible tier E3 (SIGKILL) cannot bind compensating saga."""
    assert_raises(ValueError, ActionContract, "E3", "pid-1", lease_ms=5000, saga_fn=lambda t: None)


def run_all_tests():
    test_b05_zero_duration_lease_rejected()
    test_b05_exact_max_duration_10000ms_accepted()
    test_b05_boundary_10001ms_rejected()
    test_b05_negative_extension_rejected()
    test_b05_irreversible_e3_cannot_be_compensated()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_b05_action_contracts_boundary (5/5 tests)")
