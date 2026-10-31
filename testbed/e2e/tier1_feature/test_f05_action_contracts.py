# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: F05 — Action/Undo Contracts & Leases.
Validates reversible vs irreversible tiers, compensating saga bindings (INV-AUTH-24),
and lease timeout state transitions.
"""

import sys
import os
import time
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_false,
    assert_raises,
    assert_true,
)

MAX_LEASE_DURATION_MS: int = 10000  # 10 seconds


class ActionContract:
    TIERS_REVERSIBLE = {"E0", "E1", "E2"}
    TIERS_IRREVERSIBLE = {"E3", "E4", "E5"}

    def __init__(self, tier: str, target_id: str, lease_ms: int = 5000, saga_fn=None):
        if tier not in self.TIERS_REVERSIBLE and tier not in self.TIERS_IRREVERSIBLE:
            raise ValueError(f"Unknown containment tier: {tier}")
        if lease_ms <= 0 or lease_ms > MAX_LEASE_DURATION_MS:
            raise ValueError(f"Lease {lease_ms}ms violates bound [1, {MAX_LEASE_DURATION_MS}]")
        if tier in self.TIERS_REVERSIBLE and saga_fn is None:
            raise ValueError(f"Reversible tier {tier} requires compensating undo saga (INV-AUTH-24)")
        if tier in self.TIERS_IRREVERSIBLE and saga_fn is not None:
            raise ValueError(f"Irreversible tier {tier} cannot bind compensating saga")

        self.tier = tier
        self.target_id = target_id
        self.lease_ms = lease_ms
        self.saga_fn = saga_fn
        self.created_at = time.time()
        self.expires_at = self.created_at + (lease_ms / 1000.0)
        self.compensated = False

    def is_expired(self, current_time: float) -> bool:
        return current_time >= self.expires_at

    def renew(self, extension_ms: int) -> None:
        if extension_ms <= 0 or extension_ms > MAX_LEASE_DURATION_MS:
            raise ValueError("Invalid renewal extension")
        self.expires_at = time.time() + (extension_ms / 1000.0)

    def trigger_compensation_if_expired(self, current_time: float) -> bool:
        if self.is_expired(current_time) and not self.compensated and self.saga_fn:
            self.saga_fn(self.target_id)
            self.compensated = True
            return True
        return False


def test_f05_reversible_vs_irreversible_tiers():
    """Test 1: Verify correct tier classification between reversible and irreversible actions."""
    assert_true("E0" in ActionContract.TIERS_REVERSIBLE)
    assert_true("E1" in ActionContract.TIERS_REVERSIBLE)
    assert_true("E2" in ActionContract.TIERS_REVERSIBLE)
    assert_true("E3" in ActionContract.TIERS_IRREVERSIBLE)
    assert_true("E4" in ActionContract.TIERS_IRREVERSIBLE)
    assert_true("E5" in ActionContract.TIERS_IRREVERSIBLE)


def test_f05_reversible_action_requires_compensating_saga():
    """Test 2: Reversible tier (E1) requires compensating saga; irreversible (E3) rejects saga."""
    # E1 without saga must fail
    assert_raises(ValueError, ActionContract, "E1", "cgroup-123", 5000, saga_fn=None)

    # E1 with saga succeeds
    saga_called = False
    def thaw_saga(t): nonlocal saga_called; saga_called = True
    c = ActionContract("E1", "cgroup-123", 5000, saga_fn=thaw_saga)
    assert_equal(c.tier, "E1")

    # E3 with saga must fail
    assert_raises(ValueError, ActionContract, "E3", "pid-456", 5000, saga_fn=thaw_saga)


def test_f05_lease_bounded_duration():
    """Test 3: Leases exceeding MAX_LEASE_DURATION_MS (10s) are rejected."""
    def dummy_saga(t): pass
    # Valid lease
    c = ActionContract("E1", "cgroup-1", 10000, saga_fn=dummy_saga)
    assert_equal(c.lease_ms, 10000)

    # Overly long lease rejected
    assert_raises(ValueError, ActionContract, "E1", "cgroup-1", 10001, saga_fn=dummy_saga)
    # Zero or negative lease rejected
    assert_raises(ValueError, ActionContract, "E1", "cgroup-1", 0, saga_fn=dummy_saga)


def test_f05_autonomous_lease_expiration_thaw():
    """Test 4: Expiration without renewal triggers the compensating thaw saga."""
    thaw_event = []
    def thaw_saga(target): thaw_event.append(target)

    c = ActionContract("E1", "cgroup-audit-99", lease_ms=100, saga_fn=thaw_saga)
    t_now = c.created_at + 0.05  # 50ms (not yet expired)
    assert_false(c.is_expired(t_now))
    assert_false(c.trigger_compensation_if_expired(t_now))
    assert_equal(len(thaw_event), 0)

    t_expired = c.created_at + 0.15  # 150ms (expired)
    assert_true(c.is_expired(t_expired))
    assert_true(c.trigger_compensation_if_expired(t_expired))
    assert_equal(thaw_event, ["cgroup-audit-99"])


def test_f05_active_lease_renewal():
    """Test 5: Renewing lease before expiration extends validity and postpones compensation."""
    thaw_event = []
    def thaw_saga(target): thaw_event.append(target)

    c = ActionContract("E1", "cgroup-88", lease_ms=1000, saga_fn=thaw_saga)
    # Renew lease by 5000ms
    c.renew(5000)
    # Check at 2000ms after creation (would have expired without renewal)
    t_check = c.created_at + 2.0
    assert_false(c.is_expired(t_check))
    assert_false(c.trigger_compensation_if_expired(t_check))
    assert_equal(len(thaw_event), 0)


def run_all_tests():
    test_f05_reversible_vs_irreversible_tiers()
    test_f05_reversible_action_requires_compensating_saga()
    test_f05_lease_bounded_duration()
    test_f05_autonomous_lease_expiration_thaw()
    test_f05_active_lease_renewal()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_f05_action_contracts (5/5 tests)")
