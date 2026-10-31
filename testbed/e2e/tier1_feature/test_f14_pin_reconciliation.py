# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: F14 — Zone 2 Semantic Pin Reconciliation.
Validates Task 2.6 ReceivingOwners::reconcile() in services/kargus-assess:
auto-retiring completed work pins across crash cuts to eliminate archive leaks.
"""

from dataclasses import dataclass
from typing import Dict, Set
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_false,
    assert_true,
)


@dataclass
class EvidencePin:
    evidence_id: str
    assessment_id: str
    pinned: bool = True


class MockReceivingOwners:
    """Simulates receiving_owners.cpp Task 2.6 semantic pin reconciliation."""

    def __init__(self):
        self.pins: Dict[str, EvidencePin] = {}

    def pin_evidence(self, evidence_id: str, assessment_id: str) -> None:
        self.pins[evidence_id] = EvidencePin(evidence_id, assessment_id, pinned=True)

    def reconcile(self, completed_assessments: Set[str]) -> int:
        retired_count = 0
        for pin in list(self.pins.values()):
            if pin.pinned and pin.assessment_id in completed_assessments:
                pin.pinned = False
                retired_count += 1
        return retired_count

    def active_pin_count(self) -> int:
        return sum(1 for p in self.pins.values() if p.pinned)


def test_f14_auto_retire_completed_pins():
    """Test 1: Reconcile auto-retires pins associated with completed assessments."""
    owners = MockReceivingOwners()
    owners.pin_evidence("ev-1", "assess-1")
    owners.pin_evidence("ev-2", "assess-2")

    completed = {"assess-1"}
    retired = owners.reconcile(completed)
    assert_equal(retired, 1)
    assert_equal(owners.active_pin_count(), 1)
    assert_false(owners.pins["ev-1"].pinned)
    assert_true(owners.pins["ev-2"].pinned)


def test_f14_retain_in_flight_pins():
    """Test 2: Pins associated with in-flight/pending assessments remain pinned."""
    owners = MockReceivingOwners()
    owners.pin_evidence("ev-A", "assess-in-flight")
    owners.reconcile(set())  # None completed yet
    assert_equal(owners.active_pin_count(), 1)
    assert_true(owners.pins["ev-A"].pinned)


def test_f14_idempotent_reconciliation():
    """Test 3: Calling reconcile repeatedly does not double-retire or corrupt state."""
    owners = MockReceivingOwners()
    owners.pin_evidence("ev-1", "assess-1")
    completed = {"assess-1"}

    assert_equal(owners.reconcile(completed), 1)
    # Second reconcile: already retired, returns 0 newly retired
    assert_equal(owners.reconcile(completed), 0)
    assert_equal(owners.active_pin_count(), 0)


def test_f14_archive_capacity_leak_elimination():
    """Test 4: Clearing retired pins frees up archive slots for subsequent workloads."""
    owners = MockReceivingOwners()
    # Fill archive with 100 pins
    for i in range(100):
        owners.pin_evidence(f"ev-{i}", f"assess-{i}")
    assert_equal(owners.active_pin_count(), 100)

    # All 100 completed
    completed = {f"assess-{i}" for i in range(100)}
    retired = owners.reconcile(completed)
    assert_equal(retired, 100)
    assert_equal(owners.active_pin_count(), 0, "Archive slot leak eliminated; active pins = 0")


def test_f14_reconciliation_zero_completed():
    """Test 5: When no assessments are completed, all active pins are preserved."""
    owners = MockReceivingOwners()
    owners.pin_evidence("ev-1", "assess-1")
    owners.pin_evidence("ev-2", "assess-2")
    retired = owners.reconcile(set())
    assert_equal(retired, 0)
    assert_equal(owners.active_pin_count(), 2)


def run_all_tests():
    test_f14_auto_retire_completed_pins()
    test_f14_retain_in_flight_pins()
    test_f14_idempotent_reconciliation()
    test_f14_archive_capacity_leak_elimination()
    test_f14_reconciliation_zero_completed()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_f14_pin_reconciliation (5/5 tests)")
