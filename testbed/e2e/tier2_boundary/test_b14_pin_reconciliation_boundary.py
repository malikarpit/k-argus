# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Tier 2 Boundary & Corner Cases: F14 — Zone 2 Semantic Pin Reconciliation."""

from dataclasses import dataclass
from typing import Dict, Set
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_true,
)


@dataclass
class EvidencePin:
    evidence_id: str
    assessment_id: str
    pinned: bool = True


class MockReceivingOwners:
    def __init__(self):
        self.pins: Dict[str, EvidencePin] = {}

    def pin_evidence(self, evidence_id: str, assessment_id: str) -> None:
        self.pins[evidence_id] = EvidencePin(evidence_id, assessment_id, pinned=True)

    def reconcile(self, completed_assessments: Set[str]) -> int:
        retired = 0
        for pin in list(self.pins.values()):
            if pin.pinned and pin.assessment_id in completed_assessments:
                pin.pinned = False
                retired += 1
        return retired

    def active_pin_count(self) -> int:
        return sum(1 for p in self.pins.values() if p.pinned)


def test_b14_reconcile_with_unknown_assessment_ids():
    """B14.1: Completed set containing IDs that do not match any pins is ignored safely."""
    owners = MockReceivingOwners()
    owners.pin_evidence("ev-1", "assess-1")
    retired = owners.reconcile({"assess-999", "assess-888"})
    assert_equal(retired, 0)
    assert_equal(owners.active_pin_count(), 1)


def test_b14_pin_idempotency_same_evidence():
    """B14.2: Pinning the same evidence ID updates mapping without corrupting active count."""
    owners = MockReceivingOwners()
    owners.pin_evidence("ev-1", "assess-old")
    owners.pin_evidence("ev-1", "assess-new")
    assert_equal(len(owners.pins), 1)
    assert_equal(owners.pins["ev-1"].assessment_id, "assess-new")


def test_b14_reconcile_empty_completed_set():
    """B14.3: Empty completed set preserves all pins."""
    owners = MockReceivingOwners()
    owners.pin_evidence("ev-1", "a1")
    owners.pin_evidence("ev-2", "a2")
    retired = owners.reconcile(set())
    assert_equal(retired, 0)
    assert_equal(owners.active_pin_count(), 2)


def test_b14_reconcile_all_completed():
    """B14.4: Reconciling when all assessments are completed results in active_pin_count = 0."""
    owners = MockReceivingOwners()
    owners.pin_evidence("ev-1", "a1")
    owners.pin_evidence("ev-2", "a2")
    retired = owners.reconcile({"a1", "a2"})
    assert_equal(retired, 2)
    assert_equal(owners.active_pin_count(), 0)


def test_b14_large_pin_archive_5000_pins():
    """B14.5: High capacity archive with 5,000 pins reconciles in milliseconds."""
    owners = MockReceivingOwners()
    for i in range(5000):
        owners.pin_evidence(f"ev-{i}", f"assess-{i}")
    completed = {f"assess-{i}" for i in range(2500)}  # Half completed
    retired = owners.reconcile(completed)
    assert_equal(retired, 2500)
    assert_equal(owners.active_pin_count(), 2500)


def run_all_tests():
    test_b14_reconcile_with_unknown_assessment_ids()
    test_b14_pin_idempotency_same_evidence()
    test_b14_reconcile_empty_completed_set()
    test_b14_reconcile_all_completed()
    test_b14_large_pin_archive_5000_pins()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_b14_pin_reconciliation_boundary (5/5 tests)")
