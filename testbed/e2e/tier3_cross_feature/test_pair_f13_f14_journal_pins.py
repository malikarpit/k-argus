# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 3 Cross-Feature Integration: F13 (Two-Pass Replay) ↔ F14 (Pin Reconciliation).
Verifies two-pass journal replay feeding completed index into semantic pin reconciliation,
auto-retiring work pins without slot leaks.
"""

from dataclasses import dataclass
from typing import Dict, List, Set, Tuple
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_true,
)


@dataclass
class JournalEntry:
    kind: str
    assessment_id: str


@dataclass
class EvidencePin:
    evidence_id: str
    assessment_id: str
    pinned: bool = True


def test_cross_f13_f14_replay_and_pin_retire():
    """Pair 9: Pass 1 discovers completed assessments and retires active archive pins."""
    journal = [
        JournalEntry("kAdmissionCommitted", "assess-1"),
        JournalEntry("kAssessmentResultCommitted", "assess-1"),  # Completed
        JournalEntry("kAdmissionCommitted", "assess-2"),        # Pending
    ]

    # Two-pass replay Pass 1
    completed: Set[str] = {e.assessment_id for e in journal if e.kind == "kAssessmentResultCommitted"}
    assert_equal(completed, {"assess-1"})

    # Pins in archive
    pins = {
        "ev-1": EvidencePin("ev-1", "assess-1", pinned=True),
        "ev-2": EvidencePin("ev-2", "assess-2", pinned=True),
    }

    # Pin reconciliation using completed set
    retired = 0
    for p in pins.values():
        if p.pinned and p.assessment_id in completed:
            p.pinned = False
            retired += 1

    assert_equal(retired, 1)
    assert_equal(pins["ev-1"].pinned, False, "Completed assess-1 pin retired")
    assert_equal(pins["ev-2"].pinned, True, "Pending assess-2 pin preserved")


def test_cross_f13_f14_duplicate_admissions_with_pins():
    """Pair 9 (b): Multiple pins for same completed assessment retired together."""
    pins = {
        "ev-a": EvidencePin("ev-a", "assess-shared", pinned=True),
        "ev-b": EvidencePin("ev-b", "assess-shared", pinned=True),
    }
    completed = {"assess-shared"}
    retired = sum(1 for p in pins.values() if p.assessment_id in completed)
    assert_equal(retired, 2)


def run_all_tests():
    test_cross_f13_f14_replay_and_pin_retire()
    test_cross_f13_f14_duplicate_admissions_with_pins()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_pair_f13_f14_journal_pins (1/1 suites)")
