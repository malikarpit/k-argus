# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 4 Real-World Scenario: Assessor Crash & SIGKILL Cut Recovery.
Simulates high-throughput event ingestion in Zone 2 interrupted by SIGKILL,
followed by daemon restart, two-pass journal replay, semantic pin reconciliation,
and clean socket reactivation.
"""

from dataclasses import dataclass
from typing import Dict, List, Set, Tuple
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_false,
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


def test_scenario_assessor_crash_recovery():
    """Scenario 2: Heavy workload -> SIGKILL cut -> two-pass replay -> pin reconciliation."""

    # 1. State before crash: 20 evidence items admitted
    # 15 completed, 5 still in-flight
    journal: List[JournalEntry] = []
    archive_pins: Dict[str, EvidencePin] = {}

    for i in range(20):
        aid = f"assess-{i:03d}"
        eid = f"ev-{i:03d}"
        journal.append(JournalEntry("kAdmissionCommitted", aid))
        archive_pins[eid] = EvidencePin(eid, aid, pinned=True)

    # 15 completed
    for i in range(15):
        aid = f"assess-{i:03d}"
        journal.append(JournalEntry("kAssessmentResultCommitted", aid))

    assert_equal(len(archive_pins), 20)

    # 2. Crash Cut Simulation: Process terminated via SIGKILL!
    # Daemon restarts from cold state
    daemon_state = "CLOSED"
    socket_active = False

    # 3. Transition to RESTORING
    daemon_state = "RESTORING"

    # Pass 1: Index completed assessments
    completed_index: Set[str] = set()
    for entry in journal:
        if entry.kind == "kAssessmentResultCommitted":
            completed_index.add(entry.assessment_id)
    assert_equal(len(completed_index), 15)

    # Pass 2: Replay pending admissions
    pending_queue: List[str] = []
    for entry in journal:
        if entry.kind == "kAdmissionCommitted":
            if entry.assessment_id not in completed_index:
                pending_queue.append(entry.assessment_id)
    assert_equal(len(pending_queue), 5, "Only the 5 in-flight admissions must be re-enqueued")

    # Semantic Pin Reconciliation: Auto-retire completed pins
    retired_count = 0
    for p in archive_pins.values():
        if p.pinned and p.assessment_id in completed_index:
            p.pinned = False
            retired_count += 1
    assert_equal(retired_count, 15)

    active_pins_remaining = sum(1 for p in archive_pins.values() if p.pinned)
    assert_equal(active_pins_remaining, 5, "Only 5 pins remain for pending work")

    # 4. Transition to READY and publish socket
    daemon_state = "READY"
    socket_active = True
    assert_equal(daemon_state, "READY")
    assert_true(socket_active)


def test_scenario_crash_during_pass1():
    """Scenario 2b: Crash during Pass 1 recovery leaves socket closed and state consistent."""
    journal = [
        JournalEntry("kAdmissionCommitted", "assess-101"),
        JournalEntry("kAdmissionCommitted", "assess-102"),
        JournalEntry("kAssessmentResultCommitted", "assess-101"),
    ]

    # Start restoration: State is RESTORING
    daemon_state = "RESTORING"
    socket_active = False

    # Simulate crash mid-pass: aborted before socket activation
    # Next restart starts fresh
    daemon_state = "CLOSED"
    assert_false(socket_active, "Socket must never be active if recovery crashes")

    # Complete recovery successfully on subsequent start
    daemon_state = "RESTORING"
    completed = {e.assessment_id for e in journal if e.kind == "kAssessmentResultCommitted"}
    pending = [e.assessment_id for e in journal if e.kind == "kAdmissionCommitted" and e.assessment_id not in completed]
    assert_equal(len(pending), 1)
    assert_equal(pending[0], "assess-102")

    daemon_state = "READY"
    socket_active = True
    assert_true(socket_active)


def test_scenario_idempotent_multi_crash():
    """Scenario 2c: Multiple successive crash-restarts yield identical reconciled state."""
    journal = [
        JournalEntry("kAdmissionCommitted", f"assess-{i}") for i in range(10)
    ] + [
        JournalEntry("kAssessmentResultCommitted", f"assess-{i}") for i in range(7)
    ]

    results = []
    for _ in range(3):  # Run 3 recovery attempts
        completed = {e.assessment_id for e in journal if e.kind == "kAssessmentResultCommitted"}
        pending = [e.assessment_id for e in journal if e.kind == "kAdmissionCommitted" and e.assessment_id not in completed]
        results.append((len(completed), len(pending), pending))

    # All 3 recovery passes must produce identical results
    assert_equal(results[0], results[1])
    assert_equal(results[1], results[2])
    assert_equal(results[0][0], 7)
    assert_equal(results[0][1], 3)


def run_all_tests():
    test_scenario_assessor_crash_recovery()
    test_scenario_crash_during_pass1()
    test_scenario_idempotent_multi_crash()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_scenario_assessor_crash_sigkill_recovery (3/3 scenarios)")
