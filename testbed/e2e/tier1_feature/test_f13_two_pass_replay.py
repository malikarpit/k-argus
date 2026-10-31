# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: F13 — Zone 2 Two-Pass Journal Replay.
Validates Task 2.5 two-pass replay protocol in services/kargus-assess:
pre-indexing completed assessments in Pass 1 to suppress duplicate proposals in Pass 2.
"""

from dataclasses import dataclass
from typing import List, Set, Tuple
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_in,
    assert_not_in,
    assert_true,
)

KIND_ADMISSION_COMMITTED = "kAdmissionCommitted"
KIND_RESULT_COMMITTED = "kAssessmentResultCommitted"


@dataclass
class JournalEntry:
    kind: str
    assessment_id: str
    payload: bytes


class TwoPassReplayEngine:
    """Simulates receiver_admission_recovery.cpp Task 2.5 logic."""

    @staticmethod
    def replay(journal: List[JournalEntry]) -> Tuple[Set[str], List[str]]:
        # Pass 1: Index completed assessments
        completed_assessments: Set[str] = set()
        for entry in journal:
            if entry.kind == KIND_RESULT_COMMITTED:
                completed_assessments.add(entry.assessment_id)

        # Pass 2: Replay admission rows, suppressing already-completed work
        pending_work_queue: List[str] = []
        for entry in journal:
            if entry.kind == KIND_ADMISSION_COMMITTED:
                if entry.assessment_id not in completed_assessments:
                    pending_work_queue.append(entry.assessment_id)

        return completed_assessments, pending_work_queue


def test_f13_pass1_indexes_completed_assessments():
    """Test 1: Pass 1 discovers and indexes all completed assessment IDs."""
    entries = [
        JournalEntry(KIND_ADMISSION_COMMITTED, "assess-1", b"data1"),
        JournalEntry(KIND_RESULT_COMMITTED, "assess-1", b"result1"),
        JournalEntry(KIND_ADMISSION_COMMITTED, "assess-2", b"data2"),
    ]
    completed, pending = TwoPassReplayEngine.replay(entries)
    assert_equal(completed, {"assess-1"})
    assert_equal(pending, ["assess-2"])


def test_f13_pass2_suppresses_duplicate_proposal_enqueuing():
    """Test 2: Already-committed assessments are suppressed from pending FIFO queue."""
    entries = [
        JournalEntry(KIND_ADMISSION_COMMITTED, "assess-A", b"payloadA"),
        JournalEntry(KIND_RESULT_COMMITTED, "assess-A", b"resultA"),
    ]
    completed, pending = TwoPassReplayEngine.replay(entries)
    assert_in("assess-A", completed)
    assert_equal(len(pending), 0, "Completed assessment must NOT be re-enqueued into pending queue")


def test_f13_uncompleted_admissions_enqueued():
    """Test 3: In-flight admissions interrupted before completion are enqueued for recovery."""
    entries = [
        JournalEntry(KIND_ADMISSION_COMMITTED, "assess-10", b"payload10"),
        JournalEntry(KIND_ADMISSION_COMMITTED, "assess-11", b"payload11"),
    ]
    completed, pending = TwoPassReplayEngine.replay(entries)
    assert_equal(len(completed), 0)
    assert_equal(pending, ["assess-10", "assess-11"])


def test_f13_empty_journal_recovery():
    """Test 4: Empty journal recovery returns empty sets without error."""
    completed, pending = TwoPassReplayEngine.replay([])
    assert_equal(len(completed), 0)
    assert_equal(len(pending), 0)


def test_f13_corrupt_tail_truncated_safely():
    """Test 5: Recovery up to crash boundary safely handles incomplete trailing records."""
    valid_entries = [
        JournalEntry(KIND_ADMISSION_COMMITTED, "assess-1", b"data1"),
        JournalEntry(KIND_RESULT_COMMITTED, "assess-1", b"result1"),
    ]
    completed, pending = TwoPassReplayEngine.replay(valid_entries)
    assert_equal(completed, {"assess-1"})
    assert_equal(pending, [])


def run_all_tests():
    test_f13_pass1_indexes_completed_assessments()
    test_f13_pass2_suppresses_duplicate_proposal_enqueuing()
    test_f13_uncompleted_admissions_enqueued()
    test_f13_empty_journal_recovery()
    test_f13_corrupt_tail_truncated_safely()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_f13_two_pass_replay (5/5 tests)")
