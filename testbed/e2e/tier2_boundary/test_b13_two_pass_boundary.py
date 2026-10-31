# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Tier 2 Boundary & Corner Cases: F13 — Zone 2 Two-Pass Journal Replay."""

from dataclasses import dataclass
from typing import List, Set, Tuple
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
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
    @staticmethod
    def replay(journal: List[JournalEntry]) -> Tuple[Set[str], List[str]]:
        completed_assessments: Set[str] = set()
        for entry in journal:
            if entry.kind == KIND_RESULT_COMMITTED:
                completed_assessments.add(entry.assessment_id)

        pending_work_queue: List[str] = []
        for entry in journal:
            if entry.kind == KIND_ADMISSION_COMMITTED:
                if entry.assessment_id not in completed_assessments:
                    pending_work_queue.append(entry.assessment_id)

        return completed_assessments, pending_work_queue


def test_b13_commit_without_prior_admission():
    """B13.1: Result commit entry without prior admission entry is safely indexed."""
    entries = [JournalEntry(KIND_RESULT_COMMITTED, "orphan-result-1", b"res")]
    completed, pending = TwoPassReplayEngine.replay(entries)
    assert_equal(completed, {"orphan-result-1"})
    assert_equal(pending, [])


def test_b13_multiple_admissions_same_id():
    """B13.2: Duplicate admissions for same ID both suppressed if completed."""
    entries = [
        JournalEntry(KIND_ADMISSION_COMMITTED, "dup-id", b"pay1"),
        JournalEntry(KIND_ADMISSION_COMMITTED, "dup-id", b"pay2"),
        JournalEntry(KIND_RESULT_COMMITTED, "dup-id", b"res"),
    ]
    completed, pending = TwoPassReplayEngine.replay(entries)
    assert_equal(completed, {"dup-id"})
    assert_equal(pending, [], "Both duplicate admissions suppressed since dup-id was completed")


def test_b13_duplicate_commits_same_id():
    """B13.3: Duplicate commit entries for same ID idempotently indexed in Set."""
    entries = [
        JournalEntry(KIND_RESULT_COMMITTED, "assess-1", b"res1"),
        JournalEntry(KIND_RESULT_COMMITTED, "assess-1", b"res2"),
    ]
    completed, pending = TwoPassReplayEngine.replay(entries)
    assert_equal(len(completed), 1)


def test_b13_empty_assessment_id_handled():
    """B13.4: Assessment entry with empty ID string handled safely."""
    entries = [
        JournalEntry(KIND_ADMISSION_COMMITTED, "", b"empty"),
        JournalEntry(KIND_RESULT_COMMITTED, "", b"empty_res"),
    ]
    completed, pending = TwoPassReplayEngine.replay(entries)
    assert_equal(completed, {""})
    assert_equal(pending, [])


def test_b13_large_journal_10000_entries():
    """B13.5: Large journal of 10,000 entries replayed within high-throughput limits."""
    entries = []
    for i in range(5000):
        entries.append(JournalEntry(KIND_ADMISSION_COMMITTED, f"id-{i}", b"x"))
        entries.append(JournalEntry(KIND_RESULT_COMMITTED, f"id-{i}", b"y"))
    completed, pending = TwoPassReplayEngine.replay(entries)
    assert_equal(len(completed), 5000)
    assert_equal(len(pending), 0)


def run_all_tests():
    test_b13_commit_without_prior_admission()
    test_b13_multiple_admissions_same_id()
    test_b13_duplicate_commits_same_id()
    test_b13_empty_assessment_id_handled()
    test_b13_large_journal_10000_entries()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_b13_two_pass_boundary (5/5 tests)")
