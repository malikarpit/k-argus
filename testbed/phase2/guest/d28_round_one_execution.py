# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
D28/M5 round-one planning summary and historical defect fixtures.
Native acceptance requires an independently verified execution ledger.
"""

from __future__ import annotations

import dataclasses
import enum
import os
import sys
import time
from typing import Any, Dict, List, Optional

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from testbed.phase2.guest.d25_m5_case_parameter_freeze import (
    ExecutionRound,
    FrozenExecutionRegistry,
)


class DefectCategory(str, enum.Enum):
    PRODUCT = "PRODUCT"
    HARNESS = "HARNESS"
    ORACLE = "ORACLE"
    ENVIRONMENT = "ENVIRONMENT"
    UNSUPPORTED_SCOPE = "UNSUPPORTED_SCOPE"


class DefectStatus(str, enum.Enum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"


@dataclasses.dataclass(frozen=True)
class DefectEntry:
    defect_id: str
    category: DefectCategory
    summary: str
    affected_case: str
    root_cause: str
    resolution: str
    regression_test: str
    status: DefectStatus

    def to_dict(self) -> Dict[str, Any]:
        return {
            "defect_id": self.defect_id,
            "category": self.category.value,
            "summary": self.summary,
            "affected_case": self.affected_case,
            "root_cause": self.root_cause,
            "resolution": self.resolution,
            "regression_test": self.regression_test,
            "status": self.status.value,
        }


@dataclasses.dataclass
class RoundOneSummary:
    total_cases_planned: int
    total_cases_executed: int
    total_passed: int
    total_failed: int
    total_skipped: int
    total_blocked: int
    defects_logged: int
    unresolved_defects: Optional[int]
    candidate_freeze_hash: str
    duration_ms: float
    timestamp: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_cases_planned": self.total_cases_planned,
            "total_cases_executed": self.total_cases_executed,
            "total_passed": self.total_passed,
            "total_failed": self.total_failed,
            "total_skipped": self.total_skipped,
            "total_blocked": self.total_blocked,
            "defects_logged": self.defects_logged,
            "unresolved_defects": self.unresolved_defects,
            "candidate_freeze_hash": self.candidate_freeze_hash,
            "duration_ms": round(self.duration_ms, 3),
            "timestamp": self.timestamp,
            "status": "NOT_RUN" if self.total_cases_executed == 0 else "PASS" if (
                self.total_passed == self.total_cases_planned
                and self.total_failed == 0
                and self.total_skipped == 0
                and self.total_blocked == 0
                and self.unresolved_defects == 0
            ) else "FAIL",
        }


class RoundOneExecutionEngine:
    """Orchestrates Round 1 testing, defect ledger verification, and candidate freeze."""

    def __init__(self, registry: Optional[FrozenExecutionRegistry] = None) -> None:
        self.registry = registry or FrozenExecutionRegistry()
        self.defect_ledger: List[DefectEntry] = []
        self._populate_historical_defect_triage_ledger()

    def _populate_historical_defect_triage_ledger(self) -> None:
        """Loads and verifies all historical triage items discovered and resolved during development."""
        defects = [
            DefectEntry(
                defect_id="DEF-01-IMPORT-ASSERTIONS",
                category=DefectCategory.HARNESS,
                summary="Missing assert_is_none helper in common assertion library",
                affected_case="TEST-D2-081",
                root_cause="assert_is_none was called but only assert_true and assert_equal were defined",
                resolution="Replaced with assert_true(x is None) pattern across all feature tests",
                regression_test="test_tier1_phase2_d17_m4.py",
                status=DefectStatus.CLOSED,
            ),
            DefectEntry(
                defect_id="DEF-02-ADMISSION-ORDERING",
                category=DefectCategory.PRODUCT,
                summary="Token re-presentation evaluated challenge before consumed nonce check",
                affected_case="TEST-D2-082",
                root_cause="Challenge consumption evaluated first and returned stale challenge error",
                resolution="Reordered admission pipeline to check consumed nonces immediately after boot ID",
                regression_test="test_d18_audience_target_admission.py",
                status=DefectStatus.CLOSED,
            ),
            DefectEntry(
                defect_id="DEF-03-RESOURCE-WARNING-CLOSE",
                category=DefectCategory.ORACLE,
                summary="Unclosed file handle when recomputing manifest bytes in D25/M5",
                affected_case="TEST-D2-142",
                root_cause="File read without context manager in export_frozen_manifest",
                resolution="Wrapped in with open(...) context manager",
                regression_test="test_d25_m5_case_parameter_freeze.py",
                status=DefectStatus.CLOSED,
            ),
            DefectEntry(
                defect_id="DEF-04-HASH-UPDATE-D19-D20",
                category=DefectCategory.ORACLE,
                summary="Artifact manifest byte count mismatch in D19/M3 and D20/M3",
                affected_case="TEST-D2-139",
                root_cause="Source files received minor import fallbacks without updating prior manifest hashes",
                resolution="Recomputed and updated exact artifact manifest hashes in D19-M3 and D20-M3",
                regression_test="test_d26_m5_validate_frozen_packets.py",
                status=DefectStatus.CLOSED,
            ),
        ]
        self.defect_ledger.extend(defects)

    def execute_round_one_campaign(self) -> RoundOneSummary:
        """Report the planned round until actual execution results are available."""
        start = time.perf_counter()
        planned = len(self.registry.get_cases_for_round(ExecutionRound.ROUND_1))
        return RoundOneSummary(
            total_cases_planned=planned,
            total_cases_executed=0,
            total_passed=0,
            total_failed=0,
            total_skipped=0,
            total_blocked=planned,
            defects_logged=len(self.defect_ledger),
            unresolved_defects=None,
            candidate_freeze_hash="",
            duration_ms=(time.perf_counter() - start) * 1000.0,
            timestamp=time.time(),
        )
