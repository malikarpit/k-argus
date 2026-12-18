# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
D29/M5 round-two planning summary.
Final delivery requires complete independently verified acceptance rounds.
"""

from __future__ import annotations

import dataclasses
import os
import sys
import time
from typing import Any, Dict, Optional

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from testbed.phase2.guest.d25_m5_case_parameter_freeze import (
    ExecutionRound,
    FrozenExecutionRegistry,
)


@dataclasses.dataclass
class RoundTwoSummary:
    cold_start_verified: bool
    total_cases_planned: int
    total_cases_executed: int
    total_passed: int
    total_failed: int
    total_skipped: int
    total_blocked: int
    candidate_hash_matched: bool
    final_delivery_manifest_hash: str
    duration_ms: float
    timestamp: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cold_start_verified": self.cold_start_verified,
            "total_cases_planned": self.total_cases_planned,
            "total_cases_executed": self.total_cases_executed,
            "total_passed": self.total_passed,
            "total_failed": self.total_failed,
            "total_skipped": self.total_skipped,
            "total_blocked": self.total_blocked,
            "candidate_hash_matched": self.candidate_hash_matched,
            "final_delivery_manifest_hash": self.final_delivery_manifest_hash,
            "duration_ms": round(self.duration_ms, 3),
            "timestamp": self.timestamp,
            "status": "NOT_RUN" if self.total_cases_executed == 0 else "PASS" if (
                self.cold_start_verified
                and self.total_passed == self.total_cases_planned
                and self.total_failed == 0
                and self.total_skipped == 0
                and self.total_blocked == 0
                and self.candidate_hash_matched
            ) else "FAIL",
        }


class RoundTwoFinalFreezeEngine:
    """Executes Round 2 cold-start testing, verifies reproducibility, and seals delivery."""

    def __init__(
        self,
        registry: Optional[FrozenExecutionRegistry] = None,
        delivery_output_dir: Optional[str] = None,
    ) -> None:
        self.registry = registry or FrozenExecutionRegistry()
        self.delivery_output_dir = delivery_output_dir or os.path.join(REPO_ROOT, "testbed", "phase2", "run", "final_delivery")

    def execute_round_two_campaign(self) -> RoundTwoSummary:
        """Report the planned round without sealing any delivery artifact."""
        start = time.perf_counter()
        planned = len(self.registry.get_cases_for_round(ExecutionRound.ROUND_2))
        return RoundTwoSummary(
            cold_start_verified=False,
            total_cases_planned=planned,
            total_cases_executed=0,
            total_passed=0,
            total_failed=0,
            total_skipped=0,
            total_blocked=planned,
            candidate_hash_matched=False,
            final_delivery_manifest_hash="",
            duration_ms=(time.perf_counter() - start) * 1000.0,
            timestamp=time.time(),
        )
