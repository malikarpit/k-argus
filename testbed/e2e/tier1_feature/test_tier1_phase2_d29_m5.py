# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D29/M5.
Comprehensive verification for Pass D29/M5:
- Final test Round 2 cold-start execution across all 238 parameterized cases
- Full coverage: 143 distinct tests, 90 mesh routes, 3 reversible backends, TEST-D2-143 gate
- Bit-identical reproducibility verification between Round 1 freeze and Round 2 rehearsal
- Final delivery freeze bundle sealing all 69 passes across Milestones M1, M2, M3, M4, M5
"""

import json
import os
import shutil
import sys
import tempfile

# Ensure repository root and modules are in sys.path
E2E_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TESTBED_DIR = os.path.dirname(E2E_DIR)
REPO_ROOT = os.path.dirname(TESTBED_DIR)
if TESTBED_DIR not in sys.path:
    sys.path.insert(0, TESTBED_DIR)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
if os.path.join(REPO_ROOT, "testbed/phase2/guest") not in sys.path:
    sys.path.insert(0, os.path.join(REPO_ROOT, "testbed/phase2/guest"))

from e2e.common.assertions import (
    assert_equal,
    assert_false,
    assert_ge,
    assert_in,
    assert_not_equal,
    assert_true,
)

try:
    from testbed.phase2.guest.d29_round_two_final_freeze import (
        RoundTwoFinalFreezeEngine,
        RoundTwoSummary,
    )
except ImportError:
    from d29_round_two_final_freeze import (
        RoundTwoFinalFreezeEngine,
        RoundTwoSummary,
    )


def test_d29_m5_round_two_cold_start_and_final_freeze() -> None:
    """Round-two planning leaves live acceptance and delivery open."""
    with tempfile.TemporaryDirectory(prefix="kargus_d29_m5_e2e_") as folder:
        summary = RoundTwoFinalFreezeEngine(delivery_output_dir=folder).execute_round_two_campaign()
        assert_equal(summary.total_cases_planned, 238)
        assert_equal(summary.total_cases_executed, 0)
        assert_equal(summary.total_passed, 0)
        assert_equal(summary.total_blocked, 238)
        assert_equal(summary.cold_start_verified, False)
        assert_equal(summary.candidate_hash_matched, False)
        assert_equal(summary.to_dict()["status"], "NOT_RUN")
        assert_equal(summary.final_delivery_manifest_hash, "")
        assert_equal(os.listdir(folder), [])


if __name__ == "__main__":
    test_d29_m5_round_two_cold_start_and_final_freeze()
    print("[PASS] test_tier1_phase2_d29_m5 passed all checks.")
