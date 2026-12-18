# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D25/M1.
Comprehensive opaque-box verification for Pass D25/M1:
- Local end-to-end incident execution chain (Observation -> Thaw)
- Negative refusal assertions (7 distinct controls)
- Independent oracle progress verification
"""

import os
import sys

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
    assert_not_in,
    assert_true,
)

from testbed.phase2.guest.d25_oracle_registry import (
    LocalIncidentExecutionHarness,
)


def test_d25_genuine_incident_chain_execution() -> None:
    """Pass D25/M1: Genuine incident chain completes all stages with verified oracle transitions."""
    harness = LocalIncidentExecutionHarness()
    result = harness.execute_genuine_incident_loop()

    assert_true(result.is_admitted_incident)
    assert_equal(result.admission_verdict, "ADMITTED")
    assert_equal(result.actuation_status, "OBSERVED_VERIFIED")
    assert_equal(result.recovery_status, "OBSERVED_VERIFIED")
    assert_equal(result.oracle_progress_initial, 100)
    assert_equal(result.oracle_progress_frozen, 100)
    assert_ge(result.oracle_progress_final, 101)
    assert_in("consequence_certificate", result.sealed_digests)
    assert_in("capability_signature", result.sealed_digests)


def test_d25_negative_refusal_controls() -> None:
    """Pass D25/M1: All 7 negative assertions refuse action with zero actuator mutation."""
    harness = LocalIncidentExecutionHarness()
    refusals = harness.execute_negative_refusal_controls()

    assert_equal(len(refusals), 7)
    for ref in refusals:
        assert_true(ref["passed"])
