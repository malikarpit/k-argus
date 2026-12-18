# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D27/M5.
Comprehensive verification for Pass D27/M5:
- Final read-only audience console workbench candidate acceptance
- Absolute mutation barrier (POST/PUT/DELETE/PATCH rejected with 405 Method Not Allowed)
- Zero secret leakage, zero private keys, and zero actuator handles exposed to presentation
- 500-request high-frequency flood resilience with zero datapath interference
- Neutral enterprise light-mode-first visual workbench styling and accessibility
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
    from testbed.phase2.guest.d27_m5_browser_presenter_acceptance import (
        BrowserPresenterAcceptanceHarness,
        ConsoleAcceptanceReport,
    )
except ImportError:
    from d27_m5_browser_presenter_acceptance import (
        BrowserPresenterAcceptanceHarness,
        ConsoleAcceptanceReport,
    )


def test_d27_m5_console_acceptance_audit() -> None:
    """Pass D27/M5: Comprehensive read-only console acceptance audit."""
    harness = BrowserPresenterAcceptanceHarness()

    # 1. Read-only barrier
    ro_ok, ro_errs = harness.test_read_only_barrier()
    assert_true(ro_ok, f"Read-only barrier violated: {ro_errs}")
    assert_equal(len(ro_errs), 0)

    # 2. Secret leak isolation
    sec_ok, sec_errs = harness.test_secret_leak_isolation()
    assert_true(sec_ok, f"Secret leak detected: {sec_errs}")
    assert_equal(len(sec_errs), 0)

    # 3. Flood resilience
    flood_ok, elapsed = harness.test_flood_and_disconnect_resilience(500)
    assert_true(flood_ok, "Flood test failed: datapath or invariants degraded")
    assert_ge(elapsed, 0.0)

    # 4. Accessibility and 10-node matrix
    a11y_ok, a11y_errs = harness.test_accessibility_and_enterprise_ui()
    assert_true(a11y_ok, f"Accessibility / UI check failed: {a11y_errs}")

    # 5. Full audit report
    report = harness.run_full_acceptance_audit()
    assert_equal(report.to_dict()["status"], "PASS")
    assert_true(report.read_only_barrier_passed)
    assert_true(report.secret_leak_check_passed)
    assert_true(report.flood_resilience_passed)
    assert_true(report.accessibility_passed)


if __name__ == "__main__":
    test_d27_m5_console_acceptance_audit()
    print("[PASS] test_tier1_phase2_d27_m5 passed all checks.")
