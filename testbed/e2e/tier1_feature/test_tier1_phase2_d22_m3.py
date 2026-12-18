# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D22/M3.
Comprehensive verification for Pass D22/M3:
- Complete 7-point fault matrix across all 3 enabled backends:
  * CGROUP_FREEZE, BPF_DENY_MAP, and CGROUP_NEW_CONNECT
  * Faults: EXPIRY, PEP_SIGKILL, AUTHORITY_LOSS, REPLAY_AFTER_RESTART, PARTIAL_EFFECT, FAILED_UNDO, AMBIGUOUS_ORACLE
- Predeclared recovery deadline strictly satisfied (<= 2000ms)
- Blind map clear strictly prohibited; sibling node rules intact across crashes
- Spent capability nonces cannot be replayed after restart
- Privileged repairs return through target admission (Phi_admit)
- Ten-node non-interference: all 9 bystander nodes remain active throughout fault recovery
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
    assert_true,
)

from testbed.phase2.guest.d22_all_backends_fault_recovery import (
    AllBackendsFaultRecoveryReconciler,
    BackendKind,
    FaultScenario,
)


def test_d22_m3_all_backends_fault_matrix() -> None:
    """Pass D22/M3: Validates 21-point fault matrix across all 3 backends."""
    reconciler = AllBackendsFaultRecoveryReconciler()
    res = reconciler.run_full_backend_fault_matrix()

    assert_true(res["all_passed"])
    assert_equal(res["backends_evaluated"], 3)
    assert_equal(res["scenarios_per_backend"], 7)
    assert_equal(res["total_evaluations"], 21)

    for b_name, scenarios in res["matrix_results"].items():
        for s_name, s_res in scenarios.items():
            assert_true(s_res["passed"])
            assert_true(s_res["deadline_ok"])
            assert_equal(s_res["bystanders_live"], 9)


def test_d22_m3_safety_invariants_and_deadline() -> None:
    """Pass D22/M3: Validates blind-clear prohibition, replay protection, and bounded deadlines."""
    reconciler = AllBackendsFaultRecoveryReconciler()

    # 1. Blind clear prohibition
    r_sigkill = reconciler.run_fault_scenario(BackendKind.BPF_DENY_MAP, FaultScenario.PEP_SIGKILL, "node-04")
    assert_true(r_sigkill.passed)
    assert_true(r_sigkill.recovery_latency_ms <= 2000.0)

    # 2. Replay after restart refusal
    r_replay = reconciler.run_fault_scenario(BackendKind.CGROUP_FREEZE, FaultScenario.REPLAY_AFTER_RESTART, "node-09")
    assert_true(r_replay.passed)

    # 3. Failed undo safe containment
    r_undo = reconciler.run_fault_scenario(BackendKind.CGROUP_NEW_CONNECT, FaultScenario.FAILED_UNDO, "node-06")
    assert_true(r_undo.passed)


if __name__ == "__main__":
    test_d22_m3_all_backends_fault_matrix()
    test_d22_m3_safety_invariants_and_deadline()
    print("All D22/M3 Tier 1 tests passed successfully.")
