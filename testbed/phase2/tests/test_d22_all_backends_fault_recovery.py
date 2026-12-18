# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for All-Enabled-Backends Crash, Expiry & Safe Fault Recovery Reconciler for Pass D22/M3.
"""

from __future__ import annotations

import unittest

from testbed.phase2.guest.d22_all_backends_fault_recovery import (
    AllBackendsFaultRecoveryReconciler,
    BackendKind,
    FaultScenario,
)


class TestD22AllBackendsFaultRecovery(unittest.TestCase):

    def setUp(self) -> None:
        self.reconciler = AllBackendsFaultRecoveryReconciler()

    def test_full_backend_fault_matrix(self) -> None:
        """
        Pass D22/M3: Evaluates full 7-point fault matrix across all 3 enabled backends:
        CGROUP_FREEZE, BPF_DENY_MAP, and CGROUP_NEW_CONNECT (21 total evaluations).
        Verifies 100% pass rate within predeclared recovery deadline <= 2000ms.
        """
        res = self.reconciler.run_full_backend_fault_matrix()
        self.assertTrue(res["all_passed"])
        self.assertEqual(res["backends_evaluated"], 3)
        self.assertEqual(res["scenarios_per_backend"], 7)
        self.assertEqual(res["total_evaluations"], 21)

        for b_name, scenarios in res["matrix_results"].items():
            for s_name, s_res in scenarios.items():
                self.assertTrue(s_res["passed"], f"Fault {s_name} failed on backend {b_name}")
                self.assertTrue(s_res["deadline_ok"])
                self.assertLessEqual(s_res["latency_ms"], 2000.0)
                self.assertEqual(s_res["bystanders_live"], 9)

    def test_blind_clear_prevention(self) -> None:
        """Verifies that PEP restart reconciles state without wiping sibling node maps."""
        r = self.reconciler.run_fault_scenario(BackendKind.BPF_DENY_MAP, FaultScenario.PEP_SIGKILL, "node-02")
        self.assertTrue(r.passed)
        self.assertIn("without blind clear", r.detail)

    def test_replay_after_restart_refusal(self) -> None:
        """Verifies that capability nonces consumed prior to restart cannot be replayed."""
        r = self.reconciler.run_fault_scenario(BackendKind.CGROUP_FREEZE, FaultScenario.REPLAY_AFTER_RESTART, "node-07")
        self.assertTrue(r.passed)
        self.assertIn("strictly rejected", r.detail)

    def test_failed_undo_containment_preserved(self) -> None:
        """Verifies that forged undo tokens are refused and target remains in known contained state."""
        r = self.reconciler.run_fault_scenario(BackendKind.CGROUP_NEW_CONNECT, FaultScenario.FAILED_UNDO, "node-04")
        self.assertTrue(r.passed)
        self.assertIn("remains in known contained state", r.detail)


if __name__ == "__main__":
    unittest.main()
