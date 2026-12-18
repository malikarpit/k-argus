# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for Pass D27/M5 Final Browser & Presenter Candidate Acceptance.
"""

import os
import sys
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from testbed.phase2.guest.d27_m5_browser_presenter_acceptance import (
    BrowserPresenterAcceptanceHarness,
)


class TestD27M5BrowserPresenterAcceptance(unittest.TestCase):
    def setUp(self) -> None:
        self.harness = BrowserPresenterAcceptanceHarness()

    def test_01_read_only_barrier(self) -> None:
        """Verify that mutative verbs are rejected with 405 Method Not Allowed."""
        ok, errors = self.harness.test_read_only_barrier()
        self.assertTrue(ok, f"Read-only barrier violations: {errors}")
        self.assertEqual(len(errors), 0)

    def test_02_secret_leak_isolation(self) -> None:
        """Verify that no private keys or canaries leak into console output."""
        ok, errors = self.harness.test_secret_leak_isolation()
        self.assertTrue(ok, f"Secret leak violations: {errors}")
        self.assertEqual(len(errors), 0)

    def test_03_flood_and_disconnect_resilience(self) -> None:
        """Verify 500 rapid requests complete with 200 OK and no degradation."""
        ok, elapsed = self.harness.test_flood_and_disconnect_resilience(500)
        self.assertTrue(ok)
        self.assertGreater(elapsed, 0.0)

    def test_04_accessibility_and_enterprise_ui(self) -> None:
        """Verify HTML contrast, 10-node matrix, and enterprise baseline UI."""
        ok, errors = self.harness.test_accessibility_and_enterprise_ui()
        self.assertTrue(ok, f"Accessibility / UI violations: {errors}")
        self.assertEqual(len(errors), 0)

    def test_05_full_audit_report(self) -> None:
        """Verify that run_full_acceptance_audit produces PASS report."""
        report = self.harness.run_full_acceptance_audit()
        self.assertEqual(report.to_dict()["status"], "PASS")
        self.assertTrue(report.read_only_barrier_passed)
        self.assertTrue(report.secret_leak_check_passed)
        self.assertTrue(report.flood_resilience_passed)
        self.assertTrue(report.accessibility_passed)


if __name__ == "__main__":
    unittest.main()
