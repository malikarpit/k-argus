# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for Pass D29/M5 Round Two Cold-Start Acceptance & Final Delivery Freeze.
"""

import os
import shutil
import sys
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from testbed.phase2.guest.d29_round_two_final_freeze import (
    RoundTwoFinalFreezeEngine,
    RoundTwoSummary,
)


class TestD29RoundTwoFinalFreeze(unittest.TestCase):
    def setUp(self) -> None:
        self.test_dir = tempfile.mkdtemp(prefix="kargus_d29_test_")
        self.engine = RoundTwoFinalFreezeEngine(delivery_output_dir=self.test_dir)

    def tearDown(self) -> None:
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_01_round_two_cold_start_campaign(self) -> None:
        """A planned round cannot establish execution or cold start."""
        summary = self.engine.execute_round_two_campaign()
        self.assertFalse(summary.cold_start_verified)
        self.assertEqual(summary.total_cases_planned, 238)
        self.assertEqual(summary.total_cases_executed, 0)
        self.assertEqual(summary.total_passed, 0)
        self.assertEqual(summary.total_blocked, 238)
        self.assertFalse(summary.candidate_hash_matched)
        self.assertEqual(summary.to_dict()["status"], "NOT_RUN")

    def test_02_final_delivery_manifest(self) -> None:
        """An unexecuted round cannot create or overwrite delivery evidence."""
        manifest = os.path.join(self.test_dir, "phase2_final_delivery_manifest.json")
        self.assertEqual(self.engine.execute_round_two_campaign().final_delivery_manifest_hash, "")
        self.assertFalse(os.path.exists(manifest))
        with open(manifest, "w", encoding="utf-8") as stream:
            stream.write("retained historical artifact")
        self.engine.execute_round_two_campaign()
        with open(manifest, encoding="utf-8") as stream:
            self.assertEqual(stream.read(), "retained historical artifact")


if __name__ == "__main__":
    unittest.main()
