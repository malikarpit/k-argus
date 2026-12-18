# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit Tests for D25/M2 Two-Kernel Fault and Receipt Executable Procedures.
"""

import os
import sys
import unittest
import tempfile
from pathlib import Path

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from testbed.phase2.guest.d25_two_kernel_procedures import (
    TwoKernelFaultProcedureRegistry,
    IndependentTwoKernelOracle,
    ProcedureExecutionResult,
)


class TestTwoKernelProcedures(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.work_dir = Path(self.temp_dir.name)
        self.registry = TwoKernelFaultProcedureRegistry(work_dir=self.work_dir)
        self.oracle = IndependentTwoKernelOracle()

    def tearDown(self):
        self.registry.cleanup()
        self.temp_dir.cleanup()

    def test_run_all_seven_procedures(self):
        """Execute entire 7-procedure suite and verify 100% pass."""
        results = self.registry.run_all_procedures()
        self.assertEqual(len(results), 7)
        for res in results:
            self.assertEqual(res.status, "PASS", f"Procedure {res.procedure_id} failed: {res.error_detail}")
            self.assertGreater(res.duration_ms, 0.0)

    def test_dry_validation_zero_issues(self):
        """Verify dry validation finds zero broken bindings or missing oracles."""
        valid, issues = self.registry.dry_validate_bindings()
        self.assertTrue(valid, f"Dry validation found issues: {issues}")
        self.assertEqual(len(issues), 0)

    def test_independent_oracle_tamper_detection(self):
        """Test that the independent oracle detects corruptions on disk formats."""
        # 1. Spool validation
        fake_spool = self.work_dir / "bad.kgsp"
        fake_spool.write_bytes(b"CORRUPTED_HEADER_DATA_12345678901234567890")
        ok, err = self.oracle.verify_disk_spool_format(fake_spool)
        self.assertFalse(ok)
        self.assertIn("Invalid spool magic header", err or "")

        # 2. Receipt validation
        ok_rec, err_rec = self.oracle.verify_kmr2_receipt_bytes(b"SHORT")
        self.assertFalse(ok_rec)
        self.assertIn("!= 88", err_rec or "")

        # 3. Checkpoint validation
        bad_checkpoint = b"KGMFRC01" + b"\x00" * 152
        ok_cp, err_cp = self.oracle.verify_checkpoint_integrity(bad_checkpoint)
        self.assertFalse(ok_cp)
        self.assertIn("integrity hash mismatch", err_cp or "")


if __name__ == "__main__":
    unittest.main()
