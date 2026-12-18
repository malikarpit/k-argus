# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for Pass D25/M5 Case-by-Parameter-by-Action-by-Round Execution Freeze Manifest.
"""

import json
import os
import shutil
import sys
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from testbed.phase2.guest.d25_m5_case_parameter_freeze import (
    ActionBackend,
    ExecutionRound,
    FrozenExecutionRegistry,
)


class TestD25M5CaseParameterFreeze(unittest.TestCase):
    def setUp(self) -> None:
        self.test_dir = tempfile.mkdtemp(prefix="kargus_d25_m5_test_")
        self.registry = FrozenExecutionRegistry()

    def tearDown(self) -> None:
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_01_frozen_manifest_expansion(self) -> None:
        """Verify full matrix expansion across rounds, routes, and backends."""
        r1_cases = self.registry.get_cases_for_round(ExecutionRound.ROUND_1)
        r2_cases = self.registry.get_cases_for_round(ExecutionRound.ROUND_2)

        self.assertEqual(len(r1_cases), 238)
        self.assertEqual(len(r2_cases), 238)
        self.assertEqual(self.registry.total_cases, 476)

    def test_02_mesh_routes_90_expansion(self) -> None:
        """Verify that TEST-D2-041 expands into all 90 directed pairs in R1 and R2."""
        r1_mesh = [c for c in self.registry.get_cases_for_round(ExecutionRound.ROUND_1) if c.test_id == "TEST-D2-041"]
        self.assertEqual(len(r1_mesh), 90)

        r2_mesh = [c for c in self.registry.get_cases_for_round(ExecutionRound.ROUND_2) if c.test_id == "TEST-D2-041"]
        self.assertEqual(len(r2_mesh), 90)

        # Confirm all pairs node-i -> node-j (i != j) are present
        routes = {c.node_placement for c in r1_mesh}
        self.assertEqual(len(routes), 90)
        self.assertIn("node-01 -> node-02", routes)
        self.assertIn("node-10 -> node-01", routes)
        self.assertNotIn("node-01 -> node-01", routes)

    def test_03_action_backends_expansion(self) -> None:
        """Verify that reversible effect tests expand across 3 backends."""
        for tid in ("TEST-D2-086", "TEST-D2-124", "TEST-D2-139"):
            cases = [c for c in self.registry.get_cases_for_round(ExecutionRound.ROUND_1) if c.test_id == tid]
            self.assertEqual(len(cases), 3)
            backends = {c.action_backend for c in cases}
            self.assertEqual(backends, {ActionBackend.CGROUP_FREEZE, ActionBackend.BPF_DENY_MAP, ActionBackend.CGROUP_NEW_CONNECT})

    def test_04_dry_validation_integrity(self) -> None:
        """Verify dry validation detects zero errors in frozen manifest."""
        valid, errors = self.registry.validate_manifest()
        self.assertTrue(valid, f"Validation errors: {errors}")
        self.assertEqual(len(errors), 0)

    def test_05_manifest_export_and_digest(self) -> None:
        """Verify export produces valid self-verifying manifest with SHA-256."""
        out_path = os.path.join(self.test_dir, "frozen_execution_manifest.json")
        data = self.registry.export_frozen_manifest(out_path)
        self.assertTrue(os.path.exists(out_path))
        self.assertEqual(data["total_cases_frozen"], 476)
        self.assertIn("manifest_sha256", data)
        self.assertEqual(len(data["manifest_sha256"]), 64)


if __name__ == "__main__":
    unittest.main()
