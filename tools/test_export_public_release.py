#!/usr/bin/env python3
"""
Unit tests for tools/export_public_release.py safety validation guards (Finding P1-D).
"""

import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tools.export_public_release import validate_export_target, WORKSPACE

class TestExportPublicReleaseSafety(unittest.TestCase):
    def test_reject_workspace_root(self):
        with self.assertRaises(ValueError) as ctx:
            validate_export_target(WORKSPACE)
        self.assertIn("cannot be the workspace directory", str(ctx.exception))

    def test_reject_relative_dot(self):
        with self.assertRaises(ValueError) as ctx:
            validate_export_target(Path("."))
        self.assertIn("cannot be the workspace directory", str(ctx.exception))

    def test_reject_workspace_parent(self):
        with self.assertRaises(ValueError) as ctx:
            validate_export_target(WORKSPACE.parent)
        self.assertIn("cannot be a parent of the workspace directory", str(ctx.exception))

    def test_reject_workspace_child(self):
        with self.assertRaises(ValueError) as ctx:
            validate_export_target(WORKSPACE / "crates")
        self.assertIn("cannot be inside the workspace directory", str(ctx.exception))

    def test_reject_root_or_home(self):
        with self.assertRaises(ValueError):
            validate_export_target(Path("/"))
        with self.assertRaises(ValueError):
            validate_export_target(Path.home())

    def test_accept_isolated_tmp_target(self):
        target = Path("/tmp/kargus-public-release-test")
        resolved = validate_export_target(target)
        self.assertEqual(resolved, target.resolve())

if __name__ == "__main__":
    unittest.main()

