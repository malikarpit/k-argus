#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for D02/M2 Owned Second-Kernel Lifecycle and Dual-Kernel Domain Isolation.
"""

import os
import shutil
import tempfile
import unittest
from pathlib import Path

from testbed.netns.owned_kernel import (
    OwnedKernelLifecycle,
    DualKernelCoordinator,
    Refusal,
    SCHEMA,
)


class TestOwnedKernelLifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="kargus-d02m2-test-"))

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_kernel_domain_input_validation(self):
        # Invalid kernel_id
        with self.assertRaises(Refusal) as ctx:
            OwnedKernelLifecycle("invalid/name", "run12345678", base_dir=self.tmp_dir)
        self.assertEqual(ctx.exception.code, "INVALID_INPUT")

        # Invalid run_id (too short)
        with self.assertRaises(Refusal) as ctx:
            OwnedKernelLifecycle("primary", "short", base_dir=self.tmp_dir)
        self.assertEqual(ctx.exception.code, "INVALID_INPUT")

    def test_start_stop_idempotence_and_generation(self):
        run_id = "testrun-generation-01"
        mgr = OwnedKernelLifecycle("secondary", run_id, base_dir=self.tmp_dir)

        # First start
        m1 = mgr.start()
        self.assertEqual(m1["schema"], SCHEMA)
        self.assertEqual(m1["state"], "RUNNING")
        self.assertEqual(m1["generation"], 1)

        # Idempotent start
        m1_repeat = mgr.start()
        self.assertEqual(m1_repeat["state"], "RUNNING")
        self.assertEqual(m1_repeat["generation"], 1)

        # Stop
        m2 = mgr.stop()
        self.assertEqual(m2["state"], "STOPPED")

        # Idempotent stop
        m2_repeat = mgr.stop()
        self.assertEqual(m2_repeat["state"], "STOPPED")

        # Restart increments generation
        m3 = mgr.restart()
        self.assertEqual(m3["state"], "RUNNING")
        self.assertEqual(m3["generation"], 2)

        mgr.stop()

    def test_decoy_preservation_during_teardown(self):
        run_id = "testrun-decoy-02"
        mgr = OwnedKernelLifecycle("secondary", run_id, base_dir=self.tmp_dir)
        mgr.start()

        # Plant a decoy resource in the kernel domain directory
        decoy_file = self.tmp_dir / "kernels" / "secondary" / "foreign_decoy.txt"
        decoy_file.write_bytes(b"DO_NOT_TOUCH_DECOY_DATA")

        # Plant another kernel's resource
        primary_dir = self.tmp_dir / "kernels" / "primary" / "active_state"
        primary_dir.mkdir(parents=True, exist_ok=True)
        primary_file = primary_dir / "primary_kernel.dat"
        primary_file.write_bytes(b"PRIMARY_KERNEL_DATA")

        # Stop secondary kernel
        mgr.stop()

        # Verify decoys are strictly preserved
        self.assertTrue(decoy_file.exists(), "Decoy file was erroneously deleted!")
        self.assertEqual(decoy_file.read_bytes(), b"DO_NOT_TOUCH_DECOY_DATA")
        self.assertTrue(primary_file.exists(), "Primary kernel state was erroneously touched!")
        self.assertEqual(primary_file.read_bytes(), b"PRIMARY_KERNEL_DATA")

    def test_dual_kernel_isolation_and_crash_containment(self):
        run_id = "testrun-dual-kernel-03"
        coord = DualKernelCoordinator(run_id, base_dir=self.tmp_dir)

        m1, m2 = coord.start_both()
        self.assertEqual(m1["state"], "RUNNING")
        self.assertEqual(m2["state"], "RUNNING")

        # Isolation checks
        self.assertTrue(coord.verify_isolation())
        self.assertNotEqual(m1["boot_id"], m2["boot_id"])
        self.assertNotEqual(m1["resources"]["allocated_ip"], m2["resources"]["allocated_ip"])
        self.assertNotEqual(m1["layout"]["namespace"], m2["layout"]["namespace"])
        self.assertNotEqual(m1["key_id"], m2["key_id"])

        # Crash secondary kernel, verify primary is completely unaffected
        res = coord.crash_secondary_and_verify_primary()
        self.assertTrue(res["isolation_preserved"])
        self.assertEqual(res["primary_state"], "RUNNING")
        self.assertEqual(res["secondary_state"], "CRASHED")

        # Primary kernel continues running normally
        coord.k1.load()
        self.assertEqual(coord.k1.load()["state"], "RUNNING")

        # Cleanup
        coord.k1.stop()


if __name__ == "__main__":
    unittest.main()
