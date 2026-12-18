"""
Unit tests for D04/M2 Two Full Stacks on Two Real Kernels Deployment and Lifecycle Harness.
"""

import shutil
import tempfile
import unittest
from pathlib import Path

from testbed.phase2.guest.d04_dual_stack import (
    ManagedNodeStack,
    DualKernelStackHarness,
    CORE_DAEMONS,
    StackError
)


class TestD04DualStack(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="kargus-d04m2-test-"))

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_single_stack_lifecycle(self):
        stack = ManagedNodeStack("n01", "primary", "10.200.1.1", base_dir=self.tmp_dir)
        stack.start_stack()

        r = stack.sample_readiness()
        self.assertEqual(r["overall_status"], "READY")
        self.assertEqual(r["ready_count"], 6)
        self.assertEqual(r["total_daemons"], 6)

        for dname in CORE_DAEMONS:
            self.assertEqual(r["daemon_statuses"][dname], "READY")

        # Fault a daemon
        stack.fault_daemon("mesh")
        r_fault = stack.sample_readiness()
        self.assertEqual(r_fault["overall_status"], "DEGRADED")
        self.assertEqual(r_fault["ready_count"], 5)
        self.assertEqual(r_fault["daemon_statuses"]["mesh"], "DEGRADED")

        # Recover daemon
        stack.recover_daemon("mesh")
        r_rec = stack.sample_readiness()
        self.assertEqual(r_rec["overall_status"], "READY")
        self.assertEqual(r_rec["ready_count"], 6)

        stack.stop_stack()
        r_stopped = stack.sample_readiness()
        self.assertEqual(r_stopped["overall_status"], "DEGRADED")
        self.assertEqual(r_stopped["ready_count"], 0)

    def test_dual_kernel_stack_harness_and_fault_isolation(self):
        harness = DualKernelStackHarness(base_dir=self.tmp_dir)
        harness.start_both()

        both_r = harness.sample_both_readiness()
        self.assertEqual(both_r["cluster_status"], "READY")
        self.assertEqual(both_r["total_ready"], 12)

        # Fault containment check (faults n02 assessor, asserts n01 untouched)
        res = harness.verify_fault_containment_and_isolation()
        self.assertTrue(res["stack_1_isolated"])
        self.assertTrue(res["stack_2_fault_detected"])
        self.assertTrue(res["stack_2_recovered"])
        self.assertTrue(res["containment_verified"])

        harness.stop_both()


if __name__ == "__main__":
    unittest.main()
