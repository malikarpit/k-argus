# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for D05/M3 Per-Node Fixed & Concurrent Workload Recipes.
"""

import shutil
import tempfile
import unittest
from pathlib import Path

from testbed.phase2.guest.d05_multi_node_workload import (
    MultiNodeWorkloadHarness,
    WorkloadProgram,
    MAX_INPUT_BYTES,
)


class TestD05MultiNodeWorkload(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="kargus-d05m3-test-"))
        self.harness = MultiNodeWorkloadHarness("e2erun-d05m3-test-01", base_dir=self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_valid_single_and_multi_process_recipe(self):
        """Executes a healthy multi-program workload recipe across two nodes."""
        prog1 = WorkloadProgram("task1", "bin/proc1", ["--arg1"], input_bytes=b"sample_data")
        prog2 = WorkloadProgram("task2", "bin/proc2", [], spawn_tasks_count=4)

        res = self.harness.execute_node_recipe("node-01", "recipe-01", [prog1, prog2])
        self.assertEqual(res.status, "SUCCESS")
        self.assertEqual(len(res.pids_spawned), 5)
        self.assertEqual(len(res.pids_reaped), 5)
        self.assertTrue(res.bystanders_live)

    def test_wrong_elf_rejection(self):
        """Wrong ELF binary is visibly refused before execution."""
        bad_elf = WorkloadProgram("bad", "bin/bad_elf", [], is_valid_elf=False)
        res = self.harness.execute_node_recipe("node-02", "recipe-bad-elf", [bad_elf])
        self.assertEqual(res.status, "REFUSED_WRONG_ELF")
        self.assertTrue(res.bystanders_live)

    def test_oversized_input_rejection(self):
        """Input exceeding 10 MiB ceiling is refused."""
        oversized = b"X" * (MAX_INPUT_BYTES + 1024)
        prog = WorkloadProgram("big_in", "bin/reader", [], input_bytes=oversized)
        res = self.harness.execute_node_recipe("node-03", "recipe-big-input", [prog])
        self.assertEqual(res.status, "REFUSED_OVERSIZED_INPUT")
        self.assertTrue(res.bystanders_live)

    def test_path_escape_rejection(self):
        """Path traversal outside sandbox is refused."""
        escape_prog = WorkloadProgram("escape", "../../../etc/shadow", [])
        res = self.harness.execute_node_recipe("node-04", "recipe-escape", [escape_prog])
        self.assertEqual(res.status, "REFUSED_PATH_ESCAPE")

    def test_fork_abuse_containment(self):
        """Job attempting > 64 tasks is terminated, leaving bystanders live."""
        fork_bomb = WorkloadProgram("forkbomb", "bin/bomb", [], spawn_tasks_count=100)
        res = self.harness.execute_node_recipe("node-05", "recipe-fork-bomb", [fork_bomb])
        self.assertEqual(res.status, "TERMINATED_FORK_ABUSE")
        self.assertTrue(res.bystanders_live)

    def test_timeout_abuse_containment(self):
        """Job exceeding 30 second execution is terminated."""
        slow_prog = WorkloadProgram("sleep", "bin/sleep", [], execution_duration_sec=35.0)
        res = self.harness.execute_node_recipe("node-06", "recipe-timeout", [slow_prog])
        self.assertEqual(res.status, "TERMINATED_TIMEOUT")
        self.assertTrue(res.bystanders_live)


if __name__ == "__main__":
    unittest.main()
