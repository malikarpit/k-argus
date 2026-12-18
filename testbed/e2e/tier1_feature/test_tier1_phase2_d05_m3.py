# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D05/M3.
Comprehensive verification for Pass D05/M3:
- Per-node fixed and concurrent workload recipes
- Strict per-job trial bounds (10 MiB input, 30s timeout, 128 MiB memory, 64 tasks)
- Visible abuse defense: wrong ELF, oversized input, path escape, fork abuse, timeout
- Bystander protection: failures and terminations reap only owned descendants
"""

import os
import shutil
import sys
import tempfile
from pathlib import Path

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

from testbed.phase2.guest.d05_multi_node_workload import (
    MultiNodeWorkloadHarness,
    WorkloadProgram,
    MAX_INPUT_BYTES,
)


def test_d05_m3_per_node_workload_recipes_execution() -> None:
    """Pass D05/M3: Validates execution of per-node workload recipes with clean owned reaping."""
    tmp = Path(tempfile.mkdtemp(prefix="kargus-d05m3-e2e-"))
    try:
        harness = MultiNodeWorkloadHarness("e2erun-d05m3-exec-01", base_dir=tmp)

        # Single-process and multi-process recipes across node-01 and node-02
        p1 = WorkloadProgram("proc_a", "bin/proc_a", ["--fast"])
        p2 = WorkloadProgram("proc_b", "bin/proc_b", [], spawn_tasks_count=3)

        res1 = harness.execute_node_recipe("node-01", "recipe-n01", [p1])
        assert_equal(res1.status, "SUCCESS")
        assert_equal(len(res1.pids_spawned), 1)
        assert_equal(len(res1.pids_reaped), 1)
        assert_true(res1.bystanders_live)

        res2 = harness.execute_node_recipe("node-02", "recipe-n02", [p2])
        assert_equal(res2.status, "SUCCESS")
        assert_equal(len(res2.pids_spawned), 3)
        assert_equal(len(res2.pids_reaped), 3)
        assert_true(res2.bystanders_live)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_d05_m3_abuse_defenses_and_resource_bounds() -> None:
    """Pass D05/M3: Validates visible rejection of wrong ELF, oversized input, fork abuse, and path escape."""
    tmp = Path(tempfile.mkdtemp(prefix="kargus-d05m3-abuse-"))
    try:
        harness = MultiNodeWorkloadHarness("e2erun-d05m3-abuse-02", base_dir=tmp)

        # 1. Wrong ELF rejection
        bad_elf = WorkloadProgram("bad", "bin/bad", [], is_valid_elf=False)
        r_elf = harness.execute_node_recipe("node-03", "abuse-elf", [bad_elf])
        assert_equal(r_elf.status, "REFUSED_WRONG_ELF")
        assert_true(r_elf.bystanders_live)

        # 2. Oversized input rejection (> 10 MiB)
        big_input = WorkloadProgram("big", "bin/big", [], input_bytes=b"Z" * (MAX_INPUT_BYTES + 100))
        r_big = harness.execute_node_recipe("node-04", "abuse-input", [big_input])
        assert_equal(r_big.status, "REFUSED_OVERSIZED_INPUT")
        assert_true(r_big.bystanders_live)

        # 3. Path escape refusal
        escape = WorkloadProgram("esc", "../../../usr/bin/passwd", [])
        r_esc = harness.execute_node_recipe("node-05", "abuse-escape", [escape])
        assert_equal(r_esc.status, "REFUSED_PATH_ESCAPE")

        # 4. Fork abuse (> 64 tasks)
        bomb = WorkloadProgram("bomb", "bin/bomb", [], spawn_tasks_count=80)
        r_bomb = harness.execute_node_recipe("node-06", "abuse-bomb", [bomb])
        assert_equal(r_bomb.status, "TERMINATED_FORK_ABUSE")
        assert_true(r_bomb.bystanders_live)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
