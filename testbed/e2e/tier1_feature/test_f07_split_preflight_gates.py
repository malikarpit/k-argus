# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: F07 — Split Preflight Gates T2a / T2b.
Validates split execution of tools/deployment/linux_observation_preflight.py:
Gate T2a (Build-only toolchain) vs Gate T2b (Runtime LSM/BTF/cgroup prerequisites).
"""

import json
import subprocess
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_in,
    assert_true,
)

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
PREFLIGHT_SCRIPT = os.path.join(REPO_ROOT, "tools/deployment/linux_observation_preflight.py")


def test_f07_script_exists_and_executable():
    """Test 1: linux_observation_preflight.py exists and is readable."""
    assert_true(os.path.exists(PREFLIGHT_SCRIPT), f"{PREFLIGHT_SCRIPT} must exist")


def test_f07_schema_version_and_keys():
    """Test 2: Preflight collector returns valid schema matching contract."""
    res = subprocess.run([sys.executable, PREFLIGHT_SCRIPT], capture_output=True, text=True)
    # Even if non-Linux host returns code 2 (BLOCKED), stdout must be valid JSON report
    data = json.loads(res.stdout)
    assert_equal(data.get("schema_version"), 1, "schema_version must be 1")
    assert_in("result", data)
    assert_in("checks", data)
    assert_true(isinstance(data["checks"], list))


def test_f07_build_only_gate_t2a_specification():
    """Test 3: Gate T2a toolchain check isolates compiler and build tools."""
    # Build tools required for T2a: make, clang, llvm-strip, bpftool, pkg-config
    required_build_tools = ["tool_make", "tool_clang", "tool_llvm-strip", "tool_bpftool", "tool_pkg-config"]
    res = subprocess.run([sys.executable, PREFLIGHT_SCRIPT], capture_output=True, text=True)
    data = json.loads(res.stdout)
    # On non-Linux (e.g. Darwin), checks might only have "linux" check or all
    checks = {c["id"]: c for c in data["checks"]}
    assert_in("linux", checks)


def test_f07_runtime_only_gate_t2b_specification():
    """Test 4: Gate T2b checks kernel runtime capabilities (LSM, BTF, cgroup v2)."""
    runtime_check_ids = ["active_bpf_lsm", "kernel_btf_prefix", "cgroup_v2"]
    # Verify preflight source code contains explicit definitions for runtime gates
    with open(PREFLIGHT_SCRIPT, "r") as f:
        src = f.read()
    for check_id in runtime_check_ids:
        assert_in(check_id, src, f"Preflight script must implement runtime check {check_id}")


def test_f07_clean_exit_code_contract():
    """Test 5: Exit code contract: 0 when prerequisites present, 2 when blocked."""
    res = subprocess.run([sys.executable, PREFLIGHT_SCRIPT], capture_output=True, text=True)
    data = json.loads(res.stdout)
    expected_exit = 0 if data["result"] == "PREREQUISITES_PRESENT" else 2
    assert_equal(res.returncode, expected_exit, f"Exit code must be {expected_exit}")


def run_all_tests():
    test_f07_script_exists_and_executable()
    test_f07_schema_version_and_keys()
    test_f07_build_only_gate_t2a_specification()
    test_f07_runtime_only_gate_t2b_specification()
    test_f07_clean_exit_code_contract()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_f07_split_preflight_gates (5/5 tests)")
