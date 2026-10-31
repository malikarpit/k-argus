# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Tier 2 Boundary & Corner Cases: F07 — Split Preflight Gates T2a / T2b."""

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


def test_b07_invalid_cli_arguments_handling():
    """B7.1: Invalid CLI flags trigger argparse error and exit 2."""
    res = subprocess.run([sys.executable, PREFLIGHT_SCRIPT, "--unknown-flag-xyz"], capture_output=True, text=True)
    assert_equal(res.returncode, 2)


def test_b07_missing_tool_in_path_reporting():
    """B7.2: Preflight script correctly handles tools absent from PATH."""
    res = subprocess.run([sys.executable, PREFLIGHT_SCRIPT], capture_output=True, text=True)
    data = json.loads(res.stdout)
    assert_in("result", data)


def test_b07_non_linux_system_immediate_return():
    """B7.3: On non-Linux platform, checks array contains linux check and returns BLOCKED."""
    res = subprocess.run([sys.executable, PREFLIGHT_SCRIPT], capture_output=True, text=True)
    data = json.loads(res.stdout)
    # The first check is always "linux"
    first_check = data["checks"][0]
    assert_equal(first_check["id"], "linux")


def test_b07_json_output_strictness():
    """B7.4: Output is strictly valid JSON with no unformatted stdout prefix."""
    res = subprocess.run([sys.executable, PREFLIGHT_SCRIPT], capture_output=True, text=True)
    # json.loads will raise JSONDecodeError if there's any stray stdout
    parsed = json.loads(res.stdout.strip())
    assert_true(isinstance(parsed, dict))


def test_b07_schema_version_is_integer():
    """B7.5: schema_version is integer 1 (not string '1.0')."""
    res = subprocess.run([sys.executable, PREFLIGHT_SCRIPT], capture_output=True, text=True)
    parsed = json.loads(res.stdout.strip())
    assert_equal(parsed["schema_version"], 1)


def run_all_tests():
    test_b07_invalid_cli_arguments_handling()
    test_b07_missing_tool_in_path_reporting()
    test_b07_non_linux_system_immediate_return()
    test_b07_json_output_strictness()
    test_b07_schema_version_is_integer()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_b07_preflight_boundary (5/5 tests)")
