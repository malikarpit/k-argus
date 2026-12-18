# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D25/M5.
Comprehensive verification for Pass D25/M5:
- Frozen case-by-parameter-by-action-by-round execution manifest
- Complete expansion: 143 base tests, 90 mesh routes for TEST-D2-041, 3 reversible backends
- Round 1 (R1) and Round 2 (R2) matrix coverage (476 total frozen execution rows)
- Dry validation detecting missing oracles, broken bindings, or empty commands
"""

import json
import os
import shutil
import sys
import tempfile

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

try:
    from testbed.phase2.guest.d25_m5_case_parameter_freeze import (
        ActionBackend,
        ExecutionRound,
        FrozenExecutionRegistry,
    )
except ImportError:
    from d25_m5_case_parameter_freeze import (
        ActionBackend,
        ExecutionRound,
        FrozenExecutionRegistry,
    )


def test_d25_m5_frozen_manifest_expansion() -> None:
    """Pass D25/M5: Validates full 476-case frozen execution manifest across R1 and R2."""
    registry = FrozenExecutionRegistry()
    assert_equal(registry.total_cases, 476, "Expected exactly 476 frozen execution cases")

    r1_cases = registry.get_cases_for_round(ExecutionRound.ROUND_1)
    assert_equal(len(r1_cases), 238, "Expected 238 cases in Round 1")

    r2_cases = registry.get_cases_for_round(ExecutionRound.ROUND_2)
    assert_equal(len(r2_cases), 238, "Expected 238 cases in Round 2")

    # Verify 90 directed routes for TEST-D2-041 in each round
    r1_routes = {c.node_placement for c in r1_cases if c.test_id == "TEST-D2-041"}
    assert_equal(len(r1_routes), 90, "Expected 90 directed mesh routes for TEST-D2-041")
    assert_in("node-01 -> node-10", r1_routes)
    assert_in("node-10 -> node-01", r1_routes)

    # Verify 3 action backends for reversible effects
    for tid in ("TEST-D2-086", "TEST-D2-124", "TEST-D2-139"):
        backends = {c.action_backend for c in r1_cases if c.test_id == tid}
        assert_equal(len(backends), 3, f"Expected 3 backends for {tid}")
        assert_in(ActionBackend.CGROUP_FREEZE, backends)
        assert_in(ActionBackend.BPF_DENY_MAP, backends)
        assert_in(ActionBackend.CGROUP_NEW_CONNECT, backends)


def test_d25_m5_manifest_dry_validation_and_export() -> None:
    """Pass D25/M5: Dry validation integrity and export verification."""
    test_dir = tempfile.mkdtemp(prefix="kargus_d25_m5_e2e_")
    try:
        registry = FrozenExecutionRegistry()
        valid, errors = registry.validate_manifest()
        assert_true(valid, f"Dry validation failed: {errors}")
        assert_equal(len(errors), 0)

        out_path = os.path.join(test_dir, "frozen_manifest.json")
        data = registry.export_frozen_manifest(out_path)
        assert_true(os.path.exists(out_path))
        assert_equal(data["total_cases_frozen"], 476)
        assert_equal(len(data["manifest_sha256"]), 64)

    finally:
        shutil.rmtree(test_dir, ignore_errors=True)


if __name__ == "__main__":
    test_d25_m5_frozen_manifest_expansion()
    test_d25_m5_manifest_dry_validation_and_export()
    print("[PASS] test_tier1_phase2_d25_m5 passed all checks.")
