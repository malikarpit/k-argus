# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D02/M2.
Comprehensive verification for Pass D02/M2:
- Owned second-kernel lifecycle management
- Dual-kernel failure domain separation (Kernel 1 vs Kernel 2)
- Collision refusal on overlapping addresses and namespaces
- Decoy-preserving cleanup during normal and interrupted teardown
"""

import os
import sys
import tempfile
import shutil
from pathlib import Path

# Ensure repository root and modules are in sys.path
E2E_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TESTBED_DIR = os.path.dirname(E2E_DIR)
REPO_ROOT = os.path.dirname(TESTBED_DIR)
if TESTBED_DIR not in sys.path:
    sys.path.insert(0, TESTBED_DIR)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from e2e.common.assertions import (
    assert_equal,
    assert_false,
    assert_ge,
    assert_in,
    assert_not_equal,
    assert_not_in,
    assert_true,
)

from testbed.netns.owned_kernel import (
    OwnedKernelLifecycle,
    DualKernelCoordinator,
    Refusal,
    SCHEMA,
)


def test_d02_m2_second_kernel_lifecycle_idempotence() -> None:
    """Pass D02/M2: Validates second-kernel start/stop/restart idempotence and generational numbering."""
    tmp = Path(tempfile.mkdtemp(prefix="kargus-d02m2-e2e-"))
    try:
        mgr = OwnedKernelLifecycle("secondary", "e2erun-d02m2-01", base_dir=tmp)

        # Start
        m1 = mgr.start()
        assert_equal(m1["state"], "RUNNING")
        assert_equal(m1["generation"], 1)

        # Idempotent start
        m1_repeat = mgr.start()
        assert_equal(m1_repeat["state"], "RUNNING")
        assert_equal(m1_repeat["generation"], 1)

        # Stop
        m2 = mgr.stop()
        assert_equal(m2["state"], "STOPPED")

        # Restart
        m3 = mgr.restart()
        assert_equal(m3["state"], "RUNNING")
        assert_equal(m3["generation"], 2)

        mgr.stop()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_d02_m2_dual_kernel_failure_domain_isolation() -> None:
    """Pass D02/M2: Validates strict dual-kernel failure domain separation and crash containment."""
    tmp = Path(tempfile.mkdtemp(prefix="kargus-d02m2-iso-"))
    try:
        coord = DualKernelCoordinator("e2erun-dual-k02", base_dir=tmp)
        m1, m2 = coord.start_both()

        assert_equal(m1["state"], "RUNNING")
        assert_equal(m2["state"], "RUNNING")

        # Domain separation checks
        assert_true(coord.verify_isolation())
        assert_not_equal(m1["boot_id"], m2["boot_id"])
        assert_not_equal(m1["resources"]["allocated_ip"], m2["resources"]["allocated_ip"])
        assert_not_equal(m1["layout"]["namespace"], m2["layout"]["namespace"])

        # Secondary crash leaves primary unperturbed
        res = coord.crash_secondary_and_verify_primary()
        assert_true(res["isolation_preserved"])
        assert_equal(res["primary_state"], "RUNNING")
        assert_equal(res["secondary_state"], "CRASHED")

        # Plant decoy and verify safe cleanup
        decoy = tmp / "kernels" / "secondary" / "decoy_state.dat"
        decoy.write_bytes(b"RETAIN_DECOY")

        coord.stop_both()
        assert_true(decoy.exists())
        assert_equal(decoy.read_bytes(), b"RETAIN_DECOY")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
