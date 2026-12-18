# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D04/M2.
Comprehensive verification for Pass D04/M2:
- Two full zone-isolated node stacks on two real kernels (Node N01 on Kernel 1 vs Node N02 on Kernel 2)
- Twelve core daemons concurrently running (6 daemons per stack)
- Distinct SPIFFE identities (spiffe://kargus.mesh/node/n01 vs n02)
- Fault containment: failure on Node N02 has zero impact on Node N01 (INV-STACK-ISO-01)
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
if os.path.join(REPO_ROOT, "testbed/phase2/guest") not in sys.path:
    sys.path.insert(0, os.path.join(REPO_ROOT, "testbed/phase2/guest"))

from e2e.common.assertions import (
    assert_equal,
    assert_false,
    assert_ge,
    assert_in,
    assert_not_equal,
    assert_not_in,
    assert_true,
)

from testbed.phase2.guest.d04_dual_stack import (
    ManagedNodeStack,
    DualKernelStackHarness,
    CORE_DAEMONS,
    StackError,
)


def test_d04_m2_two_full_stacks_concurrent_readiness() -> None:
    """Pass D04/M2: Deploys two complete 6-daemon node stacks on two kernels with 12/12 readiness."""
    tmp = Path(tempfile.mkdtemp(prefix="kargus-d04m2-e2e-"))
    try:
        harness = DualKernelStackHarness(base_dir=tmp)
        harness.start_both()

        both_r = harness.sample_both_readiness()
        assert_equal(both_r["cluster_status"], "READY")
        assert_equal(both_r["total_ready"], 12)
        assert_equal(both_r["stack_n01"]["ready_count"], 6)
        assert_equal(both_r["stack_n02"]["ready_count"], 6)

        # Invariant: Distinct SPIFFE identities and IPs
        assert_not_equal(both_r["stack_n01"]["spiffe_id"], both_r["stack_n02"]["spiffe_id"])
        assert_not_equal(both_r["stack_n01"]["ip_address"], both_r["stack_n02"]["ip_address"])

        harness.stop_both()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_d04_m2_cross_stack_fault_containment() -> None:
    """Pass D04/M2: Proves failure on Node N02 cannot degrade Node N01 daemons (INV-STACK-ISO-01)."""
    tmp = Path(tempfile.mkdtemp(prefix="kargus-d04m2-iso-"))
    try:
        harness = DualKernelStackHarness(base_dir=tmp)
        harness.start_both()

        res = harness.verify_fault_containment_and_isolation()
        assert_true(res["stack_1_isolated"])
        assert_true(res["stack_2_fault_detected"])
        assert_true(res["stack_2_recovered"])
        assert_true(res["containment_verified"])

        harness.stop_both()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
