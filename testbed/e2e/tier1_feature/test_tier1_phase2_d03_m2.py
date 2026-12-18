# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D03/M2.
Comprehensive verification for Pass D03/M2:
- One exclusive collector on each actual kernel (Kernel 1 vs Kernel 2)
- Single-consumer ring buffer binding (BPF_MAP_TYPE_RINGBUF)
- Duplicate collector collision refusal (REFUSED_DUPLICATE_COLLECTOR)
- Cross-kernel event attribution and spoofing rejection (INV-ATTRIB-01)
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

from testbed.phase2.guest.d03_exclusive_collector import (
    KernelRingBuffer,
    ExclusiveKernelCollector,
    DualKernelCollectorHarness,
    CollectorRefusal,
)


def test_d03_m2_exclusive_collector_binding_and_duplicate_refusal() -> None:
    """Pass D03/M2: Proves exactly one exclusive collector per kernel domain; duplicates are refused."""
    tmp = Path(tempfile.mkdtemp(prefix="kargus-d03m2-e2e-"))
    try:
        harness = DualKernelCollectorHarness(base_dir=tmp)
        harness.start_both()

        # Verify duplicate attempts are refused
        res = harness.verify_exclusive_ownership()
        assert_true(res["primary_exclusive"])
        assert_true(res["secondary_exclusive"])
        assert_true(res["duplicate_collectors_refused"])

        harness.stop_both()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_d03_m2_cross_kernel_attribution_and_temporal_binding() -> None:
    """Pass D03/M2: Validates strict cross-kernel event attribution and 5-point temporal coordinate binding."""
    tmp = Path(tempfile.mkdtemp(prefix="kargus-d03m2-attrib-"))
    try:
        harness = DualKernelCollectorHarness(base_dir=tmp)
        harness.start_both()

        res = harness.verify_cross_kernel_routing_isolation()
        assert_equal(res["k1_samples_collected"], 1)
        assert_equal(res["k2_samples_collected"], 1)
        assert_true(res["cross_kernel_spoofing_rejected"])

        harness.stop_both()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
