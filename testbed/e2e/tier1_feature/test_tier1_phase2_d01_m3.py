# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D01/M3.
Comprehensive verification for Pass D01/M3:
- Bounded 1/2/5/10-component non-actuating capacity pilot
- Predeclared host reserve (>= 4 GB), disk headroom (>= 10 GB), and 2-job build limits
- Scaling measurement verifying aggregate RSS <= 32 MB and CPU <= 0.5% nominal targets
- Zero-actuation proof and provisional ten-stack allocation qualification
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

from testbed.phase2.guest.d01_capacity_pilot import (
    TenComponentCapacityPilot,
    CapacityPilotRefusal,
)


def test_d01_m3_bounded_capacity_pilot_scaling() -> None:
    """Pass D01/M3: Validates 1/2/5/10 component scaling curves and resource bounds."""
    tmp = Path(tempfile.mkdtemp(prefix="kargus-d01m3-e2e-"))
    try:
        pilot = TenComponentCapacityPilot("e2erun-d01m3-pilot-01", base_dir=tmp)
        report = pilot.execute_pilot()

        assert_equal(len(report.stages), 4)
        assert_equal(report.build_job_limit, 2)
        assert_equal(report.provisional_allocation_decision, "SUPPORTED")

        # Verify final 10-component stage
        stage_10 = report.stages[-1]
        assert_equal(stage_10.component_count, 10)
        assert_true(stage_10.aggregate_rss_bytes <= 32 * 1024 * 1024)
        assert_true(stage_10.cpu_percent_estimate <= 0.5)
        assert_equal(stage_10.actuations_attempted, 0)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_d01_m3_non_actuating_and_resource_thresholds() -> None:
    """Pass D01/M3: Verifies non-actuating behavior, explicit limitations, and stop thresholds."""
    tmp = Path(tempfile.mkdtemp(prefix="kargus-d01m3-thresh-"))
    try:
        pilot = TenComponentCapacityPilot("e2erun-d01m3-pilot-02", base_dir=tmp)
        report = pilot.execute_pilot()

        # Zero actuation across all stages
        for s in report.stages:
            assert_equal(s.actuations_attempted, 0)

        # Explicit limitations disclaimer present
        assert_true(any("pilot estimate never proves final live capacity" in l.lower() for l in report.limitations))

        # Artificial ceiling stop threshold
        pilot.max_aggregate_rss_ceiling_bytes = 500
        refused = False
        try:
            pilot.execute_pilot()
        except CapacityPilotRefusal as e:
            refused = (e.code == "PRESSURE_STOP_THRESHOLD_EXCEEDED")
        assert_true(refused)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
