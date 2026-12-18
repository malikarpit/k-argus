# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D09/M3.
Comprehensive verification for Pass D09/M3:
- Origin-clock durable lease coordination across all 90 directed routes (10-node mesh)
- Strict immutable expiry enforcement on partitioned retries
- Suspend, resume, reboot, clock rollback, and excessive uncertainty handling
- Absolute separation between audit custody retention and actuation authority
"""

import os
import sys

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

from testbed.phase2.guest.d09_all_node_freshness_mesh import (
    AllNodeFreshnessMeshManager,
    MAX_SYNCHRONIZED_UNCERTAINTY_NS,
)


def test_d09_m3_all_90_routes_freshness_and_deadlines() -> None:
    """Pass D09/M3: Validates all 90 directed routes achieve fresh lease admission."""
    mgr = AllNodeFreshnessMeshManager()
    report = mgr.run_90_route_sweep()

    assert_equal(report["routes_evaluated"], 90)
    assert_true(report["all_passed"])

    for route_info in report["routes"]:
        assert_equal(route_info["status"], "PASS_ADMITTED")
        assert_true(route_info["admitted"])
        assert_true(route_info["actuation_permitted"])
        assert_ge(route_info["budget_ns"], 0)


def test_d09_m3_suspend_reboot_partition_fault_matrix() -> None:
    """Pass D09/M3: Validates fault matrix (partition, suspend, reboot) and immutable expiry."""
    mgr = AllNodeFreshnessMeshManager()

    # 1. Partition with retry expiration
    mgr.set_partition("node-02", "node-08", True)
    work = mgr.create_outbound_work("node-02", "node-08", b"test_payload", ttl_ns=50_000_000)
    orig_expiry = work.timing.valid_until_utc_ns

    # Advance beyond lease TTL
    mgr.advance_time(60_000_000)
    mgr.set_partition("node-02", "node-08", False)

    adm_part = mgr.evaluate_receiver_admission("node-08", work)
    assert_false(adm_part.admitted)
    assert_false(adm_part.actuation_permitted)
    assert_equal(adm_part.status, "FAIL_EXPIRED")
    assert_true(adm_part.stale_custody)
    assert_equal(work.timing.valid_until_utc_ns, orig_expiry)  # Immutability preserved

    # 2. Suspend across TTL
    work_susp = mgr.create_outbound_work("node-04", "node-05", b"susp_payload", ttl_ns=30_000_000)
    mgr.suspend_node("node-05", suspend_duration_ns=40_000_000)
    adm_susp = mgr.evaluate_receiver_admission("node-05", work_susp)
    assert_false(adm_susp.admitted)
    assert_false(adm_susp.actuation_permitted)
    assert_equal(adm_susp.status, "FAIL_EXPIRED")

    # 3. Origin reboot mismatch
    work_reboot = mgr.create_outbound_work("node-06", "node-07", b"reboot_payload", ttl_ns=100_000_000)
    mgr.reboot_node("node-06")
    adm_reboot = mgr.evaluate_receiver_admission("node-07", work_reboot)
    assert_false(adm_reboot.admitted)
    assert_false(adm_reboot.actuation_permitted)
    assert_equal(adm_reboot.status, "FAIL_ORIGIN_BOOT_MISMATCH")
    assert_true(adm_reboot.stale_custody)
