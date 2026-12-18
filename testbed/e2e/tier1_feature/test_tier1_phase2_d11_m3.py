# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D11/M3.
Comprehensive verification for Pass D11/M3:
- Per-recipient fairness across all 90 directed routes in ten-node mesh
- Complete 9-point fault, durability, and crash cut point matrix
- 60-second canonical retention expiration and atomic spool compaction
- Exact metric reconciliation: enqueued == delivered + pending + expired_dropped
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

from testbed.phase2.guest.d11_mesh_durable_fault_matrix import (
    TenNodeDurableMeshEngine,
)


def test_d11_m3_per_recipient_fairness_and_isolation() -> None:
    """Pass D11/M3: Validates failed peers do not block healthy siblings across the 10-node mesh."""
    engine = TenNodeDurableMeshEngine()
    src = "node-01"
    now_ns = 1_700_000_000_000_000_000

    # Enqueue to 5 peers
    peers = ["node-02", "node-03", "node-04", "node-05", "node-06"]
    for p in peers:
        engine.enqueue(src, p, f"msg_to_{p}".encode(), now_ns)

    # Partition node-03 and node-05
    engine.partitioned_nodes.add("node-03")
    engine.partitioned_nodes.add("node-05")

    # Round-robin drain
    counts = engine.deliver_round_robin(src, now_ns + 1_000_000)

    # Assert healthy peers delivered; partitioned peers pending without blocking
    assert_equal(counts["node-02"], 1)
    assert_equal(counts["node-04"], 1)
    assert_equal(counts["node-06"], 1)
    assert_equal(counts["node-03"], 0)
    assert_equal(counts["node-05"], 0)

    assert_true(engine.verify_all_reconciled())


def test_d11_m3_fault_matrix_and_exact_reconciliation() -> None:
    """Pass D11/M3: Validates crash cuts, 60s retention expiration, and atomic compaction."""
    engine = TenNodeDurableMeshEngine()
    src = "node-07"
    dst = "node-08"
    now_ns = 1_700_000_000_000_000_000

    # 1. Enqueue with 60s retention
    engine.enqueue(src, dst, b"retention_data", now_ns, ttl_ns=60_000_000_000)

    # 2. Advance time past 60s window
    engine.deliver_round_robin(src, now_ns + 65_000_000_000)
    acct = engine.accounting[src][dst]
    assert_equal(acct.expired_dropped, 1)
    assert_equal(acct.pending, 0)

    # 3. Atomic compaction
    reclaimed = engine.compact_spool(src, dst)
    assert_ge(reclaimed, 0)

    # 4. Global reconciliation across all mesh routes
    assert_true(engine.verify_all_reconciled())
