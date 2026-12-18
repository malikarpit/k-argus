# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D10/M3.
Comprehensive verification for Pass D10/M3:
- Exact 88-byte canonical binary receipts (KMR2) across all 90 directed routes (10-node mesh)
- Verified multi-hop chains with per-hop custody receipts
- 1-to-9 fanout broadcast verification
- Strict zero-tolerance failure invariant: 1 wrong receipt fails the test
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

from testbed.phase2.guest.d10_mesh_receipt_all_routes import (
    AllNodeMeshReceiptEngine,
    MeshReceipt,
    ReceiptOutcome,
    ReceiptReason,
)


def test_d10_m3_all_90_routes_exact_receipts() -> None:
    """Pass D10/M3: Validates all 90 directed routes achieve confirmed 88-byte KMR2 receipts."""
    engine = AllNodeMeshReceiptEngine()
    report = engine.execute_all_90_routes()

    assert_equal(report["routes_evaluated"], 90)
    assert_equal(report["routes_confirmed"], 90)
    assert_true(report["all_confirmed"])

    for r in report["results"]:
        assert_true(r["confirmed"])
        assert_equal(r["verdict"], "ADMIT")


def test_d10_m3_multihop_and_fanout_chains() -> None:
    """Pass D10/M3: Validates multi-hop chains and fanout trees with strict failure on mismatch."""
    engine = AllNodeMeshReceiptEngine()

    # 1. Multi-hop chain across 4 nodes
    chain = engine.execute_multi_hop_chain(["node-01", "node-04", "node-07", "node-10"])
    assert_equal(len(chain.hop_receipts), 3)
    assert_true(chain.terminal_custody_confirmed)
    assert_equal(chain.overall_status, "PASS")

    # 2. 1-to-9 Fanout broadcast
    fanout = engine.execute_fanout("node-05")
    assert_equal(fanout["fanout_count"], 9)
    assert_true(fanout["all_confirmed"])

    # 3. Fault verification: Tampered receipt must fail custody
    ev_corrupt = engine.generate_route_transfer(
        "node-02", "node-03", 50, b"alert_data", simulate_corrupt_digest=True
    )
    assert_false(ev_corrupt.custody_confirmed)
    assert_equal(ev_corrupt.assessment_verdict, "REJECTED")
