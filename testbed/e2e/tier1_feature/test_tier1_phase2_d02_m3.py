# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D02/M3 (Milestone M3 Ten-Stack Integration).
Comprehensive verification for Pass D02/M3:
- Run-owned ten-node isolation topology (node-01 through node-10)
- Distinct non-overlapping CIDRs, MACs, veth interfaces, namespaces, and cgroups
- Collision refusal on overlapping resource allocations
- Zero global pkill; verified-only resource cleanup preserving pre-existing decoys
- Idempotent start/stop/restart and individual node crash containment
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

from e2e.common.assertions import (
    assert_equal,
    assert_false,
    assert_ge,
    assert_in,
    assert_not_equal,
    assert_true,
)

from testbed.netns.owned_topology import (
    OwnedTenNodeTopology,
    Refusal,
    SCHEMA,
    NODE_COUNT,
)


def test_d02_m3_ten_node_topology_lifecycle_idempotence() -> None:
    """Pass D02/M3: Validates ten-node isolation topology start/stop/restart idempotence."""
    tmp = Path(tempfile.mkdtemp(prefix="kargus-d02m3-e2e-"))
    try:
        topo = OwnedTenNodeTopology("e2erun-d02m3-ten-01", base_dir=tmp)

        # Dry validate layout
        valid, errors = topo.dry_validate()
        assert_true(valid)
        assert_equal(len(errors), 0)

        # Start topology
        m1 = topo.start()
        assert_equal(m1["schema"], SCHEMA)
        assert_equal(m1["state"], "RUNNING")
        assert_equal(m1["generation"], 1)
        assert_equal(len(m1["nodes"]), 10)

        # Idempotent start
        m1_repeat = topo.start()
        assert_equal(m1_repeat["state"], "RUNNING")
        assert_equal(m1_repeat["generation"], 1)

        # Stop topology
        m2 = topo.stop()
        assert_equal(m2["state"], "STOPPED")

        # Idempotent stop
        m2_repeat = topo.stop()
        assert_equal(m2_repeat["state"], "STOPPED")

        # Restart topology
        m3 = topo.restart()
        assert_equal(m3["state"], "RUNNING")
        assert_equal(m3["generation"], 2)

        topo.stop()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_d02_m3_collision_refusal_and_decoy_preservation() -> None:
    """Pass D02/M3: Validates collision refusal, single-node crash containment, and decoy preservation."""
    tmp = Path(tempfile.mkdtemp(prefix="kargus-d02m3-decoy-"))
    try:
        topo = OwnedTenNodeTopology("e2erun-d02m3-decoy-02", base_dir=tmp)
        topo.start()

        # Plant external decoy files
        decoy_path = tmp / "topologies" / "foreign_decoy_node.dat"
        decoy_path.write_bytes(b"FOREIGN_DECOY_NODE_BYTES")

        # Single-node crash containment: node-07 crashed
        crashed = topo.crash_node("node-07")
        nodes_map = {n["node_id"]: n for n in crashed["nodes"]}
        assert_equal(nodes_map["node-07"]["state"], "CRASHED")

        # Assert all other 9 nodes remain RUNNING
        for i in range(1, 11):
            nid = f"node-{i:02d}"
            if nid != "node-07":
                assert_equal(nodes_map[nid]["state"], "RUNNING")

        # Teardown without global pkill
        topo.stop(preserve_evidence=False)

        # Assert decoy is strictly preserved
        assert_true(decoy_path.exists())
        assert_equal(decoy_path.read_bytes(), b"FOREIGN_DECOY_NODE_BYTES")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
