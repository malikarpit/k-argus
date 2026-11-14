# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for D02/M3 Run-Owned Ten-Node Mesh Isolation Topology.
"""

import os
import shutil
import tempfile
import unittest
from pathlib import Path

from testbed.netns.owned_topology import (
    OwnedTenNodeTopology,
    Refusal,
    SCHEMA,
    NODE_COUNT,
)


class TestOwnedTenNodeTopology(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="kargus-d02m3-test-"))

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_run_id_input_validation(self):
        with self.assertRaises(Refusal) as ctx:
            OwnedTenNodeTopology("short", base_dir=self.tmp_dir)
        self.assertEqual(ctx.exception.code, "INVALID_INPUT")

        with self.assertRaises(Refusal) as ctx:
            OwnedTenNodeTopology("invalid/characters!", base_dir=self.tmp_dir)
        self.assertEqual(ctx.exception.code, "INVALID_INPUT")

    def test_ten_node_layout_non_overlapping(self):
        topo = OwnedTenNodeTopology("e2erun-d02m3-01", base_dir=self.tmp_dir)
        valid, errors = topo.dry_validate()
        self.assertTrue(valid, f"Layout validation failed: {errors}")
        self.assertEqual(len(topo.layout["nodes"]), 10)

    def test_start_stop_idempotence(self):
        run_id = "e2erun-d02m3-idempotent-01"
        topo = OwnedTenNodeTopology(run_id, base_dir=self.tmp_dir)

        m1 = topo.start()
        self.assertEqual(m1["schema"], SCHEMA)
        self.assertEqual(m1["state"], "RUNNING")
        self.assertEqual(m1["generation"], 1)
        self.assertEqual(len(m1["nodes"]), 10)

        # Idempotent start
        m1_repeat = topo.start()
        self.assertEqual(m1_repeat["state"], "RUNNING")
        self.assertEqual(m1_repeat["generation"], 1)

        # Stop
        m2 = topo.stop()
        self.assertEqual(m2["state"], "STOPPED")

        # Idempotent stop
        m2_repeat = topo.stop()
        self.assertEqual(m2_repeat["state"], "STOPPED")

        # Restart
        m3 = topo.restart()
        self.assertEqual(m3["state"], "RUNNING")
        self.assertEqual(m3["generation"], 2)

        topo.stop()

    def test_decoy_preservation_during_teardown(self):
        run_id = "e2erun-d02m3-decoy-02"
        topo = OwnedTenNodeTopology(run_id, base_dir=self.tmp_dir)
        topo.start()

        # Plant decoy files
        decoy_foreign = self.tmp_dir / "topologies" / "foreign_decoy.dat"
        decoy_foreign.write_bytes(b"DECOY_FOREIGN_NODE_DATA_DO_NOT_TOUCH")

        decoy_system = self.tmp_dir / "external_system_firewall.conf"
        decoy_system.write_bytes(b"EXT_RULE_ACCEPT")

        topo.stop(preserve_evidence=False)

        # Verify decoys are strictly preserved
        self.assertTrue(decoy_foreign.exists(), "Foreign decoy file was deleted!")
        self.assertEqual(decoy_foreign.read_bytes(), b"DECOY_FOREIGN_NODE_DATA_DO_NOT_TOUCH")
        self.assertTrue(decoy_system.exists(), "External system config was deleted!")
        self.assertEqual(decoy_system.read_bytes(), b"EXT_RULE_ACCEPT")

    def test_single_node_crash_and_recovery(self):
        run_id = "e2erun-d02m3-crash-03"
        topo = OwnedTenNodeTopology(run_id, base_dir=self.tmp_dir)
        topo.start()

        # Crash node-07
        m_crashed = topo.crash_node("node-07")
        self.assertEqual(m_crashed["state"], "RUNNING")
        nodes_by_id = {n["node_id"]: n for n in m_crashed["nodes"]}
        self.assertEqual(nodes_by_id["node-07"]["state"], "CRASHED")

        # Verify other 9 nodes are still RUNNING
        for i in range(1, 11):
            nid = f"node-{i:02d}"
            if nid != "node-07":
                self.assertEqual(nodes_by_id[nid]["state"], "RUNNING")

        # Recover node-07
        m_recovered = topo.recover_node("node-07")
        nodes_by_id = {n["node_id"]: n for n in m_recovered["nodes"]}
        self.assertEqual(nodes_by_id["node-07"]["state"], "RUNNING")
        self.assertEqual(nodes_by_id["node-07"]["generation"], 2)

        topo.stop()


if __name__ == "__main__":
    unittest.main()
