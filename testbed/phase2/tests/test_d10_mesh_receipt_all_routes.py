# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Unit tests for Pass D10/M3 All-Node Mesh Receipts, 90-Route Verification, Multi-Hop, and Fanout."""

import unittest

from testbed.phase2.guest.d10_mesh_receipt_all_routes import (
    AllNodeMeshReceiptEngine,
    MeshReceipt,
    ReceiptOutcome,
    ReceiptReason,
)


class TestD10MeshReceiptAllRoutes(unittest.TestCase):
    def setUp(self):
        self.engine = AllNodeMeshReceiptEngine()

    def test_all_90_routes_exact_receipt_custody(self):
        """Proves that all 90 directed routes produce exact verifiable receipts and DAG admission."""
        res = self.engine.execute_all_90_routes()
        self.assertEqual(res["routes_evaluated"], 90)
        self.assertEqual(res["routes_confirmed"], 90)
        self.assertTrue(res["all_confirmed"])

        for r in res["results"]:
            self.assertTrue(r["confirmed"])
            self.assertEqual(r["verdict"], "ADMIT")

    def test_multi_hop_chain_verification(self):
        """Verifies multi-hop chained receipts: node-01 -> node-04 -> node-07 -> node-10."""
        chain = self.engine.execute_multi_hop_chain(["node-01", "node-04", "node-07", "node-10"])
        self.assertEqual(len(chain.hops), 4)
        self.assertEqual(len(chain.hop_receipts), 3)
        self.assertTrue(chain.terminal_custody_confirmed)
        self.assertEqual(chain.overall_status, "PASS")

        for hop_ev in chain.hop_receipts:
            self.assertTrue(hop_ev.custody_confirmed)
            self.assertEqual(hop_ev.assessment_verdict, "ADMIT")

    def test_fanout_broadcast_9_peers(self):
        """Verifies 1-to-9 fanout broadcast produces 9 independent verified receipts."""
        origin = "node-02"
        res = self.engine.execute_fanout(origin)
        self.assertEqual(res["origin"], origin)
        self.assertEqual(res["fanout_count"], 9)
        self.assertTrue(res["all_confirmed"])

        for r in res["receipts"]:
            self.assertTrue(r["confirmed"])
            self.assertEqual(r["verdict"], "ADMIT")

    def test_tampered_digest_refuses_custody(self):
        """Corrupted digest causes custody refusal and marks assessment REJECTED."""
        ev = self.engine.generate_route_transfer(
            sender_node="node-03",
            receiver_node="node-05",
            seq=10,
            observation_payload=b"test_payload",
            simulate_corrupt_digest=True,
        )
        self.assertFalse(ev.custody_confirmed)
        self.assertFalse(ev.dag_admitted)
        self.assertEqual(ev.assessment_verdict, "REJECTED")

    def test_wrong_boot_id_refuses_custody(self):
        """Mismatched receiver boot ID causes custody refusal."""
        ev = self.engine.generate_route_transfer(
            sender_node="node-08",
            receiver_node="node-09",
            seq=11,
            observation_payload=b"test_payload",
            simulate_wrong_boot=True,
        )
        self.assertFalse(ev.custody_confirmed)
        self.assertFalse(ev.dag_admitted)
        self.assertEqual(ev.assessment_verdict, "REJECTED")


if __name__ == "__main__":
    unittest.main()
