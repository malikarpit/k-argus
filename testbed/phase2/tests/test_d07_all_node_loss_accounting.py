# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Unit tests for Pass D07/M3 All-Node Multi-Stage Loss Accounting."""

import unittest
from testbed.phase2.guest.d07_all_node_loss_accounting import (
    AllNodeLossReconciler,
    NodeStageDropCounters,
    SequenceGapRecord,
)


class TestD07AllNodeLossAccounting(unittest.TestCase):
    def setUp(self):
        self.reconciler = AllNodeLossReconciler()

    def test_all_nodes_nominal_zero_loss(self):
        res = self.reconciler.run_nominal_all_nodes("ATTEMPT-NOMINAL", events_per_node=30)
        self.assertEqual(res["overall_status"], "PASS")
        self.assertEqual(res["nodes_evaluated"], 10)
        self.assertEqual(res["total_emitted"], 300)
        self.assertEqual(res["total_admitted"], 300)
        self.assertEqual(res["total_drops"], 0)
        self.assertEqual(res["total_unexplained_loss"], 0)

        for node_id, node_res in res["results"].items():
            self.assertEqual(node_res["status"], "PASS_NOMINAL")
            self.assertEqual(node_res["unexplained_loss"], 0)

    def test_burst_saturation_exact_gap_records(self):
        res = self.reconciler.run_burst_saturation_scenario(
            "ATTEMPT-BURST",
            burst_node="node-04",
            nominal_events=20,
            burst_events=100,
        )
        self.assertEqual(res["overall_status"], "PASS")
        n4 = res["results"]["node-04"]
        self.assertEqual(n4["status"], "PASS_SATURATED_ACCOUNTED")
        self.assertEqual(n4["total_emitted"], 100)
        self.assertEqual(n4["total_admitted"], 60)  # 100 - 25 ring - 15 queue = 60
        self.assertEqual(n4["drop_counters"]["bpf_ring_drops"], 25)
        self.assertEqual(n4["drop_counters"]["output_queue_drops"], 15)
        self.assertEqual(n4["unexplained_loss"], 0)
        self.assertEqual(len(n4["sequence_gaps"]), 2)

        # Other 9 nodes are nominal
        for node in self.reconciler.SUPPORTED_NODES:
            if node != "node-04":
                self.assertEqual(res["results"][node]["status"], "PASS_NOMINAL")

    def test_cross_attempt_splicing_rejection(self):
        node = "node-02"
        emitted = [
            {"event_id": "EV-1", "seq": 0, "attempt_id": "ATTEMPT-A"},
            {"event_id": "EV-2", "seq": 1, "attempt_id": "ATTEMPT-B"},  # Spliced!
        ]
        r = self.reconciler.reconcile_node_events(
            node_id=node,
            attempt_id="ATTEMPT-A",
            emitted_events=emitted,
            admitted_events=emitted,
            drop_counters=NodeStageDropCounters(),
        )
        self.assertEqual(r.status, "FAIL_SPLICING")
        self.assertTrue(r.cross_attempt_spliced)
        self.assertTrue(any("REFUSED_CROSS_ATTEMPT_SPLICE" in err for err in r.errors))

    def test_synthetic_chain_rejection(self):
        node = "node-05"
        emitted = [
            {"event_id": f"EV-{i}", "seq": i, "attempt_id": "ATTEMPT-1"}
            for i in range(10)
        ]
        # Gap claims seq 4..6 dropped, but admitted list also contains seq 5 (synthetic)
        gaps = [
            SequenceGapRecord(
                node_id=node,
                stage="bpf_ring",
                seq_start=4,
                seq_end=6,
                count=3,
                reason="RING_DROP",
            )
        ]
        admitted = [
            {"event_id": "EV-0", "seq": 0},
            {"event_id": "EV-5", "seq": 5},  # Claimed admitted inside drop gap!
        ]
        r = self.reconciler.reconcile_node_events(
            node_id=node,
            attempt_id="ATTEMPT-1",
            emitted_events=emitted,
            admitted_events=admitted,
            drop_counters=NodeStageDropCounters(bpf_ring_drops=3),
            gaps=gaps,
        )
        self.assertEqual(r.status, "FAIL_SYNTHETIC_CHAIN")
        self.assertTrue(r.synthetic_chains_detected)

    def test_all_7_stages_drop_accounting(self):
        node = "node-07"
        drops = NodeStageDropCounters(
            kernel_filter_drops=2,
            bpf_ring_drops=3,
            normalization_drops=1,
            output_queue_drops=4,
            signed_receiver_drops=2,
            window_drops=1,
            display_omissions=5,
        )
        self.assertEqual(drops.total_drops, 18)

        emitted = [{"event_id": f"EV-{i}", "seq": i, "attempt_id": "ATT-7"} for i in range(25)]
        admitted = [{"event_id": f"EV-{i}", "seq": i} for i in range(7)]  # 7 admitted, 18 dropped = 25
        r = self.reconciler.reconcile_node_events(
            node_id=node,
            attempt_id="ATT-7",
            emitted_events=emitted,
            admitted_events=admitted,
            drop_counters=drops,
        )
        self.assertEqual(r.status, "PASS_SATURATED_ACCOUNTED")
        self.assertEqual(r.unexplained_loss, 0)
        self.assertEqual(r.total_admitted, 7)
        self.assertEqual(r.drop_counters.total_drops, 18)


if __name__ == "__main__":
    unittest.main()
