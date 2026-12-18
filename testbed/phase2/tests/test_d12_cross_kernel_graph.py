# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit Tests for D12/M2 Cross-Kernel Causal Graph Projection.
"""

import os
import sys
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from testbed.phase2.guest.d12_cross_kernel_graph import (
    CrossKernelIncidentGraph,
    CrossKernelEvidence,
    RemoteProjectionError,
    AcyclicGraphError,
    StateRisk,
    NodeType,
    EdgeType,
)
from testbed.phase2.guest.d10_mesh_receipt_binding import (
    MeshReceipt,
    ReceiptOutcome,
    ReceiptReason,
)
from testbed.phase2.guest.d12_incident_graph import GraphEdge


class TestCrossKernelGraph(unittest.TestCase):
    def setUp(self):
        self.graph = CrossKernelIncidentGraph(local_node_id="node-02", local_kernel_id="kernel-2")
        self.valid_receipt = MeshReceipt(
            outcome=ReceiptOutcome.RETAINED,
            reason=ReceiptReason.NONE,
            receiver_boot_id=b"\x02" * 16,
            work_identity=b"\xaa" * 32,
            request_digest=b"\xbb" * 32,
        )

    def test_positive_remote_evidence_projection(self):
        """Test projecting genuine cross-kernel evidence into causal DAG."""
        evidence = CrossKernelEvidence(
            origin_node_id="node-01",
            origin_kernel_id="kernel-1",
            origin_boot_id=b"\x01" * 16,
            work_identity=b"\xaa" * 32,
            receipt=self.valid_receipt,
            event_type="EXEC_VIOLATION",
            origin_pid=4242,
            origin_comm="malicious_exploit",
            origin_birth_ns=1_000_000,
            target_node_id="node-02",
            target_ip="10.200.1.2",
            target_port=8443,
            ringbuf_drop_counter=0,
            synthetic_flag=False,
        )

        root_id = self.graph.project_remote_evidence(evidence)
        self.assertIn(root_id, self.graph.nodes)
        self.assertEqual(self.graph.nodes[root_id].risk_state, StateRisk.COMPROMISED)

        # Target endpoint created
        target_id = "endpoint:10.200.1.2:8443"
        self.assertIn(target_id, self.graph.nodes)
        self.assertEqual(self.graph.nodes[target_id].risk_state, StateRisk.SUSPICIOUS)

        # Verified acyclic
        self.assertTrue(self.graph.verify_acyclic())

        # Cross-kernel blast radius includes target endpoint
        blast = self.graph.compute_blast_radius(root_id)
        self.assertIn(target_id, blast)

    def test_degraded_telemetry_preservation(self):
        """Test explicit representation of dropped telemetry without synthetic complete state."""
        evidence = CrossKernelEvidence(
            origin_node_id="node-01",
            origin_kernel_id="kernel-1",
            origin_boot_id=b"\x01" * 16,
            work_identity=b"\xaa" * 32,
            receipt=self.valid_receipt,
            event_type="SOCKET_CONNECT",
            origin_pid=5050,
            origin_comm="curl",
            origin_birth_ns=2_000_000,
            target_node_id="node-02",
            target_ip="10.200.1.2",
            target_port=80,
            ringbuf_drop_counter=42,  # 42 ringbuffer drops recorded
            synthetic_flag=False,
        )

        root_id = self.graph.project_remote_evidence(evidence)
        # Verify degraded node was added
        degraded_nodes = [
            n for n in self.graph.nodes.values()
            if n.node_type == NodeType.UNKNOWN and "DEGRADED" in n.label
        ]
        self.assertEqual(len(degraded_nodes), 1)
        self.assertIn("loss=42", degraded_nodes[0].label)

    def test_refusal_unverified_receipt(self):
        """Test rejection when receipt does not confirm custody."""
        unverified_receipt = MeshReceipt(
            outcome=ReceiptOutcome.REJECTED,
            reason=ReceiptReason.UNAUTHENTICATED,
            receiver_boot_id=b"\x02" * 16,
            work_identity=b"\xaa" * 32,
            request_digest=b"\xbb" * 32,
        )
        evidence = CrossKernelEvidence(
            origin_node_id="node-01",
            origin_kernel_id="kernel-1",
            origin_boot_id=b"\x01" * 16,
            work_identity=b"\xaa" * 32,
            receipt=unverified_receipt,
            event_type="EXEC_VIOLATION",
            origin_pid=9999,
            origin_comm="unauthorized",
            origin_birth_ns=3_000_000,
            target_node_id="node-02",
            target_ip="10.200.1.2",
            target_port=443,
            ringbuf_drop_counter=0,
            synthetic_flag=False,
        )

        with self.assertRaises(RemoteProjectionError) as ctx:
            self.graph.project_remote_evidence(evidence)
        self.assertEqual(ctx.exception.code, "ERR_UNVERIFIED_REMOTE_EVIDENCE")
        self.assertEqual(len(self.graph.nodes), 0, "Unverified evidence must not mutate graph")

    def test_refusal_synthetic_events(self):
        """Test that synthetic fixture messages are refused from mutating DAG."""
        evidence = CrossKernelEvidence(
            origin_node_id="node-01",
            origin_kernel_id="kernel-1",
            origin_boot_id=b"\x01" * 16,
            work_identity=b"\xaa" * 32,
            receipt=self.valid_receipt,
            event_type="EXEC_VIOLATION",
            origin_pid=1000,
            origin_comm="fake_event",
            origin_birth_ns=4_000_000,
            target_node_id="node-02",
            target_ip="10.200.1.2",
            target_port=80,
            ringbuf_drop_counter=0,
            synthetic_flag=True,  # Synthetic!
        )

        with self.assertRaises(RemoteProjectionError) as ctx:
            self.graph.project_remote_evidence(evidence)
        self.assertEqual(ctx.exception.code, "ERR_SYNTHETIC_MUTATION_DENIED")

    def test_cycle_detection_and_rollback(self):
        """Test that cycle-inducing edges are rejected and rolled back."""
        evidence = CrossKernelEvidence(
            origin_node_id="node-01",
            origin_kernel_id="kernel-1",
            origin_boot_id=b"\x01" * 16,
            work_identity=b"\xaa" * 32,
            receipt=self.valid_receipt,
            event_type="SOCKET_CONNECT",
            origin_pid=7070,
            origin_comm="service_client",
            origin_birth_ns=5_000_000,
            target_node_id="node-02",
            target_ip="10.200.1.2",
            target_port=9000,
            ringbuf_drop_counter=0,
            synthetic_flag=False,
        )
        proc_id = self.graph.project_remote_evidence(evidence)
        endpoint_id = "endpoint:10.200.1.2:9000"

        # Edge proc -> endpoint already exists.
        # Now try to add backward edge endpoint -> proc (would create a cycle!)
        cycle_edge = GraphEdge(
            source=endpoint_id,
            target=proc_id,
            edge_type=EdgeType.SERVICE_DEPENDENCE,
        )
        with self.assertRaises(AcyclicGraphError):
            self.graph._add_edge(cycle_edge)

        # Graph remains acyclic after rejection
        self.assertTrue(self.graph.verify_acyclic())


if __name__ == "__main__":
    unittest.main()
