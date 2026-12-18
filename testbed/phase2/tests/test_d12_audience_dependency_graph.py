# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for D12/M4 Generic Bounded State and Dependency Projection.
"""

from __future__ import annotations

import os
import sys
import unittest

guest_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../guest"))
if guest_dir not in sys.path:
    sys.path.insert(0, guest_dir)

from d12_audience_dependency_graph import (
    AudienceDependencyGraph,
    AudienceGraphNode,
    AudienceGraphEdge,
    GraphPlane,
    NodeType,
    EdgeType,
    StateRisk,
    MAX_GRAPH_NODES,
)


class TestD12AudienceDependencyGraph(unittest.TestCase):
    def setUp(self):
        self.graph = AudienceDependencyGraph("test-run-d12-m4")

    def test_multi_plane_separation(self):
        # 1. Lineage plane
        anchor_id = self.graph.add_admitted_workload_anchor("node-01", 1001, "/bin/worker", "kargus-demo.slice", 1000)
        self.assertIn(anchor_id, self.graph.nodes)
        self.assertEqual(self.graph.nodes[anchor_id].plane, GraphPlane.LINEAGE)

        # 2. Actual Resource plane (exec & file)
        p_exec = self.graph.ingest_observation_event({
            "event_type": "PROCESS_EXEC",
            "node_id": "node-01",
            "pid": 1001,
            "path": "/bin/worker",
            "timestamp_ns": 1010,
        })
        f_open = self.graph.ingest_observation_event({
            "event_type": "FILE_OPEN",
            "node_id": "node-01",
            "pid": 1001,
            "path": "etc/config.json",
            "flags": "O_RDONLY",
            "timestamp_ns": 1020,
        })
        self.assertIn(GraphPlane.ACTUAL_RESOURCE, self.graph.nodes_by_plane)
        self.assertTrue(len(self.graph.nodes_by_plane[GraphPlane.ACTUAL_RESOURCE]) >= 1)

        # 3. Declared plane
        self.graph.add_declared_service_dependency("auth-service", "db-service", 5432)
        self.assertIn("svc://auth-service", self.graph.nodes)
        self.assertEqual(self.graph.nodes["svc://auth-service"].plane, GraphPlane.DECLARED_SERVICE)

        # Planes remain strictly disjoint in edge categorization
        lineage_edges = self.graph.edges_by_plane[GraphPlane.LINEAGE]
        actual_edges = self.graph.edges_by_plane[GraphPlane.ACTUAL_RESOURCE]
        declared_edges = self.graph.edges_by_plane[GraphPlane.DECLARED_SERVICE]

        self.assertTrue(all(e.plane == GraphPlane.LINEAGE for e in lineage_edges))
        self.assertTrue(all(e.plane == GraphPlane.ACTUAL_RESOURCE for e in actual_edges))
        self.assertTrue(all(e.plane == GraphPlane.DECLARED_SERVICE for e in declared_edges))

    def test_plane_contradiction_detection(self):
        # Declare dependency from svc-a to svc-b
        self.graph.add_declared_service_dependency("svc-a", "svc-b", 8080)

        # Actual observed socket: proc in svc-a connects to undeclared rogue endpoint 10.99.99.1:9999
        self.graph.add_node(AudienceGraphNode(
            id="proc://node-01/5001",
            node_type=NodeType.PROCESS,
            node_id="node-01",
            plane=GraphPlane.LINEAGE,
        ))
        self.graph.ingest_observation_event({
            "event_type": "SOCKET_CONNECT",
            "node_id": "node-01",
            "pid": 5001,
            "dest_ip": "10.99.99.1",
            "dest_port": 9999,
            "timestamp_ns": 2000,
        })

        contradictions = self.graph.detect_plane_contradictions()
        types = [c.contradiction_type for c in contradictions]

        # Must report UNDECLARED_EGRESS for the rogue connect
        self.assertIn("UNDECLARED_EGRESS", types)
        # Must report DECLARED_INACTIVE for the unused svc-a -> svc-b dependency
        self.assertIn("DECLARED_INACTIVE", types)

        # Underlying planes are not destroyed
        self.assertTrue(len(self.graph.edges_by_plane[GraphPlane.DECLARED_SERVICE]) > 0)
        self.assertTrue(len(self.graph.edges_by_plane[GraphPlane.ACTUAL_RESOURCE]) > 0)

    def test_acyclic_kahn_verification_and_cycle_rejection(self):
        # Add 3 nodes in LINEAGE
        self.graph.add_node(AudienceGraphNode("n1", NodeType.PROCESS, "node-01", GraphPlane.LINEAGE))
        self.graph.add_node(AudienceGraphNode("n2", NodeType.PROCESS, "node-01", GraphPlane.LINEAGE))
        self.graph.add_node(AudienceGraphNode("n3", NodeType.PROCESS, "node-01", GraphPlane.LINEAGE))

        # n1 -> n2 -> n3
        self.assertTrue(self.graph.add_edge(AudienceGraphEdge("n1", "n2", EdgeType.FORKS_PROCESS, GraphPlane.LINEAGE)))
        self.assertTrue(self.graph.add_edge(AudienceGraphEdge("n2", "n3", EdgeType.FORKS_PROCESS, GraphPlane.LINEAGE)))
        self.assertTrue(self.graph.verify_acyclic_kahn(GraphPlane.LINEAGE))

        # Attempt to add back-edge n3 -> n1 (would form a cycle!)
        added = self.graph.add_edge(AudienceGraphEdge("n3", "n1", EdgeType.FORKS_PROCESS, GraphPlane.LINEAGE))
        self.assertFalse(added)  # Edge must be rejected
        self.assertTrue(self.graph.verify_acyclic_kahn(GraphPlane.LINEAGE))

    def test_missing_ancestry_maps_to_uncertainty_node(self):
        # Observation from child pid 7002 whose parent 7001 was never observed
        self.graph.ingest_observation_event({
            "event_type": "PROCESS_EXEC",
            "node_id": "node-01",
            "pid": 7002,
            "ppid": 7001,
            "path": "bin/mystery",
            "timestamp_ns": 5000,
        })

        self.assertIn(7001, self.graph.missing_ancestry_map)
        uncert_id = self.graph.missing_ancestry_map[7001]
        self.assertIn(uncert_id, self.graph.nodes)
        self.assertEqual(self.graph.nodes[uncert_id].node_type, NodeType.UNCERTAINTY)
        self.assertEqual(self.graph.nodes[uncert_id].plane, GraphPlane.INFERRED_UNKNOWN)

    def test_bounded_causal_lineage_traversal(self):
        # Create a linear chain of 20 nodes
        for i in range(20):
            self.graph.add_node(AudienceGraphNode(f"p_{i}", NodeType.PROCESS, "node-01", GraphPlane.LINEAGE))
            if i > 0:
                self.graph.add_edge(AudienceGraphEdge(f"p_{i-1}", f"p_{i}", EdgeType.FORKS_PROCESS, GraphPlane.LINEAGE))

        # Traversal with max_depth=5
        lineage_5 = self.graph.query_causal_lineage("p_0", max_depth=5)
        self.assertEqual(len(lineage_5), 5)
        self.assertEqual(lineage_5, [f"p_{i}" for i in range(1, 6)])

    def test_canonical_digest_reproducibility(self):
        self.graph.add_admitted_workload_anchor("node-01", 1001, "/bin/app", "kargus.slice", 100)
        digest1 = self.graph.compute_canonical_digest()
        digest2 = self.graph.compute_canonical_digest()
        self.assertEqual(digest1, digest2)
        self.assertEqual(len(digest1), 64)


if __name__ == "__main__":
    unittest.main()
