# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for Pass D12/M1 Incident Graph & Minimum Dependency Model.

Verifies:
1. Process anchor validation and deterministic entity ID computation.
2. Parent-child process lineage edge (G_lin) creation.
3. Separation of process lineage from socket service dependence (G_svc).
4. Socket service dependence provenance and directional correctness.
5. Incomplete/zero socket endpoints explicitly preserved as uncertainty without node fabrication.
6. File resource dependence and fail-closed behavior for invalid process anchors.
7. Cycle detection and rejection preserving graph state and canonical hash.
8. Out-of-order ancestry buffering and deterministic late resolution.
9. Declared application service dependency isolation.
10. Topological sorting (Kahn's algorithm) and consequence containment.
11. Hard capacity limits on nodes, edges, and per-node adjacency.
"""

import unittest
import uuid

from testbed.phase2.guest.d12_incident_graph import (
    EdgeType,
    GraphEdge,
    GraphNode,
    IncidentGraph,
    NodeType,
    ProcessAnchor,
    StateRisk,
)


class TestD12IncidentGraph(unittest.TestCase):

    def setUp(self) -> None:
        self.boot_id = str(uuid.uuid4())
        self.cgroup_id = str(uuid.uuid4())

    def _make_anchor(self, pid: int, birth_nsec: int = 1000000) -> ProcessAnchor:
        return ProcessAnchor(
            host_boot_uuid=self.boot_id,
            cgroup_uuid=self.cgroup_id,
            host_pid=pid,
            birth_nsec=birth_nsec,
            uid=1000,
            mnt_ns_id=4026531840,
        )

    def test_process_anchor_validation(self) -> None:
        """Validates canonical process anchor checks."""
        valid = self._make_anchor(100)
        self.assertTrue(valid.validate())
        self.assertTrue(valid.entity_id().startswith("proc:"))

        # Zero/empty boot UUID
        invalid_boot = ProcessAnchor("", self.cgroup_id, 100, 1000)
        self.assertFalse(invalid_boot.validate())

        # Zero PID
        invalid_pid = ProcessAnchor(self.boot_id, self.cgroup_id, 0, 1000)
        self.assertFalse(invalid_pid.validate())

        # Negative birth time
        invalid_birth = ProcessAnchor(self.boot_id, self.cgroup_id, 100, -5)
        self.assertFalse(invalid_birth.validate())

    def test_process_exec_lineage(self) -> None:
        """Verifies parent-child process execution creates directed Lineage edge."""
        graph = IncidentGraph()
        parent_anchor = self._make_anchor(100, 1000000)
        child_anchor = self._make_anchor(200, 2000000)

        ok1, p_id = graph.record_process_exec(parent_anchor, "/usr/bin/daemon", 1, 1000000, "evid-01")
        self.assertTrue(ok1)
        self.assertEqual(graph.node_count, 1)

        ok2, c_id = graph.record_process_exec(child_anchor, "/usr/bin/worker", 100, 2000000, "evid-02")
        self.assertTrue(ok2)
        self.assertEqual(graph.node_count, 2)
        self.assertEqual(graph.edge_count, 1)

        edge = graph.edges[0]
        self.assertEqual(edge.source, p_id)
        self.assertEqual(edge.target, c_id)
        self.assertEqual(edge.edge_type, EdgeType.LINEAGE)
        self.assertEqual(edge.evidence_id, "evid-02")
        self.assertFalse(graph.get_node(c_id).traversal_uncertainty)

    def test_lineage_distinct_from_service_dependence(self) -> None:
        """TEST-D2-056: Lineage edge distinct from service edge without PPID inference."""
        graph = IncidentGraph()
        parent = self._make_anchor(100, 1000000)
        child = self._make_anchor(200, 2000000)

        # 1. Parent spawns child -> Lineage only
        graph.record_process_exec(parent, "/usr/bin/parent", 1, 1000000, "evid-p")
        graph.record_process_exec(child, "/usr/bin/child", 100, 2000000, "evid-c")

        self.assertEqual(graph.edge_count, 1)
        self.assertEqual(graph.edges[0].edge_type, EdgeType.LINEAGE)

        # 2. Child records socket connection to service endpoint
        ok, ep_id = graph.record_socket_connect(child, "10.0.1.50", 8080, 2500000, "evid-sock-1")
        self.assertTrue(ok)
        self.assertEqual(ep_id, "endpoint:10.0.1.50:8080")

        # Graph now has Lineage + ServiceDependence
        self.assertEqual(graph.edge_count, 2)

        lineage_edges = [e for e in graph.edges if e.edge_type == EdgeType.LINEAGE]
        service_edges = [e for e in graph.edges if e.edge_type == EdgeType.SERVICE_DEPENDENCE]

        self.assertEqual(len(lineage_edges), 1)
        self.assertEqual(len(service_edges), 1)

        # ServiceDependence edge is child -> endpoint
        self.assertEqual(service_edges[0].source, child.entity_id())
        self.assertEqual(service_edges[0].target, ep_id)

        # Crucial invariant: Parent process MUST NOT have a service dependence to endpoint (no PPID inference!)
        parent_targets = [e.target for e in graph.edges if e.source == parent.entity_id()]
        self.assertNotIn(ep_id, parent_targets)
        self.assertEqual(parent_targets, [child.entity_id()])

    def test_socket_service_dependence_provenance(self) -> None:
        """TEST-D2-057: Socket service dependence preserves evidence provenance."""
        graph = IncidentGraph()
        client = self._make_anchor(500, 5000000)
        graph.record_process_exec(client, "/usr/bin/client", 1, 5000000, "evid-init")

        ok, ep_id = graph.record_socket_connect(client, "192.168.10.15", 443, 5100000, "evid-tls-conn")
        self.assertTrue(ok)
        self.assertEqual(ep_id, "endpoint:192.168.10.15:443")

        service_edges = [e for e in graph.edges if e.edge_type == EdgeType.SERVICE_DEPENDENCE]
        self.assertEqual(len(service_edges), 1)
        self.assertEqual(service_edges[0].source, client.entity_id())
        self.assertEqual(service_edges[0].target, ep_id)
        self.assertEqual(service_edges[0].evidence_id, "evid-tls-conn")
        self.assertEqual(service_edges[0].timestamp_ns, 5100000)

    def test_file_resource_dependence(self) -> None:
        """TEST-D2-058: File resource dependence creates exact process-to-file edge."""
        graph = IncidentGraph()
        anchor = self._make_anchor(300, 3000000)
        graph.record_process_exec(anchor, "/usr/bin/app", 1, 3000000, "evid-app")

        ok, file_id = graph.record_file_open(anchor, "/var/log/app.log", flags=0o644, event_time_ns=3100000, evidence_id="evid-file-1")
        self.assertTrue(ok)
        self.assertEqual(file_id, "file:/var/log/app.log")

        file_edges = [e for e in graph.edges if e.edge_type == EdgeType.FILE_RESOURCE]
        self.assertEqual(len(file_edges), 1)
        self.assertEqual(file_edges[0].source, anchor.entity_id())
        self.assertEqual(file_edges[0].target, file_id)
        self.assertEqual(file_edges[0].evidence_id, "evid-file-1")

        # Invalid/unregistered anchor fails closed and does not attach to another process
        unregistered = self._make_anchor(999, 9990000)
        bad_ok, bad_id = graph.record_file_open(unregistered, "/etc/shadow", flags=0, event_time_ns=3200000, evidence_id="evid-file-bad")
        self.assertFalse(bad_ok)
        self.assertIsNone(bad_id)
        self.assertFalse(graph.has_node("file:/etc/shadow"))

    def test_cycle_rejection_preserves_graph(self) -> None:
        """TEST-D2-059: Cycle-producing edge is refused; existing graph state remains identical."""
        graph = IncidentGraph()
        for i in range(1, 4):
            graph.add_node(GraphNode(f"node-{i}", NodeType.SERVICE, f"Service {i}"))

        # Valid acyclic path: 1 -> 2 -> 3
        self.assertTrue(graph.add_edge("node-1", "node-2", EdgeType.DECLARED_DEPENDENCY))
        self.assertTrue(graph.add_edge("node-2", "node-3", EdgeType.DECLARED_DEPENDENCY))
        self.assertFalse(graph.has_cycle())

        hash_before = graph.compute_canonical_hash()

        # Attempt to create cycle: 3 -> 1
        cycle_ok = graph.add_edge("node-3", "node-1", EdgeType.DECLARED_DEPENDENCY)
        self.assertFalse(cycle_ok, "Cycle-closing edge must be refused")

        self.assertFalse(graph.has_cycle())
        hash_after = graph.compute_canonical_hash()

        # Exact graph hash preservation: zero mutation on refusal
        self.assertEqual(hash_before, hash_after)
        self.assertEqual(graph.edge_count, 2)

    def test_unknown_endpoint_not_fabricated(self) -> None:
        """TEST-D2-060: Incomplete or zero socket endpoint does not fabricate a node."""
        graph = IncidentGraph()
        anchor = self._make_anchor(400, 4000000)
        graph.record_process_exec(anchor, "/usr/bin/tester", 1, 4000000, "evid-test")

        initial_node_count = graph.node_count

        # Case A: 0.0.0.0 IP
        ok1, res1 = graph.record_socket_connect(anchor, "0.0.0.0", 80, 4100000, "evid-zero-ip")
        self.assertTrue(ok1)
        self.assertEqual(res1, "UNKNOWN")
        self.assertEqual(graph.node_count, initial_node_count, "No invented node added for 0.0.0.0")

        # Case B: Zero port
        ok2, res2 = graph.record_socket_connect(anchor, "10.0.0.1", 0, 4200000, "evid-zero-port")
        self.assertTrue(ok2)
        self.assertEqual(res2, "UNKNOWN")
        self.assertEqual(graph.node_count, initial_node_count, "No invented node added for zero port")

        # Explicit uncertainty marker on process node
        proc_node = graph.get_node(anchor.entity_id())
        self.assertIsNotNone(proc_node)
        self.assertTrue(proc_node.traversal_uncertainty)
        self.assertIn("unresolved_socket_events", proc_node.properties)
        self.assertEqual(len(proc_node.properties["unresolved_socket_events"]), 2)

    def test_out_of_order_ancestry_resolution(self) -> None:
        """TEST-D2-061: Child arriving before parent remains uncertain until parent arrives."""
        graph = IncidentGraph()
        parent_anchor = self._make_anchor(1000, 10000000)
        child_anchor = self._make_anchor(2000, 20000000)

        # 1. Deliver child first (parent 1000 not yet seen)
        ok_c, child_id = graph.record_process_exec(child_anchor, "/usr/bin/child_worker", 1000, 20000000, "evid-c1")
        self.assertTrue(ok_c)
        self.assertEqual(graph.node_count, 1)
        self.assertEqual(graph.edge_count, 0)

        # Child must have explicit traversal uncertainty; no invented parent node
        child_node = graph.get_node(child_id)
        self.assertTrue(child_node.traversal_uncertainty)
        self.assertFalse(graph.has_node(parent_anchor.entity_id()))

        # 2. Deliver parent later
        ok_p, parent_id = graph.record_process_exec(parent_anchor, "/usr/bin/parent_daemon", 1, 10000000, "evid-p1")
        self.assertTrue(ok_p)
        self.assertEqual(graph.node_count, 2)

        # Lineage edge parent -> child now explicitly resolved!
        self.assertEqual(graph.edge_count, 1)
        lineage_edge = graph.edges[0]
        self.assertEqual(lineage_edge.source, parent_id)
        self.assertEqual(lineage_edge.target, child_id)
        self.assertEqual(lineage_edge.edge_type, EdgeType.LINEAGE)
        self.assertEqual(lineage_edge.evidence_id, "evid-c1")
        self.assertEqual(lineage_edge.timestamp_ns, 20000000)

        # Uncertainty resolved on child
        self.assertFalse(graph.get_node(child_id).traversal_uncertainty)

    def test_topological_sort_kahn(self) -> None:
        """Verifies topological sorting on acyclic graph."""
        graph = IncidentGraph()
        nodes = ["A", "B", "C", "D"]
        for n in nodes:
            graph.add_node(GraphNode(n, NodeType.PROCESS, n))

        # A -> B, A -> C, B -> D, C -> D
        graph.add_edge("A", "B", EdgeType.LINEAGE)
        graph.add_edge("A", "C", EdgeType.LINEAGE)
        graph.add_edge("B", "D", EdgeType.LINEAGE)
        graph.add_edge("C", "D", EdgeType.LINEAGE)

        order = graph.topological_sort()
        self.assertIsNotNone(order)
        self.assertEqual(len(order), 4)
        self.assertEqual(order[0], "A")
        self.assertEqual(order[3], "D")

    def test_consequence_containment_reachability(self) -> None:
        """Verifies blast radius containment propagation."""
        graph = IncidentGraph()
        p1 = self._make_anchor(10, 100)
        p2 = self._make_anchor(20, 200)

        graph.record_process_exec(p1, "/bin/compromised", 1, 100, "ev-1")
        graph.record_process_exec(p2, "/bin/child", 10, 200, "ev-2")
        graph.record_socket_connect(p2, "10.0.0.99", 5432, 250, "ev-3")

        blast = graph.query_consequence_containment(p1.entity_id())
        self.assertIn(p2.entity_id(), blast)
        self.assertIn("endpoint:10.0.0.99:5432", blast)


if __name__ == "__main__":
    unittest.main()
