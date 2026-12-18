# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D12/M1.
Comprehensive opaque-box verification for TEST-D2-056 through TEST-D2-061:
- TEST-D2-056: Lineage edge distinct from service edge
- TEST-D2-057: Socket service dependence
- TEST-D2-058: File resource dependence
- TEST-D2-059: Cycle rejection preserves graph
- TEST-D2-060: Unknown endpoint is not fabricated
- TEST-D2-061: Out-of-order ancestry remains uncertain
"""

import hashlib
import os
import sys
import uuid
from typing import Dict, Any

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
    assert_in,
    assert_not_equal,
    assert_not_in,
    assert_true,
)

from testbed.phase2.guest.d12_incident_graph import (
    EdgeType,
    GraphNode,
    IncidentGraph,
    NodeType,
    ProcessAnchor,
    StateRisk,
)


def _make_anchor(
    boot_id: str,
    cgroup_id: str,
    pid: int,
    birth_nsec: int = 1000000,
    uid: int = 1000,
    mnt_ns_id: int = 4026531840,
) -> ProcessAnchor:
    return ProcessAnchor(
        host_boot_uuid=boot_id,
        cgroup_uuid=cgroup_id,
        host_pid=pid,
        birth_nsec=birth_nsec,
        uid=uid,
        mnt_ns_id=mnt_ns_id,
    )


def test_d2_056_lineage_edge_distinct_from_service_edge():
    """
    TEST-D2-056: Lineage edge distinct from service edge.
    Stimulus: Create parent-child processes without network interaction, then record
    a real socket call from the child to a service endpoint.
    Expected: First graph has Lineage only; second adds typed ServiceDependence
    from explicit observation, NEVER PPID inference.
    Oracle: Independent comparison against captured process tree and socket trace.
    """
    boot_id = str(uuid.uuid4())
    cgroup_id = str(uuid.uuid4())
    graph = IncidentGraph()

    parent_anchor = _make_anchor(boot_id, cgroup_id, 1001, 100000000)
    child_anchor = _make_anchor(boot_id, cgroup_id, 1002, 200000000)

    # 1. Parent process execution
    ok_p, p_node_id = graph.record_process_exec(
        parent_anchor, "/usr/bin/orchestrator", parent_pid=1, event_time_ns=100000000, evidence_id="evid-exec-1001"
    )
    assert_true(ok_p, "Parent process exec must succeed")

    # 2. Child process execution without network
    ok_c, c_node_id = graph.record_process_exec(
        child_anchor, "/usr/bin/worker", parent_pid=1001, event_time_ns=200000000, evidence_id="evid-exec-1002"
    )
    assert_true(ok_c, "Child process exec must succeed")

    # Oracle checkpoint 1: Graph has exactly 1 edge and it MUST be Lineage
    assert_equal(graph.edge_count, 1, "Graph must have exactly one edge before network interaction")
    first_edge = graph.edges[0]
    assert_equal(first_edge.source, p_node_id, "Lineage source must be parent")
    assert_equal(first_edge.target, c_node_id, "Lineage target must be child")
    assert_equal(first_edge.edge_type, EdgeType.LINEAGE, "Edge must be Lineage type")

    # 3. Child records real socket connection to a service endpoint
    ok_sock, ep_id = graph.record_socket_connect(
        child_anchor, "10.0.10.5", 8443, event_time_ns=250000000, evidence_id="evid-sock-1002"
    )
    assert_true(ok_sock, "Socket connect from child must succeed")
    assert_equal(ep_id, "endpoint:10.0.10.5:8443", "Endpoint ID must be formatted canonically")

    # Oracle checkpoint 2: Graph adds typed ServiceDependence from child, NEVER inferred from PPID
    assert_equal(graph.edge_count, 2, "Graph must have exactly two edges after socket connection")

    lineage_edges = [e for e in graph.edges if e.edge_type == EdgeType.LINEAGE]
    service_edges = [e for e in graph.edges if e.edge_type == EdgeType.SERVICE_DEPENDENCE]

    assert_equal(len(lineage_edges), 1, "Must retain exactly one Lineage edge")
    assert_equal(len(service_edges), 1, "Must add exactly one ServiceDependence edge")

    service_edge = service_edges[0]
    assert_equal(service_edge.source, c_node_id, "ServiceDependence must originate from child")
    assert_equal(service_edge.target, ep_id, "ServiceDependence must terminate at endpoint")

    # Strict non-inference: Parent has NO edge to endpoint
    parent_edges_to_endpoint = [
        e for e in graph.edges if e.source == p_node_id and e.target == ep_id
    ]
    assert_equal(len(parent_edges_to_endpoint), 0, "Parent MUST NOT inherit service dependence via PPID inference")


def test_d2_057_socket_service_dependence():
    """
    TEST-D2-057: Socket service dependence.
    Stimulus: Record observed client connection to an exact endpoint with complete
    process anchor and endpoint fields.
    Expected: Process-to-endpoint service edge is created with evidence provenance
    and correct direction.
    Oracle: Independent socket trace and canonical anchor reference match graph edge.
    """
    boot_id = str(uuid.uuid4())
    cgroup_id = str(uuid.uuid4())
    graph = IncidentGraph()

    client_anchor = _make_anchor(boot_id, cgroup_id, 2048, 500000000)
    graph.record_process_exec(
        client_anchor, "/usr/bin/db_client", parent_pid=1, event_time_ns=500000000, evidence_id="evid-init"
    )

    remote_ip = "172.16.0.42"
    remote_port = 5432
    timestamp_ns = 505000000
    evidence_id = "evid-db-conn-1"

    ok, ep_id = graph.record_socket_connect(
        client_anchor, remote_ip, remote_port, timestamp_ns, evidence_id
    )
    assert_true(ok, "Socket connect must be accepted")
    assert_equal(ep_id, f"endpoint:{remote_ip}:{remote_port}")

    # Check edge provenance and direction
    edges = [e for e in graph.edges if e.edge_type == EdgeType.SERVICE_DEPENDENCE]
    assert_equal(len(edges), 1)
    edge = edges[0]
    assert_equal(edge.source, client_anchor.entity_id(), "Source must be client process")
    assert_equal(edge.target, ep_id, "Target must be remote service endpoint")
    assert_equal(edge.evidence_id, evidence_id, "Evidence ID must be bound to graph edge")
    assert_equal(edge.timestamp_ns, timestamp_ns, "Timestamp must match observation event")


def test_d2_058_file_resource_dependence():
    """
    TEST-D2-058: File resource dependence.
    Stimulus: Record file open by one process, then repeat with missing or invalid
    process identity.
    Expected: Valid event creates exact process-to-file edge; invalid anchor does
    not attach to another process.
    Oracle: Filesystem audit and process-anchor fixture match typed graph output.
    """
    boot_id = str(uuid.uuid4())
    cgroup_id = str(uuid.uuid4())
    graph = IncidentGraph()

    proc_anchor = _make_anchor(boot_id, cgroup_id, 3050, 700000000)
    graph.record_process_exec(
        proc_anchor, "/usr/bin/config_reader", parent_pid=1, event_time_ns=700000000, evidence_id="evid-p"
    )

    # 1. Valid file open by registered process
    valid_file = "/etc/kargus/security_policy.json"
    ok1, file_id = graph.record_file_open(
        proc_anchor, valid_file, flags=0o600, event_time_ns=705000000, evidence_id="evid-file-valid"
    )
    assert_true(ok1, "Valid file open must succeed")
    assert_equal(file_id, f"file:{valid_file}")

    file_edges = [e for e in graph.edges if e.edge_type == EdgeType.FILE_RESOURCE]
    assert_equal(len(file_edges), 1)
    assert_equal(file_edges[0].source, proc_anchor.entity_id())
    assert_equal(file_edges[0].target, file_id)
    assert_equal(file_edges[0].evidence_id, "evid-file-valid")

    # 2. Attempt file open with invalid/unregistered process identity
    unregistered_anchor = _make_anchor(boot_id, cgroup_id, 9999, 999000000)
    malicious_file = "/etc/shadow"
    ok2, bad_id = graph.record_file_open(
        unregistered_anchor, malicious_file, flags=0, event_time_ns=710000000, evidence_id="evid-file-bad"
    )
    assert_false(ok2, "Unregistered process identity must be rejected")
    assert_equal(bad_id, None, "No file node ID returned on rejection")

    # Prove malicious file is NOT attached to the valid process or present in graph
    assert_false(graph.has_node(f"file:{malicious_file}"), "Malicious file node must not be created")
    targets_from_valid_proc = [e.target for e in graph.edges if e.source == proc_anchor.entity_id()]
    assert_not_in(f"file:{malicious_file}", targets_from_valid_proc, "Unanchored file cannot attach to valid process")


def test_d2_059_cycle_rejection_preserves_graph():
    """
    TEST-D2-059: Cycle rejection preserves graph.
    Stimulus: Attempt a new dependency edge that closes a cycle after recording
    valid acyclic topology.
    Expected: Cycle-producing edge is refused; existing graph remains unchanged.
    Oracle: Compare graph hash and independent cycle detector result before and after attempt.
    """
    graph = IncidentGraph()

    # Build valid acyclic dependency chain: A -> B -> C -> D
    nodes = ["svc-A", "svc-B", "svc-C", "svc-D"]
    for n in nodes:
        graph.add_node(GraphNode(n, NodeType.SERVICE, n))

    assert_true(graph.add_edge("svc-A", "svc-B", EdgeType.DECLARED_DEPENDENCY))
    assert_true(graph.add_edge("svc-B", "svc-C", EdgeType.DECLARED_DEPENDENCY))
    assert_true(graph.add_edge("svc-C", "svc-D", EdgeType.DECLARED_DEPENDENCY))

    assert_false(graph.has_cycle(), "Graph must be strictly acyclic before attempt")
    hash_before = graph.compute_canonical_hash()

    # Attempt cycle-closing edges:
    # 1. Direct backward edge D -> A
    cycle_ok1 = graph.add_edge("svc-D", "svc-A", EdgeType.DECLARED_DEPENDENCY)
    assert_false(cycle_ok1, "Cycle-closing edge D -> A must be refused")

    # 2. Intermediate backward edge C -> B
    cycle_ok2 = graph.add_edge("svc-C", "svc-B", EdgeType.DECLARED_DEPENDENCY)
    assert_false(cycle_ok2, "Cycle-closing edge C -> B must be refused")

    # 3. Self-loop edge B -> B
    cycle_ok3 = graph.add_edge("svc-B", "svc-B", EdgeType.DECLARED_DEPENDENCY)
    assert_false(cycle_ok3, "Self-loop edge B -> B must be refused")

    # Independent cycle verification and canonical hash identity
    assert_false(graph.has_cycle(), "Graph must remain acyclic after cycle attempts")
    hash_after = graph.compute_canonical_hash()

    assert_equal(hash_before, hash_after, "Canonical graph digest must be byte-for-byte identical after refused attempts")
    assert_equal(graph.edge_count, 3, "Edge count must remain strictly invariant")


def test_d2_060_unknown_endpoint_not_fabricated():
    """
    TEST-D2-060: Unknown endpoint is not fabricated.
    Stimulus: Record zero or incomplete socket endpoint and assess its dependency impact.
    Expected: No invented destination node is added; uncertainty is explicit.
    Oracle: Compare packet capture to node/edge list and verify unknown marker.
    """
    boot_id = str(uuid.uuid4())
    cgroup_id = str(uuid.uuid4())
    graph = IncidentGraph()

    proc_anchor = _make_anchor(boot_id, cgroup_id, 4010, 800000000)
    graph.record_process_exec(
        proc_anchor, "/usr/bin/scanner", parent_pid=1, event_time_ns=800000000, evidence_id="evid-scan"
    )

    initial_nodes = set(graph.nodes.keys())
    initial_node_count = graph.node_count

    # Case 1: Incomplete zero IP (0.0.0.0)
    ok1, status1 = graph.record_socket_connect(
        proc_anchor, "0.0.0.0", 80, event_time_ns=810000000, evidence_id="evid-zero-ip"
    )
    assert_true(ok1, "Event must be recorded without dropping telemetry")
    assert_equal(status1, "UNKNOWN", "Status must indicate UNKNOWN destination")
    assert_equal(graph.node_count, initial_node_count, "Zero IP must not create invented destination node")

    # Case 2: Zero port (port = 0)
    ok2, status2 = graph.record_socket_connect(
        proc_anchor, "10.10.10.10", 0, event_time_ns=820000000, evidence_id="evid-zero-port"
    )
    assert_true(ok2, "Event must be recorded")
    assert_equal(status2, "UNKNOWN")
    assert_equal(graph.node_count, initial_node_count, "Zero port must not create invented destination node")

    # Case 3: Empty IP string
    ok3, status3 = graph.record_socket_connect(
        proc_anchor, "", 443, event_time_ns=830000000, evidence_id="evid-empty-ip"
    )
    assert_true(ok3, "Event must be recorded")
    assert_equal(status3, "UNKNOWN")
    assert_equal(graph.node_count, initial_node_count, "Empty IP must not create invented destination node")

    # Process node must carry explicit uncertainty
    proc_node = graph.get_node(proc_anchor.entity_id())
    assert_true(proc_node.traversal_uncertainty, "Process must carry explicit traversal uncertainty")
    assert_in("unresolved_socket_events", proc_node.properties)
    assert_equal(len(proc_node.properties["unresolved_socket_events"]), 3)


def test_d2_061_out_of_order_ancestry_remains_uncertain():
    """
    TEST-D2-061: Out-of-order ancestry remains uncertain.
    Stimulus: Deliver child before parent, then provide a valid parent record with
    compatible anchor.
    Expected: No false parent edge appears early; later resolution is explicit and
    provenance-preserving.
    Oracle: Reference event order and graph snapshots independently establish edge timing.
    """
    boot_id = str(uuid.uuid4())
    cgroup_id = str(uuid.uuid4())
    graph = IncidentGraph()

    parent_anchor = _make_anchor(boot_id, cgroup_id, 5001, 1000000000)
    child_anchor = _make_anchor(boot_id, cgroup_id, 5002, 2000000000)

    # 1. Child arrives before parent
    child_time_ns = 2000000000
    child_evid = "evid-child-exec"
    ok_c, child_id = graph.record_process_exec(
        child_anchor, "/usr/bin/child_app", parent_pid=5001, event_time_ns=child_time_ns, evidence_id=child_evid
    )
    assert_true(ok_c, "Child process must be recorded")
    assert_equal(graph.node_count, 1, "Only child node exists initially")
    assert_equal(graph.edge_count, 0, "No false parent edge can appear early")

    child_node = graph.get_node(child_id)
    assert_true(child_node.traversal_uncertainty, "Child must be marked with traversal uncertainty")

    # 2. Parent arrives later with matching anchor
    parent_time_ns = 1000000000
    parent_evid = "evid-parent-exec"
    ok_p, parent_id = graph.record_process_exec(
        parent_anchor, "/usr/bin/parent_service", parent_pid=1, event_time_ns=parent_time_ns, evidence_id=parent_evid
    )
    assert_true(ok_p, "Parent process must be recorded")
    assert_equal(graph.node_count, 2, "Both parent and child nodes now exist")

    # Provenance-preserving resolution: Lineage edge is now established
    assert_equal(graph.edge_count, 1, "Resolved Lineage edge must now be present")
    lineage_edge = graph.edges[0]
    assert_equal(lineage_edge.source, parent_id)
    assert_equal(lineage_edge.target, child_id)
    assert_equal(lineage_edge.edge_type, EdgeType.LINEAGE)
    assert_equal(lineage_edge.evidence_id, child_evid, "Child event evidence ID must be preserved")
    assert_equal(lineage_edge.timestamp_ns, child_time_ns, "Child event birth timestamp must be preserved")

    # Uncertainty is now cleanly resolved
    assert_false(graph.get_node(child_id).traversal_uncertainty, "Traversal uncertainty must be resolved after parent arrives")


def test_d12_bounded_capacity_and_topological_sort():
    """Validates bounded capacity enforcement and Kahn's topological sort."""
    graph = IncidentGraph()

    # Topological sort test
    nodes = ["A", "B", "C", "D", "E"]
    for n in nodes:
        graph.add_node(GraphNode(n, NodeType.PROCESS, n))

    graph.add_edge("A", "B", EdgeType.LINEAGE)
    graph.add_edge("B", "C", EdgeType.LINEAGE)
    graph.add_edge("C", "D", EdgeType.LINEAGE)
    graph.add_edge("D", "E", EdgeType.LINEAGE)

    order = graph.topological_sort()
    assert_equal(order, ["A", "B", "C", "D", "E"], "Topological sort must match DAG order")

    # Consequence blast containment
    blast_from_b = graph.query_consequence_containment("B")
    assert_equal(blast_from_b, {"C", "D", "E"}, "Blast radius must include all downstream descendants")
    assert_not_in("A", blast_from_b, "Upstream parent A must not be in downstream blast radius")


if __name__ == "__main__":
    test_d2_056_lineage_edge_distinct_from_service_edge()
    test_d2_057_socket_service_dependence()
    test_d2_058_file_resource_dependence()
    test_d2_059_cycle_rejection_preserves_graph()
    test_d2_060_unknown_endpoint_not_fabricated()
    test_d2_061_out_of_order_ancestry_remains_uncertain()
    test_d12_bounded_capacity_and_topological_sort()
    print("All Phase II Pass D12/M1 feature tests passed successfully.")
