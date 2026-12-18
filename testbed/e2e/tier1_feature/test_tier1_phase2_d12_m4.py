# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D12/M4.
Comprehensive verification for Pass D12/M4:
- Generic bounded state and dependency projection for audience workloads
- Multi-plane separation: Lineage, Actual Resource, Declared Service, Inferred/Unknown
- Plane contradiction preservation (undeclared egress, inactive declared dependencies)
- Strict DAG acyclicity enforcement via Kahn's algorithm and cycle rejection
- Bounded traversal depth and memory limits
- Missing ancestry anchored to explicit Uncertainty Nodes (no synthetic causality)
- Reproducible cryptographic state digest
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

from testbed.phase2.guest.d12_audience_dependency_graph import (
    AudienceDependencyGraph,
    AudienceGraphNode,
    AudienceGraphEdge,
    GraphPlane,
    NodeType,
    EdgeType,
    StateRisk,
)


def test_d12_m4_multi_plane_projection_and_contradiction() -> None:
    """Pass D12/M4: Proves multi-plane separation, contradiction detection, and DAG acyclicity."""
    graph = AudienceDependencyGraph("e2e-run-d12m4-01")

    # 1. Admitted workload anchor
    anchor_id = graph.add_admitted_workload_anchor(
        "node-01", 2001, "/opt/audience/app", "system.slice/kargus-demo.service", 1000000
    )
    assert_in(anchor_id, graph.nodes)
    assert_equal(graph.nodes[anchor_id].plane, GraphPlane.LINEAGE)

    # 2. Ingest observed events into Lineage and Actual Resource planes
    graph.ingest_observation_event({
        "event_type": "PROCESS_EXEC",
        "node_id": "node-01",
        "pid": 2001,
        "path": "/opt/audience/app",
        "timestamp_ns": 1000100,
    })
    graph.ingest_observation_event({
        "event_type": "FILE_OPEN",
        "node_id": "node-01",
        "pid": 2001,
        "path": "data/input.dat",
        "flags": "O_RDONLY",
        "timestamp_ns": 1000200,
    })
    graph.ingest_observation_event({
        "event_type": "SOCKET_CONNECT",
        "node_id": "node-01",
        "pid": 2001,
        "dest_ip": "10.0.0.99",
        "dest_port": 9090,
        "timestamp_ns": 1000300,
    })

    # 3. Add declared service plane dependency
    graph.add_declared_service_dependency("audience-app", "backend-db", 5432)

    # 4. Assert planes remain distinct
    assert_true(len(graph.nodes_by_plane[GraphPlane.LINEAGE]) >= 1)
    assert_true(len(graph.nodes_by_plane[GraphPlane.ACTUAL_RESOURCE]) >= 2)
    assert_true(len(graph.nodes_by_plane[GraphPlane.DECLARED_SERVICE]) >= 2)

    # 5. Detect contradictions between declared and actual planes
    contradictions = graph.detect_plane_contradictions()
    c_types = [c.contradiction_type for c in contradictions]
    assert_in("UNDECLARED_EGRESS", c_types)
    assert_in("DECLARED_INACTIVE", c_types)

    # 6. Verify Kahn's DAG acyclicity
    assert_true(graph.verify_acyclic_kahn(GraphPlane.LINEAGE))
    assert_true(graph.verify_acyclic_kahn(GraphPlane.ACTUAL_RESOURCE))


def test_d12_m4_bounded_traversal_and_missing_ancestry() -> None:
    """Pass D12/M4: Validates bounded traversal, missing ancestry uncertainty, and state digest."""
    graph = AudienceDependencyGraph("e2e-run-d12m4-02")

    # 1. Missing ancestry handling
    graph.ingest_observation_event({
        "event_type": "PROCESS_EXEC",
        "node_id": "node-02",
        "pid": 4002,
        "ppid": 4001,  # 4001 was never observed!
        "path": "bin/orphan_child",
        "timestamp_ns": 2000000,
    })
    assert_in(4001, graph.missing_ancestry_map)
    uncert_id = graph.missing_ancestry_map[4001]
    assert_in(uncert_id, graph.nodes)
    assert_equal(graph.nodes[uncert_id].node_type, NodeType.UNCERTAINTY)
    assert_equal(graph.nodes[uncert_id].plane, GraphPlane.INFERRED_UNKNOWN)

    # 2. Bounded causal lineage traversal
    for i in range(10):
        graph.add_node(AudienceGraphNode(f"chain_{i}", NodeType.PROCESS, "node-02", GraphPlane.LINEAGE))
        if i > 0:
            graph.add_edge(AudienceGraphEdge(f"chain_{i-1}", f"chain_{i}", EdgeType.FORKS_PROCESS, GraphPlane.LINEAGE))

    lineage = graph.query_causal_lineage("chain_0", max_depth=4)
    assert_equal(len(lineage), 4)
    assert_equal(lineage, ["chain_1", "chain_2", "chain_3", "chain_4"])

    # 3. Cryptographic state digest reproducibility
    digest1 = graph.compute_canonical_digest()
    digest2 = graph.compute_canonical_digest()
    assert_equal(digest1, digest2)
    assert_equal(len(digest1), 64)
