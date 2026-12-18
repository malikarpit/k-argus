# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D12/M2.
Comprehensive verification for Pass D12/M2:
- Eligible original remote evidence projection into multi-kernel causal DAG
- Cross-kernel service dependency tracking and causal blast-radius propagation
- Degraded / ringbuffer drop telemetry preservation (explicit UNKNOWN node, zero fabrication)
- Refusal of unverified remote evidence or synthetic fixtures (INV-REMOTE-ELIGIBILITY)
- Acyclicity invariant validation and rollback across cross-kernel edges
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


def test_d12_m2_eligible_original_remote_evidence_projection() -> None:
    """Pass D12/M2: Proves genuine remote evidence projection, cross-kernel DAG, and blast radius."""
    graph = CrossKernelIncidentGraph(local_node_id="node-02", local_kernel_id="kernel-2")
    valid_receipt = MeshReceipt(
        outcome=ReceiptOutcome.RETAINED,
        reason=ReceiptReason.NONE,
        receiver_boot_id=b"\x02" * 16,
        work_identity=b"\xaa" * 32,
        request_digest=b"\xbb" * 32,
    )

    evidence = CrossKernelEvidence(
        origin_node_id="node-01",
        origin_kernel_id="kernel-1",
        origin_boot_id=b"\x01" * 16,
        work_identity=b"\xaa" * 32,
        receipt=valid_receipt,
        event_type="EXEC_VIOLATION",
        origin_pid=4242,
        origin_comm="exploit_runner",
        origin_birth_ns=1_000_000,
        target_node_id="node-02",
        target_ip="10.200.1.2",
        target_port=8443,
        ringbuf_drop_counter=0,
        synthetic_flag=False,
    )

    # 1. Project remote evidence
    root_id = graph.project_remote_evidence(evidence)
    assert_in(root_id, graph.nodes)
    assert_equal(graph.nodes[root_id].risk_state, StateRisk.COMPROMISED)

    # 2. Target endpoint created on local node
    target_id = "endpoint:10.200.1.2:8443"
    assert_in(target_id, graph.nodes)
    assert_equal(graph.nodes[target_id].risk_state, StateRisk.SUSPICIOUS)

    # 3. Graph remains strictly acyclic
    assert_true(graph.verify_acyclic())

    # 4. Blast radius calculation traverses cross-kernel edge
    blast = graph.compute_blast_radius(root_id)
    assert_in(target_id, blast)
    assert_in(root_id, blast)


def test_d12_m2_degraded_indicator_and_unverified_refusal() -> None:
    """Pass D12/M2: Validates degraded indicator preservation and refusal of unverified/synthetic evidence."""
    graph = CrossKernelIncidentGraph(local_node_id="node-02", local_kernel_id="kernel-2")
    valid_receipt = MeshReceipt(
        outcome=ReceiptOutcome.RETAINED,
        reason=ReceiptReason.NONE,
        receiver_boot_id=b"\x02" * 16,
        work_identity=b"\xaa" * 32,
        request_digest=b"\xbb" * 32,
    )

    # 1. Degraded indicator preservation
    degraded_ev = CrossKernelEvidence(
        origin_node_id="node-01",
        origin_kernel_id="kernel-1",
        origin_boot_id=b"\x01" * 16,
        work_identity=b"\xaa" * 32,
        receipt=valid_receipt,
        event_type="SOCKET_CONNECT",
        origin_pid=5000,
        origin_comm="client_daemon",
        origin_birth_ns=2_000_000,
        target_node_id="node-02",
        target_ip="10.200.1.2",
        target_port=80,
        ringbuf_drop_counter=15,  # 15 drops!
        synthetic_flag=False,
    )
    graph.project_remote_evidence(degraded_ev)

    degraded_nodes = [
        n for n in graph.nodes.values()
        if n.node_type == NodeType.UNKNOWN and "DEGRADED" in n.label
    ]
    assert_equal(len(degraded_nodes), 1)
    assert_in("loss=15", degraded_nodes[0].label)

    # 2. Unverified receipt refusal
    unverified_receipt = MeshReceipt(
        outcome=ReceiptOutcome.REJECTED,
        reason=ReceiptReason.INVALID,
        receiver_boot_id=b"\x02" * 16,
        work_identity=b"\x99" * 32,
        request_digest=b"\x88" * 32,
    )
    invalid_ev = CrossKernelEvidence(
        origin_node_id="node-01",
        origin_kernel_id="kernel-1",
        origin_boot_id=b"\x01" * 16,
        work_identity=b"\x99" * 32,
        receipt=unverified_receipt,
        event_type="EXEC_VIOLATION",
        origin_pid=6000,
        origin_comm="bad_runner",
        origin_birth_ns=3_000_000,
        target_node_id="node-02",
        target_ip="10.200.1.2",
        target_port=443,
        ringbuf_drop_counter=0,
        synthetic_flag=False,
    )
    unverified_refused = False
    try:
        graph.project_remote_evidence(invalid_ev)
    except RemoteProjectionError as e:
        unverified_refused = True
        assert_equal(e.code, "ERR_UNVERIFIED_REMOTE_EVIDENCE")
    assert_true(unverified_refused)

    # 3. Synthetic fixture refusal
    synth_ev = CrossKernelEvidence(
        origin_node_id="node-01",
        origin_kernel_id="kernel-1",
        origin_boot_id=b"\x01" * 16,
        work_identity=b"\xaa" * 32,
        receipt=valid_receipt,
        event_type="EXEC_VIOLATION",
        origin_pid=7000,
        origin_comm="fake",
        origin_birth_ns=4_000_000,
        target_node_id="node-02",
        target_ip="10.200.1.2",
        target_port=80,
        ringbuf_drop_counter=0,
        synthetic_flag=True,
    )
    synthetic_refused = False
    try:
        graph.project_remote_evidence(synth_ev)
    except RemoteProjectionError as e:
        synthetic_refused = True
        assert_equal(e.code, "ERR_SYNTHETIC_MUTATION_DENIED")
    assert_true(synthetic_refused)

    # 4. Cycle rejection
    proc_id = "proc:kernel-1:5000:2000000"
    endpoint_id = "endpoint:10.200.1.2:80"
    cycle_edge = GraphEdge(
        source=endpoint_id,
        target=proc_id,
        edge_type=EdgeType.SERVICE_DEPENDENCE,
    )
    cycle_refused = False
    try:
        graph._add_edge(cycle_edge)
    except AcyclicGraphError:
        cycle_refused = True
    assert_true(cycle_refused)
    assert_true(graph.verify_acyclic())
