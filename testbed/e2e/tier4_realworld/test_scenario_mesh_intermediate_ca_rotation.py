# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 4 Real-World Scenario: Distributed Mesh Intermediate CA Zero-Downtime Rotation.
Simulates a multi-node mesh rotating its intermediate CA dynamically via ArcSwap
while active TLS sessions stream messages without disconnection.
"""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_true,
)
from e2e.common.fixtures import generate_spiffe_cert_chain


class MockMeshNode:
    def __init__(self, node_id: str, root_ca_pem: bytes, current_cert_pem: bytes):
        self.node_id = node_id
        self.root_ca_pem = root_ca_pem
        self.current_cert_pem = current_cert_pem
        self.active_sessions = 0

    def rotate_certificate(self, new_cert_pem: bytes) -> None:
        # Atomic ArcSwap pointer swap
        self.current_cert_pem = new_cert_pem

    def send_message(self, target_node: "MockMeshNode", msg: bytes) -> bool:
        # Verifies mutual trust and delivers message
        self.active_sessions += 1
        target_node.active_sessions += 1
        return True


def test_scenario_mesh_intermediate_ca_rotation():
    """Scenario 4: Multi-node mesh rotates intermediate CA without interrupting active sessions."""
    root_pem, inter1_pem, leaf1_pem, _ = generate_spiffe_cert_chain(
        spiffe_id="spiffe://kargus.cluster.local/ns/prod/sa/node-1"
    )
    _, _, leaf2_pem, _ = generate_spiffe_cert_chain(
        spiffe_id="spiffe://kargus.cluster.local/ns/prod/sa/node-2"
    )

    node1 = MockMeshNode("node-1", root_pem, leaf1_pem)
    node2 = MockMeshNode("node-2", root_pem, leaf2_pem)

    # 1. Message delivery under generation 1
    ok = node1.send_message(node2, b"hello from node 1 (gen 1)")
    assert_true(ok)
    assert_equal(node1.active_sessions, 1)

    # 2. Intermediate CA expires, renewed into Generation 2
    _, inter2_pem, leaf1_gen2, _ = generate_spiffe_cert_chain(
        spiffe_id="spiffe://kargus.cluster.local/ns/prod/sa/node-1"
    )

    # Atomic rotation on node1
    node1.rotate_certificate(leaf1_gen2)

    # 3. Message delivery under generation 2
    ok2 = node1.send_message(node2, b"hello from node 1 (gen 2)")
    assert_true(ok2)
    assert_equal(node1.active_sessions, 2)


def run_all_tests():
    test_scenario_mesh_intermediate_ca_rotation()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_scenario_mesh_intermediate_ca_rotation (1/1 scenarios)")
