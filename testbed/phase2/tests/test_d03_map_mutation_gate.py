# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for D03/M3 Shared Kernel Attribution and Narrow Map Mutation Gate.
"""

import time
import unittest

from testbed.phase2.guest.d03_map_mutation_gate import (
    CGroupToNodeRouter,
    EvidenceDiversityEvaluator,
    MapMutationRefusal,
    NarrowIndependentMapWriteGate,
    RingBufferVmOwner,
)


class TestD03MapMutationGate(unittest.TestCase):
    def setUp(self):
        self.tag = "abc12345"
        self.gate = NarrowIndependentMapWriteGate(self.tag)
        self.router = self.gate.router
        self.ring_reg = self.gate.ring_registry
        self.diversity = EvidenceDiversityEvaluator()

    def test_ring_owner_exclusivity(self):
        obs1 = "spiffe://kargus.mesh/node/node-01/obs"
        obs2 = "spiffe://kargus.mesh/node/node-01/obs-duplicate"

        self.ring_reg.register_ring_owner("node-01", obs1)
        self.assertTrue(self.ring_reg.verify_ring_owner("node-01", obs1))

        # Different owner registration is refused
        with self.assertRaises(MapMutationRefusal) as ctx:
            self.ring_reg.register_ring_owner("node-01", "spiffe://kargus.mesh/node/node-02/obs")
        self.assertEqual(ctx.exception.code, "REFUSED_DUPLICATE_RING_OWNER")

    def test_cgroup_routing_and_parent_refusal(self):
        leaf_path = f"/sys/fs/cgroup/kargus-10n-{self.tag}/node-04/target"
        self.assertEqual(self.router.resolve_cgroup_node(leaf_path), "node-04")

        parent_root = f"/sys/fs/cgroup/kargus-10n-{self.tag}"
        with self.assertRaises(MapMutationRefusal) as ctx:
            self.router.resolve_cgroup_node(parent_root)
        self.assertEqual(ctx.exception.code, "REFUSED_PARENT_CGROUP_AUTHORITY")

    def test_cross_node_mutation_refusal(self):
        """Node-03 cannot mutate node-05 leaf deny-map."""
        target_path = f"/sys/fs/cgroup/kargus-10n-{self.tag}/node-05/target"
        token = {
            "scope_node": "node-03",  # Mismatch
            "target_path": target_path,
            "expires_utc_ns": time.time_ns() + 10_000_000_000,
        }

        res = self.gate.admit_and_apply_mutation(
            caller_spiffe_id="spiffe://kargus.mesh/node/node-03/pep",
            target_cgroup=target_path,
            blocked_binary="/usr/bin/malicious",
            capability_token=token,
        )

        self.assertEqual(res.status, "REFUSED_CROSS_NODE")
        self.assertFalse(res.applied)
        self.assertFalse(self.gate.is_binary_blocked("node-05", "/usr/bin/malicious"))

    def test_parent_cgroup_mutation_refusal(self):
        """Node PEP cannot mutate root parent cgroup."""
        parent_root = f"/sys/fs/cgroup/kargus-10n-{self.tag}"
        token = {
            "scope_node": "node-02",
            "target_path": parent_root,
            "expires_utc_ns": time.time_ns() + 10_000_000_000,
        }

        res = self.gate.admit_and_apply_mutation(
            caller_spiffe_id="spiffe://kargus.mesh/node/node-02/pep",
            target_cgroup=parent_root,
            blocked_binary="/usr/bin/malicious",
            capability_token=token,
        )

        self.assertEqual(res.status, "REFUSED_PARENT_CGROUP")
        self.assertFalse(res.applied)

    def test_valid_own_node_mutation_success(self):
        """Node-02 mutating its own leaf succeeds and blocks binary in its slice only."""
        target_path = f"/sys/fs/cgroup/kargus-10n-{self.tag}/node-02/target"
        token = {
            "scope_node": "node-02",
            "target_path": target_path,
            "expires_utc_ns": time.time_ns() + 10_000_000_000,
        }

        res = self.gate.admit_and_apply_mutation(
            caller_spiffe_id="spiffe://kargus.mesh/node/node-02/pep",
            target_cgroup=target_path,
            blocked_binary="/usr/bin/exploit",
            capability_token=token,
        )

        self.assertEqual(res.status, "MUTATION_SUCCESS")
        self.assertTrue(res.applied)
        self.assertTrue(self.gate.is_binary_blocked("node-02", "/usr/bin/exploit"))
        # Sibling nodes are NOT affected
        self.assertFalse(self.gate.is_binary_blocked("node-01", "/usr/bin/exploit"))
        self.assertFalse(self.gate.is_binary_blocked("node-03", "/usr/bin/exploit"))

    def test_evidence_diversity_invariance(self):
        """Duplicated raw or display records do not increase evidence diversity."""
        obs = "spiffe://kargus.mesh/node/node-01/obs"
        raw_event = b"RAW_KERNEL_EVENT_001"

        # First ingestion
        inc1, count1 = self.diversity.ingest_evidence(obs, "nonce-01", raw_event)
        self.assertTrue(inc1)
        self.assertEqual(count1, 1)

        # Duplicate raw record: diversity must NOT increase
        inc2, count2 = self.diversity.ingest_evidence(obs, "nonce-01", raw_event)
        self.assertFalse(inc2)
        self.assertEqual(count2, 1)

        # Re-read display record of the same event: diversity must NOT increase
        inc3, count3 = self.diversity.ingest_evidence(obs, "nonce-01", raw_event, is_display_view=True)
        self.assertFalse(inc3)
        self.assertEqual(count3, 1)

        # Fresh distinct evidence from distinct observer and nonce
        obs2 = "spiffe://kargus.mesh/node/node-02/obs"
        inc4, count4 = self.diversity.ingest_evidence(obs2, "nonce-02", b"RAW_KERNEL_EVENT_002")
        self.assertTrue(inc4)
        self.assertEqual(count4, 2)


if __name__ == "__main__":
    unittest.main()
