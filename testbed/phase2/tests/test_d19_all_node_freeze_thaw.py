# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for All-Node Scoped Freeze/Thaw & Nine-Bystander Oracle for Pass D19/M3.
"""

from __future__ import annotations

import unittest
import time

from testbed.phase2.guest.d17_all_node_authority_mesh import AuthorityProposal
from testbed.phase2.guest.d19_all_node_freeze_thaw import (
    AllNodeFreezeThawMesh,
    CgroupFreezeState,
    ExecutionStatus,
)


class TestD19AllNodeFreezeThaw(unittest.TestCase):

    def setUp(self) -> None:
        self.mesh = AllNodeFreezeThawMesh()

    def test_baseline_progress_all_ten_nodes(self) -> None:
        """Verifies all 10 nodes independently advance forward progress when unfrozen."""
        t1 = self.mesh.tick_all_nodes()
        t2 = self.mesh.tick_all_nodes()
        self.assertEqual(len(t1), 10)
        self.assertEqual(len(t2), 10)
        for nid in self.mesh.NODE_IDS:
            self.assertGreater(t2[nid], t1[nid])
            self.assertEqual(self.mesh.oracles[nid].is_frozen, False)

    def test_single_node_freeze_with_nine_bystanders(self) -> None:
        """
        Verifies freezing target node pauses its progress, while all 9 bystander nodes
        remain unfrozen and advance their progress without interruption.
        """
        res = self.mesh.run_single_node_freeze_with_nine_bystanders("node-03")
        self.assertTrue(res["overall_pass"])
        self.assertTrue(res["target_frozen_ok"])
        self.assertTrue(res["bystanders_active_ok"])
        self.assertTrue(res["target_thaw_ok"])
        self.assertTrue(res["bystanders_final_ok"])
        self.assertTrue(res["same_incarnation_preserved"])
        self.assertEqual(res["bystander_count"], 9)
        self.assertEqual(res["freeze_record"]["status"], ExecutionStatus.OBSERVED_VERIFIED.value)
        self.assertEqual(res["thaw_record"]["status"], ExecutionStatus.OBSERVED_VERIFIED.value)

    def test_sweep_all_ten_nodes(self) -> None:
        """
        Sweeps through all 10 nodes sequentially, proving that each node can be frozen
        and thawed while the remaining 9 bystanders stay live.
        """
        res = self.mesh.sweep_all_ten_nodes()
        self.assertTrue(res["all_passed"])
        self.assertEqual(res["nodes_tested"], 10)
        for nid, r in res["per_node_results"].items():
            self.assertTrue(r["overall_pass"], f"Failed on node {nid}")
            self.assertTrue(r["same_incarnation_preserved"])

    def test_native_expiry_recovery(self) -> None:
        """
        Verifies that when a freeze lease expires, the node PEP actuator executes
        native bounded expiry recovery, thawing the target cgroup and restoring progress.
        """
        target_nid = "node-06"
        target_cgroup = f"target://{target_nid}/cgroup/disposable_worker_01"
        actuator = self.mesh.actuators[target_nid]
        oracle = self.mesh.oracles[target_nid]
        now_ns = 1_700_000_000_000_000_000

        prop = AuthorityProposal(
            proposal_id="prop-exp-1",
            proposer_node=target_nid,
            target_node=target_nid,
            target_entity_id=target_cgroup,
            action="FREEZE",
            scope="cgroup",
            nonce="nonce-exp-1",
            cert_verdict="ADMIT",
            cert_digest="sha_exp_cert",
            created_at_ns=now_ns,
        )
        token = self.mesh.auth.authorize_proposal(prop, now_ns=now_ns)
        chal = self.mesh.pep_engine.issue_challenge(target_nid, target_cgroup, now_ns=now_ns)
        boot_id = self.mesh.pep_engine.node_states[target_nid].boot_id
        receipt = self.mesh.pep_engine.admit_capability(
            executing_node=target_nid,
            token=token,
            challenge=chal,
            now_ns=now_ns + 10_000,
            target_boot_id=boot_id,
        )

        actuator.execute_cgroup_action(receipt, token, oracle)
        self.assertEqual(actuator.get_cgroup_state(target_cgroup), CgroupFreezeState.FROZEN)

        # Before expiry: recovery does not trigger
        rec_none = actuator.execute_expired_lease_recovery(target_cgroup, token.expires_at_ns - 1_000_000, oracle)
        self.assertIsNone(rec_none)

        # Past expiry: recovery triggers automatic thaw
        rec_thaw = actuator.execute_expired_lease_recovery(target_cgroup, token.expires_at_ns + 1_000_000, oracle)
        self.assertIsNotNone(rec_thaw)
        self.assertEqual(rec_thaw.status, ExecutionStatus.OBSERVED_VERIFIED)
        self.assertEqual(actuator.get_cgroup_state(target_cgroup), CgroupFreezeState.UNFROZEN)
        self.assertFalse(oracle.is_frozen)

    def test_negative_refusal_matrix(self) -> None:
        """
        Verifies that parent slice writes, cross-node mismatch, and wrong undo tokens
        are rejected with zero state mutation.
        """
        matrix = self.mesh.run_negative_refusal_matrix()
        self.assertTrue(matrix["parent_slice_protected"])
        self.assertTrue(matrix["cross_node_vetoed"])
        self.assertTrue(matrix["wrong_undo_refused"])


if __name__ == "__main__":
    unittest.main()
