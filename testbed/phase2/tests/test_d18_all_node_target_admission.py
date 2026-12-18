# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Unit tests for Pass D18/M3 All-Node Target Admission and Cross-Node Veto."""

import unittest

from testbed.phase2.guest.d17_all_node_authority_mesh import (
    AllNodeAuthorizationAuthority,
    AuthorityProposal,
)
from testbed.phase2.guest.d18_all_node_target_admission import (
    AdmissionVerdict,
    AllNodeTargetAdmissionEngine,
)


class TestD18AllNodeTargetAdmission(unittest.TestCase):
    def setUp(self):
        self.auth = AllNodeAuthorizationAuthority()
        self.pep_engine = AllNodeTargetAdmissionEngine()

    def test_10_node_positive_target_admission(self):
        """All 10 nodes independently evaluate and admit valid capability tokens."""
        now_ns = 1_700_000_000_000_000_000

        for node in self.pep_engine.SUPPORTED_NODES:
            target = f"target://{node}/cgroup/disposable_worker_01"
            chal = self.pep_engine.issue_challenge(node, target, now_ns=now_ns)

            prop = AuthorityProposal(
                proposal_id=f"p-{node}",
                proposer_node=node,
                target_node=node,
                target_entity_id=target,
                action="FREEZE",
                scope="cgroup",
                nonce=f"nonce-pos-{node}",
                cert_verdict="ADMIT",
                cert_digest="sha_cert",
                created_at_ns=now_ns,
            )
            token = self.auth.authorize_proposal(prop, now_ns=now_ns)
            self.assertFalse(token.is_refusal)

            boot_id = self.pep_engine.node_states[node].boot_id
            receipt = self.pep_engine.admit_capability(
                executing_node=node,
                token=token,
                challenge=chal,
                now_ns=now_ns + 10_000,
                target_boot_id=boot_id,
            )

            self.assertTrue(receipt.is_admitted)
            self.assertEqual(receipt.verdict, AdmissionVerdict.ADMITTED)
            self.assertEqual(receipt.target_node, node)
            self.assertEqual(receipt.action, "FREEZE")

    def test_cross_node_target_veto(self):
        """Executing PEP on node-01 vetoes a token targeted to node-04."""
        now_ns = 1_700_000_000_000_000_000
        target = "target://node-04/cgroup/disposable_worker_01"

        prop = AuthorityProposal(
            proposal_id="p-cross",
            proposer_node="node-04",
            target_node="node-04",
            target_entity_id=target,
            action="FREEZE",
            scope="cgroup",
            nonce="nonce-cross",
            cert_verdict="ADMIT",
            cert_digest="d",
            created_at_ns=now_ns,
        )
        token = self.auth.authorize_proposal(prop, now_ns=now_ns)

        # Presented to node-01 PEP instead of node-04
        receipt = self.pep_engine.admit_capability(
            executing_node="node-01",
            token=token,
            now_ns=now_ns + 10_000,
        )
        self.assertFalse(receipt.is_admitted)
        self.assertEqual(receipt.verdict, AdmissionVerdict.VETOED_CROSS_NODE_TARGET)

    def test_target_exited_or_moved_rejection(self):
        """Target not found in live cgroups fails admission."""
        now_ns = 1_700_000_000_000_000_000
        node = "node-02"
        target = f"target://{node}/cgroup/disposable_worker_01"

        prop = AuthorityProposal(
            proposal_id="p-exit",
            proposer_node=node,
            target_node=node,
            target_entity_id=target,
            action="FREEZE",
            scope="cgroup",
            nonce="nonce-exit",
            cert_verdict="ADMIT",
            cert_digest="d",
            created_at_ns=now_ns,
        )
        token = self.auth.authorize_proposal(prop, now_ns=now_ns)

        # Target exits
        self.pep_engine.node_states[node].live_cgroups.remove(target)

        receipt = self.pep_engine.admit_capability(
            executing_node=node,
            token=token,
            now_ns=now_ns + 10_000,
        )
        self.assertFalse(receipt.is_admitted)
        self.assertEqual(receipt.verdict, AdmissionVerdict.REJECTED_TARGET_NOT_FOUND)

    def test_stale_boot_id_rejection(self):
        """Target host reboot since token minting is rejected."""
        now_ns = 1_700_000_000_000_000_000
        node = "node-03"
        target = f"target://{node}/cgroup/disposable_worker_01"

        prop = AuthorityProposal(
            proposal_id="p-boot",
            proposer_node=node,
            target_node=node,
            target_entity_id=target,
            action="FREEZE",
            scope="cgroup",
            nonce="nonce-boot",
            cert_verdict="ADMIT",
            cert_digest="d",
            created_at_ns=now_ns,
        )
        token = self.auth.authorize_proposal(prop, now_ns=now_ns)

        receipt = self.pep_engine.admit_capability(
            executing_node=node,
            token=token,
            now_ns=now_ns + 10_000,
            target_boot_id=b"mismatched_boot_",
        )
        self.assertFalse(receipt.is_admitted)
        self.assertEqual(receipt.verdict, AdmissionVerdict.REJECTED_STALE_BOOT_ID)

    def test_stale_challenge_rejection(self):
        """Expired target challenge is rejected."""
        now_ns = 1_700_000_000_000_000_000
        node = "node-05"
        target = f"target://{node}/cgroup/disposable_worker_01"

        chal = self.pep_engine.issue_challenge(node, target, ttl_ns=1_000_000, now_ns=now_ns)

        prop = AuthorityProposal(
            proposal_id="p-chal",
            proposer_node=node,
            target_node=node,
            target_entity_id=target,
            action="FREEZE",
            scope="cgroup",
            nonce="nonce-chal",
            cert_verdict="ADMIT",
            cert_digest="d",
            created_at_ns=now_ns,
        )
        token = self.auth.authorize_proposal(prop, now_ns=now_ns)

        # Advance past challenge expiry
        receipt = self.pep_engine.admit_capability(
            executing_node=node,
            token=token,
            challenge=chal,
            now_ns=now_ns + 2_000_000,
        )
        self.assertFalse(receipt.is_admitted)
        self.assertEqual(receipt.verdict, AdmissionVerdict.REJECTED_STALE_CHALLENGE)


if __name__ == "__main__":
    unittest.main()
