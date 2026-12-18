# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Unit tests for Pass D17/M3 All-Node Authorization Authority, Target Enrollment, and Scoped Authority."""

import unittest

from testbed.phase2.guest.d17_all_node_authority_mesh import (
    AllNodeAuthorizationAuthority,
    AuthorityProposal,
)


class TestD17AllNodeAuthorityMesh(unittest.TestCase):
    def setUp(self):
        self.auth = AllNodeAuthorizationAuthority()

    def test_10_node_positive_capability_minting(self):
        """All 10 nodes successfully mint valid capability tokens for enrolled leaf targets."""
        now_ns = 1_700_000_000_000_000_000
        for idx, node in enumerate(self.auth.SUPPORTED_NODES):
            target = f"target://{node}/cgroup/disposable_worker_01"
            prop = AuthorityProposal(
                proposal_id=f"prop-{node}-{idx}",
                proposer_node=node,
                target_node=node,
                target_entity_id=target,
                action="FREEZE",
                scope="cgroup",
                nonce=f"nonce-pos-{node}",
                cert_verdict="ADMIT",
                cert_digest="cert_digest_ok",
                created_at_ns=now_ns,
            )
            token = self.auth.authorize_proposal(prop, now_ns=now_ns)
            self.assertFalse(token.is_refusal)
            self.assertEqual(token.action, "FREEZE")
            self.assertEqual(token.target_entity_id, target)
            self.assertTrue(token.verify_signature(self.auth.node_secrets[node]))
            self.assertIsNotNone(token.undo_token_id)
            self.assertFalse(token.is_expired(now_ns + 1_000_000))

    def test_cross_node_unauthorized_refusal_and_delegation(self):
        """Cross-node authority without delegation is refused; granting delegation succeeds."""
        now_ns = 1_700_000_000_000_000_000
        target = "target://node-05/cgroup/disposable_worker_01"
        prop = AuthorityProposal(
            proposal_id="prop-cross-01",
            proposer_node="node-02",
            target_node="node-05",
            target_entity_id=target,
            action="FREEZE",
            scope="cgroup",
            nonce="nonce-cross-1",
            cert_verdict="ADMIT",
            cert_digest="digest",
            created_at_ns=now_ns,
        )

        # 1. Refused without delegation
        tok1 = self.auth.authorize_proposal(prop, now_ns=now_ns)
        self.assertTrue(tok1.is_refusal)
        self.assertEqual(tok1.refusal_reason, "REFUSED_CROSS_NODE_AUTHORITY")

        # 2. Grant delegation and retry with new nonce
        self.auth.grant_delegation("node-02", "node-05")
        prop_delegated = AuthorityProposal(
            proposal_id="prop-cross-02",
            proposer_node="node-02",
            target_node="node-05",
            target_entity_id=target,
            action="FREEZE",
            scope="cgroup",
            nonce="nonce-cross-2",
            cert_verdict="ADMIT",
            cert_digest="digest",
            created_at_ns=now_ns,
        )
        tok2 = self.auth.authorize_proposal(prop_delegated, now_ns=now_ns)
        self.assertFalse(tok2.is_refusal)
        self.assertEqual(tok2.target_entity_id, target)

    def test_vital_service_protection(self):
        """Targeting vital daemons or system slices is refused."""
        now_ns = 1_700_000_000_000_000_000
        prop = AuthorityProposal(
            proposal_id="prop-vital",
            proposer_node="node-03",
            target_node="node-03",
            target_entity_id="target://node-03/cgroup/system.slice/kargus-node",
            action="KILL",
            scope="cgroup",
            nonce="nonce-vital-1",
            cert_verdict="ADMIT",
            cert_digest="digest",
            created_at_ns=now_ns,
        )
        tok = self.auth.authorize_proposal(prop, now_ns=now_ns)
        self.assertTrue(tok.is_refusal)
        self.assertEqual(tok.refusal_reason, "REFUSED_VITAL_SERVICE")

    def test_unenrolled_target_refusal(self):
        """Unenrolled target is refused."""
        now_ns = 1_700_000_000_000_000_000
        prop = AuthorityProposal(
            proposal_id="prop-unenrolled",
            proposer_node="node-04",
            target_node="node-04",
            target_entity_id="target://node-04/cgroup/unknown_process",
            action="FREEZE",
            scope="cgroup",
            nonce="nonce-unenrolled-1",
            cert_verdict="ADMIT",
            cert_digest="digest",
            created_at_ns=now_ns,
        )
        tok = self.auth.authorize_proposal(prop, now_ns=now_ns)
        self.assertTrue(tok.is_refusal)
        self.assertEqual(tok.refusal_reason, "REFUSED_UNENROLLED_TARGET")

    def test_anti_replay_nonce_refusal(self):
        """Replay of consumed nonce is refused."""
        now_ns = 1_700_000_000_000_000_000
        prop = AuthorityProposal(
            proposal_id="prop-replay",
            proposer_node="node-06",
            target_node="node-06",
            target_entity_id="target://node-06/cgroup/disposable_worker_01",
            action="FREEZE",
            scope="cgroup",
            nonce="nonce-fixed-shared",
            cert_verdict="ADMIT",
            cert_digest="digest",
            created_at_ns=now_ns,
        )
        tok1 = self.auth.authorize_proposal(prop, now_ns=now_ns)
        self.assertFalse(tok1.is_refusal)

        tok2 = self.auth.authorize_proposal(prop, now_ns=now_ns)
        self.assertTrue(tok2.is_refusal)
        self.assertEqual(tok2.refusal_reason, "REFUSED_REPLAY_NONCE")


if __name__ == "__main__":
    unittest.main()
