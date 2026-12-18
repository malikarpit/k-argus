# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for D17/M4 Revalidated Audience Authority & Capability Minting.
"""

import hashlib
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../guest")))

from d17_audience_authority_revalidation import (
    AudienceAuthorityStore,
    AudienceCapabilityToken,
    AudienceProposal,
    AudienceTargetEnrollment,
)


class TestD17AudienceAuthorityRevalidation(unittest.TestCase):
    def setUp(self) -> None:
        self.store = AudienceAuthorityStore(policy_epoch=4)
        self.target_id = "target://node-01/cgroup/audience-worker-01"
        self.challenge = "pep-chal-9f8e7d6c5b4a"
        self.client_pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExamplePubkeyAudience"

    def _make_valid_proposal(self, nonce: str = "nonce-valid-01") -> AudienceProposal:
        return AudienceProposal(
            proposal_id="prop-audience-01",
            target_id=self.target_id,
            target_node="node-01",
            proposer_id="audience-runner",
            action="FREEZE",
            policy_epoch=4,
            proposal_nonce=nonce,
            created_at_ns=1_700_000_000_000_000_000,
            evidence_summary={"n_eff": 2.5, "uncertainty": 0.05, "evidence_count": 6},
            consequence_cert={"verdict": "PERMIT", "blast_radius": 0.12},
            requested_lease_ns=4_000_000_000,
        )

    def test_positive_audience_authorization(self) -> None:
        prop = self._make_valid_proposal("nonce-pos-1")
        token, undo_token = self.store.evaluate_proposal(prop, self.challenge, self.client_pubkey)

        self.assertFalse(token.is_refusal)
        self.assertEqual(token.refusal_reason, "")
        self.assertEqual(token.action, "FREEZE")
        self.assertEqual(token.target_id, self.target_id)
        self.assertEqual(token.challenge_nonce, self.challenge)
        self.assertIsNotNone(token.signature)
        self.assertGreater(len(token.signature), 32)

        # Verify paired undo token
        self.assertIsNotNone(undo_token)
        self.assertFalse(undo_token.is_refusal)
        self.assertEqual(undo_token.action, "THAW")
        self.assertEqual(token.undo_token_id, undo_token.token_id)

    def test_refused_unenrolled_target(self) -> None:
        prop = AudienceProposal(
            proposal_id="prop-bad-target",
            target_id="target://node-01/cgroup/unknown-rogue-container",
            target_node="node-01",
            proposer_id="audience-runner",
            action="FREEZE",
            policy_epoch=4,
            proposal_nonce="nonce-unenrolled-1",
            created_at_ns=1_700_000_000_000_000_000,
            evidence_summary={"n_eff": 2.5, "uncertainty": 0.05},
            consequence_cert={"verdict": "PERMIT", "blast_radius": 0.10},
        )
        token, undo = self.store.evaluate_proposal(prop, self.challenge, self.client_pubkey)
        self.assertTrue(token.is_refusal)
        self.assertEqual(token.refusal_reason, "REFUSED_UNENROLLED_TARGET")
        self.assertIsNone(undo)

    def test_refused_vital_service(self) -> None:
        prop = AudienceProposal(
            proposal_id="prop-vital",
            target_id="target://node-01/cgroup/system.slice/kargus-node",
            target_node="node-01",
            proposer_id="audience-runner",
            action="FREEZE",
            policy_epoch=4,
            proposal_nonce="nonce-vital-1",
            created_at_ns=1_700_000_000_000_000_000,
            evidence_summary={"n_eff": 3.0, "uncertainty": 0.01},
            consequence_cert={"verdict": "PERMIT", "blast_radius": 0.05},
        )
        token, undo = self.store.evaluate_proposal(prop, self.challenge, self.client_pubkey)
        self.assertTrue(token.is_refusal)
        self.assertEqual(token.refusal_reason, "REFUSED_VITAL_SERVICE")
        self.assertIsNone(undo)

    def test_refused_replay_nonce(self) -> None:
        prop1 = self._make_valid_proposal("nonce-reused-1")
        token1, _ = self.store.evaluate_proposal(prop1, self.challenge, self.client_pubkey)
        self.assertFalse(token1.is_refusal)

        # Re-evaluating with same nonce must be rejected
        prop2 = self._make_valid_proposal("nonce-reused-1")
        token2, undo2 = self.store.evaluate_proposal(prop2, self.challenge, self.client_pubkey)
        self.assertTrue(token2.is_refusal)
        self.assertEqual(token2.refusal_reason, "REFUSED_REPLAY_NONCE")
        self.assertIsNone(undo2)

    def test_refused_insufficient_evidence_support(self) -> None:
        # N_eff < 1.20 fails Zone 3 independent check
        prop = AudienceProposal(
            proposal_id="prop-low-support",
            target_id=self.target_id,
            target_node="node-01",
            proposer_id="audience-runner",
            action="FREEZE",
            policy_epoch=4,
            proposal_nonce="nonce-low-sup-1",
            created_at_ns=1_700_000_000_000_000_000,
            evidence_summary={"n_eff": 1.05, "uncertainty": 0.10},
            consequence_cert={"verdict": "PERMIT", "blast_radius": 0.10},
        )
        token, undo = self.store.evaluate_proposal(prop, self.challenge, self.client_pubkey)
        self.assertTrue(token.is_refusal)
        self.assertEqual(token.refusal_reason, "REFUSED_INSUFFICIENT_EVIDENCE_SUPPORT")
        self.assertIsNone(undo)

    def test_refused_uncalibrated_evidence(self) -> None:
        # Uncertainty >= 0.40 fails Zone 3 independent check
        prop = AudienceProposal(
            proposal_id="prop-uncalibrated",
            target_id=self.target_id,
            target_node="node-01",
            proposer_id="audience-runner",
            action="FREEZE",
            policy_epoch=4,
            proposal_nonce="nonce-uncal-1",
            created_at_ns=1_700_000_000_000_000_000,
            evidence_summary={"n_eff": 2.2, "uncertainty": 0.45},
            consequence_cert={"verdict": "PERMIT", "blast_radius": 0.10},
        )
        token, undo = self.store.evaluate_proposal(prop, self.challenge, self.client_pubkey)
        self.assertTrue(token.is_refusal)
        self.assertEqual(token.refusal_reason, "REFUSED_UNCALIBRATED_EVIDENCE")
        self.assertIsNone(undo)

    def test_refused_consequence_veto_and_excessive_blast_radius(self) -> None:
        # Veto from consequence model
        prop_veto = AudienceProposal(
            proposal_id="prop-c-veto",
            target_id=self.target_id,
            target_node="node-01",
            proposer_id="audience-runner",
            action="FREEZE",
            policy_epoch=4,
            proposal_nonce="nonce-c-veto",
            created_at_ns=1_700_000_000_000_000_000,
            evidence_summary={"n_eff": 2.2, "uncertainty": 0.05},
            consequence_cert={"verdict": "VETO_ROOT_SERVICE", "blast_radius": 0.85},
        )
        token_veto, _ = self.store.evaluate_proposal(prop_veto, self.challenge, self.client_pubkey)
        self.assertTrue(token_veto.is_refusal)
        self.assertEqual(token_veto.refusal_reason, "REFUSED_CONSEQUENCE_VETO")

        # Excessive blast radius exceeding target ceiling
        prop_blast = AudienceProposal(
            proposal_id="prop-blast-high",
            target_id=self.target_id,
            target_node="node-01",
            proposer_id="audience-runner",
            action="FREEZE",
            policy_epoch=4,
            proposal_nonce="nonce-blast-high",
            created_at_ns=1_700_000_000_000_000_000,
            evidence_summary={"n_eff": 2.2, "uncertainty": 0.05},
            consequence_cert={"verdict": "PERMIT", "blast_radius": 0.65},  # target ceiling is 0.35
        )
        token_blast, _ = self.store.evaluate_proposal(prop_blast, self.challenge, self.client_pubkey)
        self.assertTrue(token_blast.is_refusal)
        self.assertEqual(token_blast.refusal_reason, "REFUSED_EXCESSIVE_BLAST_RADIUS")

    def test_refused_unauthorized_action(self) -> None:
        prop = AudienceProposal(
            proposal_id="prop-unauth-action",
            target_id=self.target_id,
            target_node="node-01",
            proposer_id="audience-runner",
            action="NUKE_HARDWARE",  # Invalid action
            policy_epoch=4,
            proposal_nonce="nonce-unauth-act",
            created_at_ns=1_700_000_000_000_000_000,
            evidence_summary={"n_eff": 2.2, "uncertainty": 0.05},
            consequence_cert={"verdict": "PERMIT", "blast_radius": 0.10},
        )
        token, undo = self.store.evaluate_proposal(prop, self.challenge, self.client_pubkey)
        self.assertTrue(token.is_refusal)
        self.assertEqual(token.refusal_reason, "REFUSED_UNAUTHORIZED_ACTION")
        self.assertIsNone(undo)


if __name__ == "__main__":
    unittest.main()
