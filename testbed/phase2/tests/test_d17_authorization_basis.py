# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for Strict Independent Authorization Inputs & Capability Minting (Pass D17/M1).
"""

import time
import unittest
from testbed.phase2.guest.d15_consequence_model import (
    ConsequenceAction,
    ConsequenceCertificate,
    ConsequenceVerdict,
)
from testbed.phase2.guest.d16_framed_handoff import FramedProposalMessage
from testbed.phase2.guest.d17_authorization_basis import (
    AUTH_ISSUER_ID,
    DEFAULT_AUTH_SECRET,
    AuthorizationAuthority,
    CapabilityToken,
)


def _make_sample_proposal(target_id: str = "svc:worker", cert_verdict=ConsequenceVerdict.ADMIT, nonce: str = "nonce-1") -> FramedProposalMessage:
    cert = ConsequenceCertificate(
        certificate_id="cert-01",
        target_entity_id=target_id,
        action=ConsequenceAction.FREEZE,
        verdict=cert_verdict,
        reason="Safe bounded action",
        blast_radius_nodes=[target_id],
        vital_services_protected=["svc:dns"],
        modeled_queue_load=50.0,
        modeled_retry_amplification=1.0,
        is_heuristic=False,
        uncertainty_flags=[],
        graph_digest="g" * 64,
        evidence_digest="e" * 64,
        created_at_ns=1000000000,
        expires_at_ns=1030000000,
    )
    return FramedProposalMessage(
        proposal_id="prop-01",
        target_entity_id=target_id,
        target_incarnation="host-uuid:1001:12345",
        action=ConsequenceAction.FREEZE,
        scope=f"cgroup:/sys/fs/cgroup/prod.slice/{target_id}.service",
        consequence_cert=cert,
        evidence_digest="e" * 64,
        graph_digest="g" * 64,
        nonce=nonce,
        created_at_ns=1000000000,
    )


class TestD17AuthorizationBasis(unittest.TestCase):
    def setUp(self) -> None:
        self.auth = AuthorizationAuthority()
        self.auth.enroll_target("svc:worker")

    def test_proposal_carries_zero_authority(self) -> None:
        """TEST-D2-081: Raw proposal is not a capability token and has no signature."""
        proposal = _make_sample_proposal()
        self.assertFalse(hasattr(proposal, "signature"))
        self.assertFalse(isinstance(proposal, CapabilityToken))

    def test_capability_issuer_and_signature(self) -> None:
        """TEST-D2-082: Minted token has valid signature; forged token fails verification."""
        proposal = _make_sample_proposal()
        cap = self.auth.authorize_proposal(proposal)

        self.assertFalse(cap.is_refusal)
        self.assertTrue(cap.verify_signature(DEFAULT_AUTH_SECRET))

        # Test forged signature with wrong key
        self.assertFalse(cap.verify_signature("wrong_compromised_secret_key"))

        # Test tampered payload
        tampered_cap = CapabilityToken(
            token_id=cap.token_id,
            proposal_id=cap.proposal_id,
            target_id="svc:escalated_root_target",  # Tampered target
            target_incarnation=cap.target_incarnation,
            action=cap.action,
            scope=cap.scope,
            policy_epoch=cap.policy_epoch,
            issued_at_ns=cap.issued_at_ns,
            expires_at_ns=cap.expires_at_ns,
            nonce=cap.nonce,
            issuer_id=cap.issuer_id,
            signature=cap.signature,  # Original signature fails on tampered target
        )
        self.assertFalse(tampered_cap.verify_signature(DEFAULT_AUTH_SECRET))

    def test_capability_expiration_boundary(self) -> None:
        """TEST-D2-083: Monotonic expiration boundary enforcement."""
        now_ns = 2000000000
        cap = CapabilityToken(
            token_id="c1", proposal_id="p1", target_id="svc:worker", target_incarnation="i1",
            action=ConsequenceAction.FREEZE, scope="s", policy_epoch=1,
            issued_at_ns=now_ns, expires_at_ns=now_ns + 10_000_000_000,
            nonce="n1", issuer_id="auth", signature=""
        )

        # Before expiry: valid
        self.assertFalse(cap.is_expired(now_ns + 5_000_000_000))
        # At expiry: expired
        self.assertTrue(cap.is_expired(now_ns + 10_000_000_000))
        # After expiry: expired
        self.assertTrue(cap.is_expired(now_ns + 15_000_000_000))

    def test_nonce_replay_at_authority(self) -> None:
        """TEST-D2-084: Replaying same proposal nonce results in refusal token."""
        proposal1 = _make_sample_proposal(nonce="replay-test-nonce")
        cap1 = self.auth.authorize_proposal(proposal1)
        self.assertFalse(cap1.is_refusal)

        # Replay attempt
        proposal2 = _make_sample_proposal(nonce="replay-test-nonce")
        cap2 = self.auth.authorize_proposal(proposal2)
        self.assertTrue(cap2.is_refusal)
        self.assertIn("already consumed", cap2.refusal_reason)

    def test_target_and_action_scope_refusal(self) -> None:
        """TEST-D2-085: Unenrolled target results in refusal token without capability."""
        proposal = _make_sample_proposal(target_id="svc:unenrolled_service", nonce="nonce-unenrolled")
        cap = self.auth.authorize_proposal(proposal)

        self.assertTrue(cap.is_refusal)
        self.assertIn("not enrolled", cap.refusal_reason)


if __name__ == "__main__":
    unittest.main()
