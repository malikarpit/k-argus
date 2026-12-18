# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for D18/M4 Target-Side Independent Admission Control (Phi_admit).
"""

import dataclasses
import hashlib
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../guest")))

from d17_audience_authority_revalidation import (
    AudienceAuthorityStore,
    AudienceCapabilityToken,
    AudienceProposal,
)
from d18_audience_target_admission import (
    AudienceAdmissionReceipt,
    AudienceAdmissionVerdict,
    AudienceTargetChallenge,
    AudienceTargetNodePEP,
)


class TestD18AudienceTargetAdmission(unittest.TestCase):
    def setUp(self) -> None:
        self.node_id = "node-01"
        self.boot_id = b"test_kernel_boot_id_node_01_val"
        self.target_id = "target://node-01/cgroup/audience-worker-01"
        self.pep = AudienceTargetNodePEP(
            node_id=self.node_id,
            boot_id=self.boot_id,
            current_epoch=4,
            live_cgroup_targets={self.target_id},
        )
        self.store = AudienceAuthorityStore(policy_epoch=4)
        self.presenter_pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPresenterAudienceValidKey"
        self.now_ns = 1_700_000_000_000_000_000

    def _mint_valid_token(self, nonce: str = "nonce-valid-t1") -> AudienceCapabilityToken:
        chal = self.pep.issue_challenge(self.target_id, now_ns=self.now_ns)
        prop = AudienceProposal(
            proposal_id="prop-adm-01",
            target_id=self.target_id,
            target_node=self.node_id,
            proposer_id="audience-runner",
            action="FREEZE",
            policy_epoch=4,
            proposal_nonce=nonce,
            created_at_ns=self.now_ns,
            evidence_summary={"n_eff": 2.5, "uncertainty": 0.05},
            consequence_cert={"verdict": "PERMIT", "blast_radius": 0.10},
            requested_lease_ns=4_000_000_000,
        )
        token, _ = self.store.evaluate_proposal(
            prop,
            chal.nonce,
            self.presenter_pubkey,
            now_ns=self.now_ns,
        )
        return token

    def test_positive_audience_target_admission(self) -> None:
        token = self._mint_valid_token("nonce-pos-adm-1")
        rcpt = self.pep.admit_capability(token, self.presenter_pubkey, now_ns=self.now_ns + 100_000_000)

        self.assertTrue(rcpt.is_admitted)
        self.assertEqual(rcpt.verdict, AudienceAdmissionVerdict.ADMITTED)
        self.assertEqual(rcpt.target_node, self.node_id)
        self.assertEqual(rcpt.target_id, self.target_id)
        self.assertEqual(rcpt.action, "FREEZE")
        self.assertIn("Phi_admit satisfied", rcpt.reason)

    def test_cross_node_target_veto(self) -> None:
        token = self._mint_valid_token("nonce-cross-node-1")
        # Presented to node-02 PEP instead of node-01
        pep_node02 = AudienceTargetNodePEP(
            node_id="node-02",
            boot_id=b"boot_id_node_02",
            current_epoch=4,
            live_cgroup_targets={self.target_id},
        )
        rcpt = pep_node02.admit_capability(token, self.presenter_pubkey, now_ns=self.now_ns)
        self.assertFalse(rcpt.is_admitted)
        self.assertEqual(rcpt.verdict, AudienceAdmissionVerdict.VETOED_CROSS_NODE_TARGET)

    def test_target_not_found_on_exit_or_move(self) -> None:
        token = self._mint_valid_token("nonce-target-exit-1")
        # Target exits or dies from cgroups
        self.pep.live_cgroup_targets.remove(self.target_id)
        rcpt = self.pep.admit_capability(token, self.presenter_pubkey, now_ns=self.now_ns)
        self.assertFalse(rcpt.is_admitted)
        self.assertEqual(rcpt.verdict, AudienceAdmissionVerdict.REJECTED_TARGET_NOT_FOUND)

    def test_stale_boot_id_on_node_reboot(self) -> None:
        token = self._mint_valid_token("nonce-stale-boot-1")
        # Node reboots and has a different boot ID
        stale_boot = b"new_rebooted_kernel_boot_id_1234"
        rcpt = self.pep.admit_capability(token, self.presenter_pubkey, presented_boot_id=stale_boot, now_ns=self.now_ns)
        self.assertFalse(rcpt.is_admitted)
        self.assertEqual(rcpt.verdict, AudienceAdmissionVerdict.REJECTED_STALE_BOOT_ID)

    def test_stale_or_expired_challenge(self) -> None:
        token = self._mint_valid_token("nonce-stale-chal-1")
        # Time past challenge expiration (ttl is 5s)
        rcpt = self.pep.admit_capability(token, self.presenter_pubkey, now_ns=self.now_ns + 6_000_000_000)
        self.assertFalse(rcpt.is_admitted)
        self.assertEqual(rcpt.verdict, AudienceAdmissionVerdict.REJECTED_STALE_CHALLENGE)

    def test_presenter_key_mismatch(self) -> None:
        token = self._mint_valid_token("nonce-key-mismatch-1")
        # Presenting with wrong key
        wrong_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAttackerRogueKey"
        rcpt = self.pep.admit_capability(token, wrong_key, now_ns=self.now_ns)
        self.assertFalse(rcpt.is_admitted)
        self.assertEqual(rcpt.verdict, AudienceAdmissionVerdict.REJECTED_PRESENTATION_KEY_MISMATCH)

    def test_expired_lease(self) -> None:
        token = self._mint_valid_token("nonce-lease-exp-1")
        # Presentation after token expires (token expires_at_ns = now + 4s)
        rcpt = self.pep.admit_capability(token, self.presenter_pubkey, now_ns=token.expires_at_ns + 1_000)
        self.assertFalse(rcpt.is_admitted)
        self.assertEqual(rcpt.verdict, AudienceAdmissionVerdict.REJECTED_EXPIRED_LEASE)

    def test_replay_token_nonce(self) -> None:
        token = self._mint_valid_token("nonce-replay-adm-1")
        rcpt1 = self.pep.admit_capability(token, self.presenter_pubkey, now_ns=self.now_ns)
        self.assertTrue(rcpt1.is_admitted)

        # Second presentation of same token
        rcpt2 = self.pep.admit_capability(token, self.presenter_pubkey, now_ns=self.now_ns + 1_000)
        self.assertFalse(rcpt2.is_admitted)
        self.assertEqual(rcpt2.verdict, AudienceAdmissionVerdict.REJECTED_REPLAY_NONCE)

    def test_forged_or_bad_signature(self) -> None:
        token = self._mint_valid_token("nonce-bad-sig-1")
        # Corrupt signature
        bad_token = dataclasses.replace(token, signature="00" * 32)
        rcpt = self.pep.admit_capability(bad_token, self.presenter_pubkey, now_ns=self.now_ns)
        self.assertFalse(rcpt.is_admitted)
        self.assertEqual(rcpt.verdict, AudienceAdmissionVerdict.REJECTED_BAD_SIGNATURE)

    def test_local_vital_target_veto(self) -> None:
        vital_target = "target://node-01/cgroup/system.slice/kargus-node"
        self.pep.live_cgroup_targets.add(vital_target)
        chal = self.pep.issue_challenge(vital_target, now_ns=self.now_ns)

        # Fabricate signed token (or from compromised authority)
        # PEP local policy must still veto local vital service!
        token = AudienceCapabilityToken(
            token_id="cap-vital-bypass",
            proposal_id="prop-vital-bypass",
            target_id=vital_target,
            target_node=self.node_id,
            action="FREEZE",
            scope="scoped",
            policy_epoch=4,
            issued_at_ns=self.now_ns,
            expires_at_ns=self.now_ns + 4_000_000_000,
            nonce="nonce-vital-bypass",
            challenge_nonce=chal.nonce,
            presentation_pubkey_hash=hashlib.sha256(self.presenter_pubkey.encode()).hexdigest(),
            issuer_id="kargus-auth-zone3a",
            signature="",
        )
        sig = self.store._sign_payload(token.canonical_bytes())
        signed_vital_token = dataclasses.replace(token, signature=sig)

        rcpt = self.pep.admit_capability(signed_vital_token, self.presenter_pubkey, now_ns=self.now_ns)
        self.assertFalse(rcpt.is_admitted)
        self.assertEqual(rcpt.verdict, AudienceAdmissionVerdict.VETOED_LOCAL_BLAST_RADIUS)


if __name__ == "__main__":
    unittest.main()
