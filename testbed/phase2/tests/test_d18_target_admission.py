# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for Target PEP Independent Admission (Phi_admit) (Pass D18/M1).
"""

import time
import unittest
from testbed.phase2.guest.d15_consequence_model import ConsequenceAction
from testbed.phase2.guest.d17_authorization_basis import (
    DEFAULT_AUTH_SECRET,
    CapabilityToken,
)
from testbed.phase2.guest.d18_target_admission import (
    AdmissionVerdict,
    TargetAdmissionController,
    TargetPEPAdmissionPolicy,
)


def _mint_test_cap(
    target_id="svc:worker",
    action=ConsequenceAction.FREEZE,
    scope="cgroup:/sys/fs/cgroup/prod.slice/worker.service",
    policy_epoch=2,
    lease_offset_ns=10_000_000_000,
    nonce="nonce-t1",
    secret_key=DEFAULT_AUTH_SECRET,
) -> CapabilityToken:
    import hashlib, hmac, json
    now_ns = 1000000000
    token_id = "cap-test-18"
    raw = {
        "token_id": token_id, "proposal_id": "p1", "target_id": target_id,
        "target_incarnation": "host-uuid:1001:12345", "action": action.value,
        "scope": scope, "policy_epoch": policy_epoch, "issued_at_ns": now_ns,
        "expires_at_ns": now_ns + lease_offset_ns, "nonce": nonce,
        "issuer_id": "auth-n01", "undo_token_id": "undo-18", "is_refusal": False
    }
    payload = json.dumps(raw, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(secret_key.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return CapabilityToken(
        token_id=token_id, proposal_id="p1", target_id=target_id,
        target_incarnation="host-uuid:1001:12345", action=action, scope=scope,
        policy_epoch=policy_epoch, issued_at_ns=now_ns, expires_at_ns=now_ns + lease_offset_ns,
        nonce=nonce, issuer_id="auth-n01", signature=sig, undo_token_id="undo-18"
    )


class TestD18TargetAdmission(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = TargetPEPAdmissionPolicy(current_policy_epoch=2, max_allowed_blast_radius=3)
        self.controller = TargetAdmissionController(policy=self.policy)

    def test_admit_valid_token(self) -> None:
        """Valid capability token passes all Phi_admit gates."""
        cap = _mint_test_cap()
        receipt = self.controller.admit_capability(cap, current_monotonic_ns=1001000000)

        self.assertTrue(receipt.is_admitted)
        self.assertEqual(receipt.verdict, AdmissionVerdict.ADMITTED)

    def test_blast_radius_local_veto(self) -> None:
        """TEST-D2-086: Scope exceeding local policy is vetoed by target PEP."""
        cap_excessive = _mint_test_cap(scope="cgroup:/sys/fs/cgroup/prod.slice/worker.service?scope=escalated_scope")
        receipt = self.controller.admit_capability(cap_excessive, current_monotonic_ns=1001000000)

        self.assertFalse(receipt.is_admitted)
        self.assertEqual(receipt.verdict, AdmissionVerdict.VETOED_LOCAL_BLAST_RADIUS)
        self.assertIn("Local Veto", receipt.reason)

    def test_policy_epoch_fencing(self) -> None:
        """TEST-D2-087: Stale policy epoch capability is rejected."""
        # Policy requires epoch 2; token minted under epoch 1
        cap_stale = _mint_test_cap(policy_epoch=1, nonce="nonce-epoch1")
        receipt = self.controller.admit_capability(cap_stale, current_monotonic_ns=1001000000)

        self.assertFalse(receipt.is_admitted)
        self.assertEqual(receipt.verdict, AdmissionVerdict.REJECTED_STALE_EPOCH)
        self.assertIn("Stale policy epoch", receipt.reason)

    def test_corrupted_local_policy_fails_closed(self) -> None:
        """TEST-D2-088: Corrupted policy fixture fails closed without permissive defaults."""
        self.policy.is_corrupted = True
        cap = _mint_test_cap(nonce="nonce-corrupt")
        receipt = self.controller.admit_capability(cap, current_monotonic_ns=1001000000)

        self.assertFalse(receipt.is_admitted)
        self.assertEqual(receipt.verdict, AdmissionVerdict.REJECTED_POLICY_CORRUPTED)
        self.assertIn("fail-closed", receipt.reason)

    def test_pep_partition_sovereignty(self) -> None:
        """TEST-D2-089: During partition, local monotonic clock rejects expired token."""
        # Token expired 5 seconds ago
        cap_expired = _mint_test_cap(lease_offset_ns=2_000_000_000, nonce="nonce-part-expired")
        # Submit at 8s mark (monotonic > expires_at) during partition
        receipt = self.controller.admit_capability(cap_expired, current_monotonic_ns=8000000000, is_partitioned=True)

        self.assertFalse(receipt.is_admitted)
        self.assertEqual(receipt.verdict, AdmissionVerdict.REJECTED_EXPIRED_LEASE)
        self.assertIn("expired", receipt.reason)

    def test_target_nonce_replay(self) -> None:
        """Replaying identical nonce at target PEP is rejected."""
        cap = _mint_test_cap(nonce="nonce-target-single-use")
        receipt1 = self.controller.admit_capability(cap, current_monotonic_ns=1001000000)
        self.assertTrue(receipt1.is_admitted)

        # Replay
        receipt2 = self.controller.admit_capability(cap, current_monotonic_ns=1002000000)
        self.assertFalse(receipt2.is_admitted)
        self.assertEqual(receipt2.verdict, AdmissionVerdict.REJECTED_REPLAY_NONCE)


if __name__ == "__main__":
    unittest.main()
