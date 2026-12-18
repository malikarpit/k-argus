# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for D22/M4 Fault Recovery Matrix Recheck under Integrated Policy Adaptation.
"""

import dataclasses
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../guest")))

from d17_audience_authority_revalidation import AudienceProposal
from d22_adaptation_fault_recovery import (
    AdaptationFaultRecoveryReconciler,
    BackendKind,
    TargetExecutionState,
)


class TestD22AdaptationFaultRecovery(unittest.TestCase):
    def setUp(self) -> None:
        self.reconciler = AdaptationFaultRecoveryReconciler(node_id="node-01", initial_epoch=4)
        self.target_id = "target://node-01/cgroup/audience-worker-01"
        self.presenter_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIValidPresenterKeyD22M4"
        self.now_ns = 1_700_000_000_000_000_000

    def _setup_contained_target(self, backend: BackendKind = BackendKind.CGROUP_FREEZE):
        self.reconciler.register_target_backend(self.target_id, backend)
        chal = self.reconciler.pep.issue_challenge(self.target_id, now_ns=self.now_ns)
        prop = AudienceProposal(
            proposal_id="prop-d22-m4-01",
            target_id=self.target_id,
            target_node="node-01",
            proposer_id="audience-runner",
            action="FREEZE",
            policy_epoch=4,
            proposal_nonce=f"nonce-d22-{backend.value}",
            created_at_ns=self.now_ns,
            evidence_summary={"n_eff": 2.5, "uncertainty": 0.05},
            consequence_cert={"verdict": "PERMIT", "blast_radius": 0.10},
            requested_lease_ns=3_000_000_000,
        )
        token, undo_token = self.reconciler.store.evaluate_proposal(
            prop,
            chal.nonce,
            self.presenter_key,
            now_ns=self.now_ns,
        )
        applied = self.reconciler.apply_admitted_containment(
            self.target_id,
            backend,
            token,
            self.presenter_key,
            self.now_ns,
        )
        self.assertTrue(applied)
        return token, undo_token

    def test_recovery_expiry_under_adaptation(self) -> None:
        self._setup_contained_target(BackendKind.CGROUP_FREEZE)
        rcpt = self.reconciler.test_fault_lease_expiry(self.target_id, self.now_ns)

        self.assertEqual(rcpt.fault_type, "EXPIRY")
        self.assertTrue(rcpt.deadline_satisfied)
        self.assertLessEqual(rcpt.recovery_duration_ms, 2000.0)
        self.assertTrue(rcpt.blind_map_clear_avoided)
        self.assertEqual(rcpt.post_state, TargetExecutionState.RECOVERED)

    def test_recovery_pep_sigkill_restart(self) -> None:
        self._setup_contained_target(BackendKind.BPF_DENY_MAP)
        rcpt = self.reconciler.test_fault_pep_sigkill_restart(self.target_id, self.now_ns)

        self.assertEqual(rcpt.fault_type, "PEP_SIGKILL")
        self.assertTrue(rcpt.deadline_satisfied)
        self.assertTrue(rcpt.blind_map_clear_avoided)
        self.assertEqual(rcpt.post_state, TargetExecutionState.SAFE_HOLD)

    def test_recovery_authority_loss(self) -> None:
        self._setup_contained_target(BackendKind.CGROUP_NEW_CONNECT)
        rcpt = self.reconciler.test_fault_authority_loss(self.target_id, self.now_ns)

        self.assertEqual(rcpt.fault_type, "AUTHORITY_LOSS")
        self.assertTrue(rcpt.deadline_satisfied)
        self.assertEqual(rcpt.post_state, TargetExecutionState.SAFE_HOLD)

    def test_recovery_failed_undo_rejection(self) -> None:
        token, undo_token = self._setup_contained_target(BackendKind.CGROUP_FREEZE)
        # Corrupt the undo token signature
        bad_undo = dataclasses.replace(undo_token, signature="bad_corrupted_signature_00")

        rcpt = self.reconciler.test_fault_failed_undo_rejection(
            self.target_id,
            bad_undo,
            self.presenter_key,
            self.now_ns,
        )
        self.assertEqual(rcpt.fault_type, "FAILED_UNDO")
        self.assertTrue(rcpt.deadline_satisfied)
        # Must retain prior state (FROZEN) rather than half-undoing
        self.assertEqual(rcpt.post_state, TargetExecutionState.FROZEN)

    def test_recovery_adaptation_rollback(self) -> None:
        self._setup_contained_target(BackendKind.CGROUP_FREEZE)
        rcpt = self.reconciler.test_fault_adaptation_rollback_recovery(self.target_id, self.now_ns)

        self.assertEqual(rcpt.fault_type, "ADAPTATION_ROLLBACK_RECOVERY")
        self.assertTrue(rcpt.deadline_satisfied)
        self.assertTrue(rcpt.epoch_incremented)
        self.assertEqual(rcpt.post_state, TargetExecutionState.SAFE_HOLD)
        self.assertEqual(self.reconciler.epoch, 5)


if __name__ == "__main__":
    unittest.main()
