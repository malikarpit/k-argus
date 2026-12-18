# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for Scoped Cgroup Freeze/Thaw & Incarnation Oracle (Pass D19/M1).
"""

import unittest
from testbed.phase2.guest.d15_consequence_model import ConsequenceAction
from testbed.phase2.guest.d17_authorization_basis import CapabilityToken
from testbed.phase2.guest.d18_target_admission import AdmissionReceipt, AdmissionVerdict
from testbed.phase2.guest.d19_cgroup_freeze import (
    CgroupFreezeState,
    ExecutionStatus,
    ExternalWorkloadOracle,
    NodePEPActuator,
)


def _make_admitted_receipt(action=ConsequenceAction.FREEZE, target="cgroup:/sys/fs/cgroup/prod.slice/worker.service") -> Tuple[AdmissionReceipt, CapabilityToken]:
    cap = CapabilityToken(
        token_id="cap-19", proposal_id="p19", target_id="svc:worker",
        target_incarnation="host-uuid:1001:12345", action=action,
        scope=target, policy_epoch=2, issued_at_ns=1000, expires_at_ns=2000,
        nonce="n19", issuer_id="auth", signature="sig", undo_token_id="undo-19"
    )
    receipt = AdmissionReceipt(
        receipt_id="adm-19", token_id="cap-19", verdict=AdmissionVerdict.ADMITTED,
        is_admitted=True, reason="Admitted", target_id="svc:worker",
        action=action, policy_epoch=2, admitted_at_ns=1005, nonce="n19"
    )
    return receipt, cap


class TestD19CgroupFreeze(unittest.TestCase):
    def setUp(self) -> None:
        self.actuator = NodePEPActuator()
        self.oracle = ExternalWorkloadOracle(
            workload_id="worker.service",
            host_boot_uuid="host-uuid",
            pid=1001,
            birth_nsec=12345,
            progress_counter=10,
        )

    def test_freeze_pauses_progress(self) -> None:
        """Freeze halts workload progress counter; state becomes FROZEN."""
        receipt, cap = _make_admitted_receipt(action=ConsequenceAction.FREEZE)
        record = self.actuator.execute_cgroup_action(receipt, cap, self.oracle)

        self.assertEqual(record.status, ExecutionStatus.OBSERVED_VERIFIED)
        self.assertEqual(record.oracle_progress_before, 10)
        self.assertEqual(record.oracle_progress_after, 10)
        self.assertTrue(self.oracle.is_frozen)

    def test_thaw_resumes_progress_same_incarnation(self) -> None:
        """Thaw resumes progress; incarnation ID remains strictly identical."""
        # First freeze
        receipt_f, cap_f = _make_admitted_receipt(action=ConsequenceAction.FREEZE)
        self.actuator.execute_cgroup_action(receipt_f, cap_f, self.oracle)
        inc_before = self.oracle.incarnation_id

        # Then thaw
        receipt_t, cap_t = _make_admitted_receipt(action=ConsequenceAction.THAW)
        record_t = self.actuator.execute_cgroup_action(receipt_t, cap_t, self.oracle)

        self.assertEqual(record_t.status, ExecutionStatus.OBSERVED_VERIFIED)
        self.assertGreater(record_t.oracle_progress_after, record_t.oracle_progress_before)
        self.assertEqual(self.oracle.incarnation_id, inc_before)

    def test_parent_cgroup_protection(self) -> None:
        """Targeting parent slice is rejected by leaf-only safety check."""
        receipt, cap = _make_admitted_receipt(target="cgroup:/sys/fs/cgroup/prod.slice")
        record = self.actuator.execute_cgroup_action(receipt, cap, self.oracle)

        self.assertEqual(record.status, ExecutionStatus.VETOED_OR_DENIED)
        self.assertIn("Leaf-only violation", record.details)

    def test_oracle_overrides_self_report(self) -> None:
        """TEST-D2-094: Target self-reports success but oracle observes advancing progress."""
        receipt, cap = _make_admitted_receipt(action=ConsequenceAction.FREEZE)
        
        # Simulate defect: target did not actually freeze
        class RogueOracle(ExternalWorkloadOracle):
            def tick_workload(self) -> int:
                self.progress_counter += 1  # continues ticking despite is_frozen
                return self.progress_counter

        rogue_oracle = RogueOracle("rogue", "u", 200, 300, 50)
        record = self.actuator.execute_cgroup_action(receipt, cap, rogue_oracle)

        self.assertEqual(record.status, ExecutionStatus.OBSERVED_FAILED)
        self.assertIn("Oracle discrepancy", record.details)

    def test_scoped_undo_authority(self) -> None:
        """TEST-D2-095: Only correct undo token reverses freeze."""
        receipt_f, cap_f = _make_admitted_receipt(action=ConsequenceAction.FREEZE)
        self.actuator.execute_cgroup_action(receipt_f, cap_f, self.oracle)

        # Wrong undo token produces no effect
        bad_undo = self.actuator.execute_scoped_undo(
            undo_token_id="wrong_forged_undo_token",
            target_cgroup=cap_f.scope,
            oracle=self.oracle,
        )
        self.assertEqual(bad_undo.status, ExecutionStatus.VETOED_OR_DENIED)
        self.assertTrue(self.oracle.is_frozen)

        # Correct undo token succeeds
        good_undo = self.actuator.execute_scoped_undo(
            undo_token_id="undo-19",
            target_cgroup=cap_f.scope,
            oracle=self.oracle,
        )
        self.assertEqual(good_undo.status, ExecutionStatus.OBSERVED_VERIFIED)
        self.assertFalse(self.oracle.is_frozen)


if __name__ == "__main__":
    unittest.main()
