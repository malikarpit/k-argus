# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for Safe Expiry, Owned Recovery & Fault Reconciliation (Pass D22/M1).
"""

import unittest
from testbed.phase2.guest.d15_consequence_model import ConsequenceAction
from testbed.phase2.guest.d17_authorization_basis import CapabilityToken
from testbed.phase2.guest.d18_target_admission import AdmissionReceipt, AdmissionVerdict
from testbed.phase2.guest.d19_cgroup_freeze import (
    ExecutionStatus,
    ExternalWorkloadOracle,
    NodePEPActuator,
)
from testbed.phase2.guest.d22_safe_recovery import (
    FaultSimulationHarness,
    RecoveryStatus,
    SafeRecoveryReconciler,
)


class TestD22SafeRecovery(unittest.TestCase):
    def setUp(self) -> None:
        self.actuator = NodePEPActuator()
        self.reconciler = SafeRecoveryReconciler(self.actuator)
        self.oracle = ExternalWorkloadOracle("worker", "h", 100, 200, 50)

    def test_auto_recovery_thaw_on_expiry(self) -> None:
        """Expired lease triggers automatic thaw within recovery deadline."""
        now_ns = 1000000000
        # Mint token that expires at 1000000000 + 2s (3,000,000,000 ns)
        cap = CapabilityToken(
            token_id="c22", proposal_id="p22", target_id="svc:worker",
            target_incarnation="h:100:200", action=ConsequenceAction.FREEZE,
            scope="cgroup:/sys/fs/cgroup/prod.slice/worker.service", policy_epoch=1,
            issued_at_ns=now_ns, expires_at_ns=now_ns + 2_000_000_000,
            nonce="n22", issuer_id="auth", signature="s", undo_token_id="undo-22"
        )
        receipt = AdmissionReceipt("a22", "c22", AdmissionVerdict.ADMITTED, True, "ok", "svc:worker", ConsequenceAction.FREEZE, 1, now_ns, "n22")
        self.actuator.execute_cgroup_action(receipt, cap, self.oracle)
        self.assertTrue(self.oracle.is_frozen)

        # Reconcile at 5s mark (after expiry)
        oracles = {"cgroup:/sys/fs/cgroup/prod.slice/worker.service": self.oracle}
        events = self.reconciler.reconcile_expired_leases(current_monotonic_ns=now_ns + 5_000_000_000, oracle_map=oracles)

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["status"], RecoveryStatus.AUTO_THAWED_ON_EXPIRY.value)
        self.assertFalse(self.oracle.is_frozen)

    def test_assessor_crash_simulation(self) -> None:
        """TEST-D2-096: Crash during frame fails closed without duplicate minting."""
        ledger = {}
        res = FaultSimulationHarness.simulate_assessor_crash("DURING_FRAME", ledger, "nonce-crash-01")
        self.assertFalse(res["partial_authority_granted"])
        self.assertTrue(res["duplicate_mint_prevented"])

    def test_short_stream_io_simulation(self) -> None:
        """TEST-D2-097: Incomplete socket stream fails closed; valid follow-up completes."""
        res = FaultSimulationHarness.simulate_short_stream_io()
        self.assertTrue(res["failed_closed_on_partial"])
        self.assertTrue(res["valid_followup_recovered"])

    def test_authority_unavailable_timeout(self) -> None:
        """TEST-D2-098: Dead authority triggers bounded timeout with zero capability."""
        res = FaultSimulationHarness.simulate_authority_unavailable_timeout(deadline_ms=50)
        self.assertTrue(res["timed_out"])
        self.assertTrue(res["zero_capability_emitted"])

    def test_relay_loss_and_recovery(self) -> None:
        """TEST-D2-099: Packet drops surfaced with gap markers; zero false arrivals."""
        res = FaultSimulationHarness.simulate_relay_loss_and_recovery(packets_sent=30)
        self.assertTrue(res["loss_surfaced"])
        self.assertEqual(res["false_arrivals"], 0)
        self.assertGreater(res["gap_markers_emitted"], 5)

    def test_queue_backpressure(self) -> None:
        """TEST-D2-100: Flooding bounded queue activates backpressure; fresh event admitted."""
        res = FaultSimulationHarness.simulate_queue_backpressure(queue_capacity=50, flood_count=120)
        self.assertTrue(res["backpressure_active"])
        self.assertGreater(res["dropped_events"], 50)
        self.assertTrue(res["fresh_event_recovered"])


if __name__ == "__main__":
    unittest.main()
