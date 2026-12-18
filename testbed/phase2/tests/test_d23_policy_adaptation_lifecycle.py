# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for D23/M4 Finite Non-Escalating Analytical Policy Adaptation Lifecycle.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../guest")))

from d23_policy_adaptation_lifecycle import (
    MIN_ACTIVATION_DWELL_NS,
    MIN_SHADOW_DWELL_NS,
    LifecycleState,
    PolicyAdaptationEngine,
    PolicyProfile,
)


class TestD23PolicyAdaptationLifecycle(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = PolicyAdaptationEngine(initial_profile_id="BASELINE_STABLE", initial_epoch=1)
        self.now_ns = 1_700_000_000_000_000_000

    def test_full_adaptation_lifecycle(self) -> None:
        # 1. Propose candidate
        cand, status = self.engine.propose_candidate(
            target_profile_id="HIGH_ALERT_CONTAINMENT",
            evidence_digest="sha256-evidence-hash-1234",
            proposer_reputation=0.95,
            is_trusted_origin=True,
            now_ns=self.now_ns,
        )
        self.assertIsNotNone(cand)
        self.assertEqual(status, "PROPOSED")
        self.assertEqual(cand.state, LifecycleState.CANDIDATE)

        # 2. Start shadow evaluation
        ok_shadow, shadow_status = self.engine.start_shadow_evaluation(cand.candidate_id, now_ns=self.now_ns)
        self.assertTrue(ok_shadow)
        self.assertEqual(cand.state, LifecycleState.SHADOW)

        # 3. Feed shadow observations
        for i in range(5):
            ok_feed, _ = self.engine.feed_shadow_observation(cand.candidate_id, 0.75, 0.60)
            self.assertTrue(ok_feed)
        self.assertEqual(cand.shadow_samples_count, 5)

        # 4. Refine candidate after dwell time (10s elapsed)
        refine_time = self.now_ns + MIN_SHADOW_DWELL_NS + 1_000_000_000
        ok_refine, refine_status = self.engine.refine_and_verify_candidate(cand.candidate_id, now_ns=refine_time)
        self.assertTrue(ok_refine)
        self.assertEqual(cand.state, LifecycleState.REFINEMENT)

        # 5. Activate candidate
        rcpt, act_status = self.engine.activate_candidate(cand.candidate_id, now_ns=refine_time)
        self.assertIsNotNone(rcpt)
        self.assertEqual(act_status, "ACTIVATION_SUCCESSFUL")
        self.assertEqual(self.engine.active_profile.profile_id, "HIGH_ALERT_CONTAINMENT")
        self.assertEqual(self.engine.active_epoch, 2)
        self.assertEqual(rcpt.from_profile, "BASELINE_STABLE")
        self.assertEqual(rcpt.to_profile, "HIGH_ALERT_CONTAINMENT")

    def test_poisoning_rejection(self) -> None:
        # Untrusted origin
        cand1, status1 = self.engine.propose_candidate(
            target_profile_id="HIGH_ALERT_CONTAINMENT",
            evidence_digest="sha256-untrusted",
            proposer_reputation=0.99,
            is_trusted_origin=False,
            now_ns=self.now_ns,
        )
        self.assertIsNone(cand1)
        self.assertEqual(status1, "REJECTED_POISONING_ATTEMPT")

        # Low reputation
        cand2, status2 = self.engine.propose_candidate(
            target_profile_id="HIGH_ALERT_CONTAINMENT",
            evidence_digest="sha256-low-rep",
            proposer_reputation=0.45,
            is_trusted_origin=True,
            now_ns=self.now_ns,
        )
        self.assertIsNone(cand2)
        self.assertEqual(status2, "REJECTED_POISONING_ATTEMPT")

    def test_oscillation_suppression_and_anti_cycling(self) -> None:
        # First activation
        cand, _ = self.engine.propose_candidate(
            target_profile_id="HIGH_ALERT_CONTAINMENT",
            evidence_digest="digest-1",
            proposer_reputation=0.90,
            is_trusted_origin=True,
            now_ns=self.now_ns,
        )
        self.engine.start_shadow_evaluation(cand.candidate_id, now_ns=self.now_ns)
        for _ in range(4):
            self.engine.feed_shadow_observation(cand.candidate_id, 0.8, 0.5)
        self.engine.refine_and_verify_candidate(cand.candidate_id, now_ns=self.now_ns + MIN_SHADOW_DWELL_NS + 100)
        self.engine.activate_candidate(cand.candidate_id, now_ns=self.now_ns + MIN_SHADOW_DWELL_NS + 100)

        # Attempting to propose another change before MIN_ACTIVATION_DWELL_NS (30s) must be rejected
        cand2, status2 = self.engine.propose_candidate(
            target_profile_id="CONSERVATIVE_PARTITION_DEFENSE",
            evidence_digest="digest-2",
            proposer_reputation=0.90,
            is_trusted_origin=True,
            now_ns=self.now_ns + MIN_SHADOW_DWELL_NS + 5_000_000_000,  # Only 5s after activation
        )
        self.assertIsNone(cand2)
        self.assertIn("REJECTED_POLICY_OSCILLATION:DWELL_ACTIVE", status2)

    def test_dwell_time_violation_in_shadow(self) -> None:
        cand, _ = self.engine.propose_candidate(
            target_profile_id="HIGH_ALERT_CONTAINMENT",
            evidence_digest="digest-dwell",
            proposer_reputation=0.90,
            is_trusted_origin=True,
            now_ns=self.now_ns,
        )
        self.engine.start_shadow_evaluation(cand.candidate_id, now_ns=self.now_ns)
        for _ in range(4):
            self.engine.feed_shadow_observation(cand.candidate_id, 0.8, 0.5)

        # Attempting refine before 10s shadow dwell elapsed
        ok, reason = self.engine.refine_and_verify_candidate(
            cand.candidate_id,
            now_ns=self.now_ns + 5_000_000_000,  # Only 5s elapsed
        )
        self.assertFalse(ok)
        self.assertIn("REJECTED_DWELL_VIOLATION", reason)

    def test_evaluation_timeout_retaining_old_safe_state(self) -> None:
        cand, _ = self.engine.propose_candidate(
            target_profile_id="HIGH_ALERT_CONTAINMENT",
            evidence_digest="digest-timeout",
            proposer_reputation=0.90,
            is_trusted_origin=True,
            now_ns=self.now_ns,
        )
        self.engine.start_shadow_evaluation(cand.candidate_id, now_ns=self.now_ns)

        # Timeout occurs
        rcpt, status = self.engine.handle_evaluation_timeout(cand.candidate_id, now_ns=self.now_ns + 20_000_000_000)
        self.assertEqual(status, "RETAIN_OLD_SAFE_STATE")
        self.assertEqual(self.engine.active_profile.profile_id, "BASELINE_STABLE")
        self.assertEqual(rcpt.action, "TIMEOUT_CANCEL")
        self.assertEqual(cand.state, LifecycleState.CANCELLED)

    def test_current_state_verified_rollback(self) -> None:
        # Move to HIGH_ALERT_CONTAINMENT
        cand, _ = self.engine.propose_candidate(
            target_profile_id="HIGH_ALERT_CONTAINMENT",
            evidence_digest="digest-rb",
            proposer_reputation=0.90,
            is_trusted_origin=True,
            now_ns=self.now_ns,
        )
        self.engine.start_shadow_evaluation(cand.candidate_id, now_ns=self.now_ns)
        for _ in range(4):
            self.engine.feed_shadow_observation(cand.candidate_id, 0.8, 0.5)
        self.engine.refine_and_verify_candidate(cand.candidate_id, now_ns=self.now_ns + MIN_SHADOW_DWELL_NS + 100)
        self.engine.activate_candidate(cand.candidate_id, now_ns=self.now_ns + MIN_SHADOW_DWELL_NS + 100)
        self.assertEqual(self.engine.active_profile.profile_id, "HIGH_ALERT_CONTAINMENT")

        # Rollback
        rcpt, status = self.engine.rollback_to_safe_state("Detected adversarial drift in target cgroups")
        self.assertEqual(status, "ROLLBACK_SUCCESSFUL")
        self.assertEqual(self.engine.active_profile.profile_id, "BASELINE_STABLE")
        self.assertEqual(self.engine.active_epoch, 3)
        self.assertEqual(rcpt.action, "ROLLBACK")
        self.assertIn("adversarial drift", rcpt.reason)


if __name__ == "__main__":
    unittest.main()
