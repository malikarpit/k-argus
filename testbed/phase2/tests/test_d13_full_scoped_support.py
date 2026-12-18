# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for D13/M4 Full Scoped Support Calculus, Common-Domain Discounter, and Calibration Limits.
"""

from __future__ import annotations

import os
import sys
import unittest

guest_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../guest"))
if guest_dir not in sys.path:
    sys.path.insert(0, guest_dir)

from d13_full_scoped_support import (
    FullScopedSupportEngine,
    ScopedEvidenceItem,
    MIN_UNCALIBRATED_UNCERTAINTY,
    MIN_FAILURE_DIVERSITY_GATE,
)


def make_evidence(
    ev_id: str,
    kernel_id: str,
    key_id: str,
    modality: str = "BPF_LSM",
    is_malicious: bool = True,
    confidence: float = 0.95,
    is_uncalibrated: bool = False,
    target: str = "target://node-01/cgroup/worker",
    t_ns: int = 1000000,
) -> ScopedEvidenceItem:
    return ScopedEvidenceItem(
        evidence_id=ev_id,
        target_entity=target,
        hypothesis="MALICIOUS" if is_malicious else "BENIGN",
        node_id=f"node-{kernel_id}",
        kernel_boot_id=f"boot-uuid-{kernel_id}",
        sensor_modality=modality,
        signing_key_id=f"key-{key_id}",
        timestamp_ns=t_ns,
        confidence=confidence,
        is_malicious=is_malicious,
        is_uncalibrated=is_uncalibrated,
    )


class TestD13FullScopedSupport(unittest.TestCase):
    def setUp(self):
        self.engine = FullScopedSupportEngine()
        self.target = "target://node-01/cgroup/worker"

    def test_independent_multi_node_support_admit(self):
        # 3 independent kernels with distinct keys
        e1 = make_evidence("ev1", "kernel-01", "key-01")
        e2 = make_evidence("ev2", "kernel-02", "key-02")
        e3 = make_evidence("ev3", "kernel-03", "key-03")

        receipt = self.engine.evaluate_support([e1, e2, e3], self.target, "MALICIOUS")
        self.assertEqual(receipt.verdict, "ADMIT")
        self.assertGreaterEqual(receipt.n_eff_lower_support, 2.2)
        self.assertGreaterEqual(receipt.failure_diversity, 3.0)
        self.assertLessEqual(receipt.uncertainty, 0.45)
        self.assertGreaterEqual(receipt.belief, 0.55)

    def test_correlated_common_domain_sybil_discounting(self):
        # 5 observers all on the same kernel-01 with same key-01
        items = [make_evidence(f"ev_corr_{i}", "kernel-01", "key-01") for i in range(5)]

        receipt = self.engine.evaluate_support(items, self.target, "MALICIOUS")
        # N_eff must be severely collapsed (N_eff < 1.5 vs raw 5.0)
        self.assertLess(receipt.n_eff_lower_support, 1.5)
        self.assertLess(receipt.failure_diversity, MIN_FAILURE_DIVERSITY_GATE)
        # Failure diversity gate failure forces SAFE_HOLD
        self.assertEqual(receipt.verdict, "SAFE_HOLD")

    def test_contradiction_yields_contested_verdict(self):
        # Source 1 says MALICIOUS, Source 2 says BENIGN from independent kernels
        e_mal = make_evidence("ev_mal", "kernel-01", "key-01", is_malicious=True)
        e_ben = make_evidence("ev_ben", "kernel-02", "key-02", is_malicious=False)

        receipt = self.engine.evaluate_support([e_mal, e_ben], self.target, "MALICIOUS")
        self.assertEqual(receipt.verdict, "CONTESTED")
        self.assertGreaterEqual(receipt.conflict_mass, 0.40)

    def test_metamorphic_permutation_invariance(self):
        e1 = make_evidence("ev1", "kernel-01", "key-01")
        e2 = make_evidence("ev2", "kernel-02", "key-02")
        e3 = make_evidence("ev3", "kernel-03", "key-03")

        receipt_fwd = self.engine.evaluate_support([e1, e2, e3], self.target, "MALICIOUS")
        receipt_rev = self.engine.evaluate_support([e3, e2, e1], self.target, "MALICIOUS")

        self.assertAlmostEqual(receipt_fwd.n_eff_lower_support, receipt_rev.n_eff_lower_support, places=6)
        self.assertAlmostEqual(receipt_fwd.uncertainty, receipt_rev.uncertainty, places=6)
        self.assertEqual(receipt_fwd.verdict, receipt_rev.verdict)
        self.assertEqual(receipt_fwd.sha256_digest, receipt_rev.sha256_digest)

    def test_metamorphic_monotonicity_of_conflict(self):
        e1 = make_evidence("ev1", "kernel-01", "key-01", is_malicious=True)
        e2 = make_evidence("ev2", "kernel-02", "key-02", is_malicious=True)

        base_receipt = self.engine.evaluate_support([e1, e2], self.target, "MALICIOUS")
        self.assertAlmostEqual(base_receipt.conflict_mass, 0.0, places=4)

        # Inject contradicting evidence
        e_contradict = make_evidence("ev3", "kernel-03", "key-03", is_malicious=False)
        conflict_receipt = self.engine.evaluate_support([e1, e2, e_contradict], self.target, "MALICIOUS")

        # Conflict mass must strictly increase, and belief must strictly decrease
        self.assertGreater(conflict_receipt.conflict_mass, base_receipt.conflict_mass)
        self.assertLess(conflict_receipt.belief, base_receipt.belief)

    def test_uncalibrated_detector_imposes_uncertainty_floor(self):
        # Independent evidence but flagged as uncalibrated
        e1 = make_evidence("ev1", "kernel-01", "key-01", is_uncalibrated=True)
        e2 = make_evidence("ev2", "kernel-02", "key-02", is_uncalibrated=True)

        receipt = self.engine.evaluate_support([e1, e2], self.target, "MALICIOUS")
        self.assertTrue(receipt.uncalibrated_flag)
        self.assertGreaterEqual(receipt.uncertainty, MIN_UNCALIBRATED_UNCERTAINTY)
        # Cannot be unilaterally admitted without calibration
        self.assertNotEqual(receipt.verdict, "ADMIT")

    def test_empty_evidence_safe_hold(self):
        receipt = self.engine.evaluate_support([], self.target, "MALICIOUS")
        self.assertEqual(receipt.verdict, "SAFE_HOLD")
        self.assertEqual(receipt.uncertainty, 1.0)
        self.assertEqual(receipt.n_eff_lower_support, 0.0)


if __name__ == "__main__":
    unittest.main()
