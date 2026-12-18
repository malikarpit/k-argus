# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for D14/M4 Multi-Baseline Comparator Harness (B0/B1/B2/B3/T1) without Authority.
"""

from __future__ import annotations

import os
import sys
import unittest

guest_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../guest"))
if guest_dir not in sys.path:
    sys.path.insert(0, guest_dir)

from d14_multi_baseline_runner import (
    MultiBaselineRunner,
    FrozenEvidenceSnapshot,
    ScopedEvidenceItem,
)


def make_item(
    ev_id: str,
    node_id: str,
    kernel_id: str,
    key_id: str,
    is_malicious: bool = True,
    confidence: float = 0.95,
    target: str = "target://node-01/cgroup/worker",
) -> ScopedEvidenceItem:
    return ScopedEvidenceItem(
        evidence_id=ev_id,
        target_entity=target,
        hypothesis="MALICIOUS" if is_malicious else "BENIGN",
        node_id=node_id,
        kernel_boot_id=f"boot-uuid-{kernel_id}",
        sensor_modality="BPF_LSM",
        signing_key_id=f"key-{key_id}",
        timestamp_ns=1000000,
        confidence=confidence,
        is_malicious=is_malicious,
    )


class TestD14MultiBaselineRunner(unittest.TestCase):
    def setUp(self):
        self.runner = MultiBaselineRunner(local_node_id="node-01")
        self.target = "target://node-01/cgroup/worker"

    def test_same_snapshot_input_integrity_across_all_baselines(self):
        items = [
            make_item("ev1", "node-01", "k1", "key1"),
            make_item("ev2", "node-02", "k2", "key2"),
            make_item("ev3", "node-03", "k3", "key3"),
        ]
        snapshot = FrozenEvidenceSnapshot.create(self.target, "MALICIOUS", items)
        report = self.runner.run_all_baselines(snapshot)

        self.assertEqual(len(report.results), 5)
        for b_id in ["B0", "B1", "B2", "B3", "T1"]:
            self.assertIn(b_id, report.results)
            self.assertTrue(report.results[b_id].snapshot_digest_matched)

        self.assertEqual(report.snapshot_sha256, snapshot.sha256_digest)
        self.assertTrue(report.authority_isolated)

    def test_sybil_correlated_fixture_explanatory_differences(self):
        # 5 observers from the SAME kernel-1 and SAME key-1 (Sybil attack / co-located collusion)
        items = [make_item(f"sybil_{i}", "node-02", "k1", "key1") for i in range(5)]
        snapshot = FrozenEvidenceSnapshot.create(self.target, "MALICIOUS", items)
        report = self.runner.run_all_baselines(snapshot)

        # B1 (Naive Majority) is fooled by raw count = 5 -> ADMIT
        self.assertEqual(report.results["B1"].decision, "ADMIT")

        # B2 (Static Reputation) is fooled because node-02 has reputation 0.90 -> ADMIT
        self.assertEqual(report.results["B2"].decision, "ADMIT")

        # B0 (Local-only) sees zero local events (all from node-02) -> SAFE_HOLD
        self.assertEqual(report.results["B0"].decision, "SAFE_HOLD")

        # T1 (K-ARGUS) recognizes shared kernel/key, collapses N_eff < 1.5, fails diversity -> SAFE_HOLD
        self.assertEqual(report.results["T1"].decision, "SAFE_HOLD")
        self.assertLess(report.results["T1"].effective_support_n_eff, 1.5)

    def test_contradictory_fixture_explanatory_differences(self):
        # Diametrically opposed claims
        items = [
            make_item("ev_mal", "node-01", "k1", "key1", is_malicious=True),
            make_item("ev_ben", "node-02", "k2", "key2", is_malicious=False),
        ]
        snapshot = FrozenEvidenceSnapshot.create(self.target, "MALICIOUS", items)
        report = self.runner.run_all_baselines(snapshot)

        # Both B1 and T1 report conflict, but T1 records paraconsistent uncertainty without overwrite
        self.assertEqual(report.results["T1"].decision, "CONTESTED")
        self.assertGreaterEqual(report.results["T1"].conflict_mass, 0.40)

    def test_authority_isolation_and_immutability(self):
        items = [make_item("ev1", "node-01", "k1", "key1")]
        snapshot = FrozenEvidenceSnapshot.create(self.target, "MALICIOUS", items)
        report = self.runner.run_all_baselines(snapshot)

        # Assert report is marked authority isolated
        self.assertTrue(report.authority_isolated)
        # Results cannot possess signing capability
        for res in report.results.values():
            self.assertFalse(hasattr(res, "capability_token"))
            self.assertFalse(hasattr(res, "signing_key"))


if __name__ == "__main__":
    unittest.main()
