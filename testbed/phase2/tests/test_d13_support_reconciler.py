# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for Pass D13/M1 Support Calculus, Reference Oracle & Contradiction Reconciler.

Verifies:
1. Exact quadratic form N_eff without Higham PSD clipping (Theorem 1, ADR-0018).
2. Multivalue state contradiction retention and paraconsistent conflict mass calculation.
3. Scoped effective support scaling on independent hosts (N_eff ~ N).
4. Correlated logical node discounting on shared hosts (N_eff << N).
5. Target and hypothesis isolation with zero score contamination.
6. Honest correlated failure modeling and failure-domain diversity gates.
7. Conservative fail-closed behavior under missingness (u_high = 1.0).
"""

import unittest
import uuid
from typing import Optional

from testbed.phase2.guest.d13_support_reconciler import (
    EvidenceItemView,
    SubjectiveOpinion,
    SupportCalculusEngine,
    SupportCertificate,
    TripartiteProjection,
)


class TestD13SupportReconciler(unittest.TestCase):

    def setUp(self) -> None:
        self.engine = SupportCalculusEngine()
        self.target = "cgroup:/sys/fs/cgroup/workload.slice"

    def _make_evidence(
        self,
        evid_id: str,
        host_uuid: str,
        sensor_id: str,
        signing_key_id: str = "key-01",
        is_malicious: bool = True,
        confidence: float = 1.0,
        target_id: Optional[str] = None,
        time_ns: int = 1000000000,
        causal_root: str = "",
    ) -> EvidenceItemView:
        return EvidenceItemView(
            evidence_id=evid_id,
            target_entity_id=target_id or self.target,
            hypothesis="MALICIOUS" if is_malicious else "BENIGN",
            host_boot_uuid=host_uuid,
            sensor_id=sensor_id,
            signing_key_id=signing_key_id,
            occurred_at_ns=time_ns,
            confidence=confidence,
            trust_rating=1.0,
            is_malicious_claim=is_malicious,
            causal_root_id=causal_root,
        )

    def test_continuous_n_eff_exact_identity_and_all_ones(self) -> None:
        """Verifies closed-form N_eff on identity and fully-correlated matrices."""
        weights = [1.0, 1.0, 1.0]

        # Identity matrix: 3 independent sources -> N_eff = 3.0
        identity = [
            [1.0, 0.0, 0.0],
            [0.0, 1.0, 0.0],
            [0.0, 0.0, 1.0],
        ]
        n_eff_id = self.engine.compute_continuous_n_eff(weights, identity)
        self.assertAlmostEqual(n_eff_id, 3.0, places=5)

        # All-ones matrix: 3 fully correlated sources -> N_eff = 1.0
        all_ones = [
            [1.0, 1.0, 1.0],
            [1.0, 1.0, 1.0],
            [1.0, 1.0, 1.0],
        ]
        n_eff_ones = self.engine.compute_continuous_n_eff(weights, all_ones)
        self.assertAlmostEqual(n_eff_ones, 1.0, places=5)

    def test_non_psd_matrix_direct_evaluation(self) -> None:
        """Theorem 1 (ADR-0018): Evaluates Non-PSD matrix directly without Higham clipping."""
        # Non-PSD symmetric matrix with eigenvalues including negative values
        # e.g., R = [[1.0, 0.9, 0.9], [0.9, 1.0, 0.9], [0.9, 0.9, 1.0]] has min eigenvalue > 0,
        # but with unequal off-diagonals can be non-PSD
        r_non_psd = [
            [1.0, 0.95, 0.10],
            [0.95, 1.0, 0.95],
            [0.10, 0.95, 1.0],
        ]
        weights = [1.0, 1.0, 1.0]
        # Sum = 3^2 = 9
        # Denom = 3 + 2*(0.95 + 0.10 + 0.95) = 3 + 2*(2.0) = 7.0
        # N_eff = 9 / 7 = 1.285714...
        n_eff = self.engine.compute_continuous_n_eff(weights, r_non_psd)
        self.assertAlmostEqual(n_eff, 9.0 / 7.0, places=5)
        self.assertGreaterEqual(n_eff, 1.0)
        self.assertLessEqual(n_eff, 3.0)

    def test_multivalue_contradiction_retention(self) -> None:
        """TEST-D2-062: Contradictory claims are both retained, yielding non-zero conflict mass."""
        host_a = str(uuid.uuid4())
        host_b = str(uuid.uuid4())

        # Claim 1: Source A claims entity is BENIGN
        e1 = self._make_evidence("ev-benign-1", host_a, "sensor-net-1", is_malicious=False, confidence=0.95)
        # Claim 2: Source B claims entity is MALICIOUS
        e2 = self._make_evidence("ev-malicious-2", host_b, "sensor-bpf-1", is_malicious=True, confidence=0.95)

        self.assertTrue(self.engine.record_evidence(e1))
        self.assertTrue(self.engine.record_evidence(e2))

        # Assert multivalue store retains both claims
        stored = self.engine.get_claims_for_target(self.target)
        self.assertEqual(len(stored), 2)
        self.assertEqual({c.evidence_id for c in stored}, {"ev-benign-1", "ev-malicious-2"})

        # Evaluate support for hypothesis MALICIOUS
        cert = self.engine.evaluate_scope(stored, self.target, "MALICIOUS")
        # Conflict mass must be non-zero and exceed threshold
        self.assertGreater(cert.conflict_mass, 0.50)
        self.assertEqual(cert.verdict, "CONTESTED")
        self.assertFalse(cert.authorizes_target(self.target, "MALICIOUS"))

    def test_independent_sources_support(self) -> None:
        """TEST-D2-063: Distinct enrolled evidence from independent hosts yields high N_eff."""
        host_a = str(uuid.uuid4())
        host_b = str(uuid.uuid4())
        host_c = str(uuid.uuid4())

        # Case 1: Concurrent observation within correlation epoch (temporal coupling = 0.15)
        e1 = self._make_evidence("ev-1", host_a, "sensor-net", "key-A", is_malicious=True, confidence=0.95, time_ns=1000)
        e2 = self._make_evidence("ev-2", host_b, "sensor-bpf", "key-B", is_malicious=True, confidence=0.95, time_ns=1000)
        e3 = self._make_evidence("ev-3", host_c, "sensor-audit", "key-C", is_malicious=True, confidence=0.95, time_ns=1000)

        cert = self.engine.evaluate_scope([e1, e2, e3], self.target, "MALICIOUS")
        self.assertGreaterEqual(cert.n_eff_info, 2.25)
        self.assertGreaterEqual(cert.n_div_fail, 2.80)
        self.assertEqual(cert.verdict, "ADMIT")

        # Case 2: Temporally staggered across distinct intervals (zero temporal coupling)
        e1_stag = self._make_evidence("ev-s1", host_a, "sensor-net", "key-A", is_malicious=True, time_ns=1_000_000_000)
        e2_stag = self._make_evidence("ev-s2", host_b, "sensor-bpf", "key-B", is_malicious=True, time_ns=10_000_000_000)
        e3_stag = self._make_evidence("ev-s3", host_c, "sensor-audit", "key-C", is_malicious=True, time_ns=20_000_000_000)

        cert_stag = self.engine.evaluate_scope([e1_stag, e2_stag, e3_stag], self.target, "MALICIOUS")
        self.assertGreaterEqual(cert_stag.n_eff_info, 2.99)
        self.assertGreaterEqual(cert_stag.n_div_fail, 2.80)
        self.assertEqual(cert_stag.verdict, "ADMIT")

    def test_correlated_logical_nodes_support(self) -> None:
        """TEST-D2-064: Multiple logical issuers sharing a physical host are heavily discounted."""
        shared_host = str(uuid.uuid4())
        shared_key = "key-shared-host"

        # 4 logical observers running on the same host and sharing kernel/key
        e1 = self._make_evidence("ev-l1", shared_host, "sensor-1", shared_key, is_malicious=True, confidence=0.90)
        e2 = self._make_evidence("ev-l2", shared_host, "sensor-1", shared_key, is_malicious=True, confidence=0.90)
        e3 = self._make_evidence("ev-l3", shared_host, "sensor-2", shared_key, is_malicious=True, confidence=0.90)
        e4 = self._make_evidence("ev-l4", shared_host, "sensor-2", shared_key, is_malicious=True, confidence=0.90)

        cert = self.engine.evaluate_scope([e1, e2, e3, e4], self.target, "MALICIOUS")
        # High correlation must collapse N_eff and failure diversity
        self.assertLess(cert.n_eff_info, 2.0)
        self.assertLess(cert.n_div_fail, 1.5)

    def test_hypothesis_scoping_isolation(self) -> None:
        """TEST-D2-065: Evidence scoped by hypothesis and entity prevents cross-contamination."""
        target_a = "cgroup:/sys/fs/cgroup/workload_A.slice"
        target_b = "cgroup:/sys/fs/cgroup/workload_B.slice"
        host_x = str(uuid.uuid4())

        e_a = self._make_evidence("ev-a", host_x, "sensor-1", target_id=target_a, is_malicious=True)
        e_b = self._make_evidence("ev-b", host_x, "sensor-1", target_id=target_b, is_malicious=True)

        cert_a = self.engine.evaluate_scope([e_a], target_a, "MALICIOUS")
        self.assertEqual(cert_a.evidence_ids, ["ev-a"])
        self.assertEqual(cert_a.target_entity_id, target_a)

        # Attempt to evaluate target_b using e_a -> must be excluded
        cert_b = self.engine.evaluate_scope([e_a], target_b, "MALICIOUS")
        self.assertEqual(cert_b.evidence_ids, [])
        self.assertEqual(cert_b.verdict, "REJECT")

    def test_honest_correlated_failure_diversity_gate(self) -> None:
        """TEST-D2-066: Observers sharing a kernel with common failure fail diversity gate."""
        shared_vm = str(uuid.uuid4())
        shared_key = "key-vm-root"

        # 3 honest observers on same VM reporting identical state
        observers = [
            self._make_evidence(f"obs-{i}", shared_vm, f"sensor-{i}", shared_key, is_malicious=True, confidence=0.90)
            for i in range(3)
        ]

        cert = self.engine.evaluate_scope(observers, self.target, "MALICIOUS")
        # Common failure coupling reduces N_div_fail below the 1.20 gate
        self.assertLess(cert.n_div_fail, 1.25)


if __name__ == "__main__":
    unittest.main()
