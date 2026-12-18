# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for D15/M4 Broader Typed Consequence Model and Counterfactual Comparisons.
"""

from __future__ import annotations

import os
import sys
import unittest

guest_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../guest"))
if guest_dir not in sys.path:
    sys.path.insert(0, guest_dir)

from d15_generic_consequence_model import (
    GenericConsequenceEvaluator,
    ServiceNode,
    DependencyEdge,
    DependencyType,
    QueueParameters,
    ConsequenceAction,
    ConsequenceVerdict,
)


def build_sample_topology() -> GenericConsequenceEvaluator:
    evaluator = GenericConsequenceEvaluator(max_allowed_blast_radius=5)

    # Vital roots
    evaluator.add_node(ServiceNode("svc://dns", "CoreDNS", is_vital_root=True, is_disposable=False))
    evaluator.add_node(ServiceNode("svc://auth", "AuthService", is_vital_root=True, is_disposable=False))

    # Business services
    evaluator.add_node(ServiceNode("svc://gateway", "APIGateway", is_vital_root=False, is_disposable=False))
    evaluator.add_node(ServiceNode("svc://orders", "OrderService", is_vital_root=False, is_disposable=True,
                                   queue_params=QueueParameters(arrival_rate_lambda=50.0, service_rate_mu=100.0, retry_rate=0.20)))
    evaluator.add_node(ServiceNode("svc://worker", "BatchWorker", is_vital_root=False, is_disposable=True,
                                   queue_params=QueueParameters(arrival_rate_lambda=20.0, service_rate_mu=50.0, retry_rate=0.10)))

    # Edges: gateway -> orders -> worker
    evaluator.add_edge(DependencyEdge("svc://gateway", "svc://orders", DependencyType.SERVICE_CALL))
    evaluator.add_edge(DependencyEdge("svc://orders", "svc://worker", DependencyType.SERVICE_CALL))
    # gateway -> dns
    evaluator.add_edge(DependencyEdge("svc://gateway", "svc://dns", DependencyType.SERVICE_CALL))

    return evaluator


class TestD15GenericConsequenceModel(unittest.TestCase):
    def setUp(self):
        self.evaluator = build_sample_topology()

    def test_admitted_counterfactual_intervention_across_actions(self):
        # Target disposable batch worker
        cert = self.evaluator.evaluate_interventions("svc://worker", ConsequenceAction.FREEZE)

        self.assertEqual(cert.verdict, ConsequenceVerdict.ADMIT)
        self.assertEqual(cert.recommended_action, ConsequenceAction.FREEZE)
        self.assertIn("svc://worker", cert.blast_radius_nodes)
        self.assertIn("svc://orders", cert.blast_radius_nodes)
        self.assertIn("svc://gateway", cert.blast_radius_nodes)

        # Verify all 5 actions evaluated in trade-offs
        self.assertEqual(len(cert.tradeoffs), 5)
        for act in ConsequenceAction:
            self.assertIn(act.value, cert.tradeoffs)
            tradeoff = cert.tradeoffs[act.value]
            self.assertTrue(tradeoff.is_permitted)
            if act == ConsequenceAction.TERMINATE:
                self.assertFalse(tradeoff.state_reversibility)
            else:
                self.assertTrue(tradeoff.state_reversibility)

    def test_vital_root_safety_veto(self):
        # Attempt to contain CoreDNS
        cert = self.evaluator.evaluate_interventions("svc://dns", ConsequenceAction.FREEZE)
        self.assertEqual(cert.verdict, ConsequenceVerdict.VETO)
        self.assertIn("Safety Veto", cert.reason)
        self.assertIn("svc://dns", cert.vital_services_protected)

    def test_missing_target_returns_unknown(self):
        cert = self.evaluator.evaluate_interventions("svc://ghost_service")
        self.assertEqual(cert.verdict, ConsequenceVerdict.UNKNOWN)
        self.assertIn("missing", cert.reason)
        self.assertTrue(any("HEURISTIC_ESTIMATE" in h for h in cert.heuristic_labels))

    def test_blast_radius_ceiling_veto(self):
        # Set max blast radius to 2
        strict_eval = build_sample_topology()
        strict_eval.max_allowed_blast_radius = 2

        # Blast radius of worker is [worker, orders, gateway] = 3 nodes > 2
        cert = strict_eval.evaluate_interventions("svc://worker")
        self.assertEqual(cert.verdict, ConsequenceVerdict.VETO)
        self.assertIn("exceeds limit", cert.reason)

    def test_retry_amplification_calculation(self):
        q = QueueParameters(arrival_rate_lambda=40.0, service_rate_mu=100.0, retry_rate=0.20)
        # Ar = 1 / (1 - 0.20) = 1.25
        self.assertAlmostEqual(q.retry_amplification_factor(), 1.25, places=4)


if __name__ == "__main__":
    unittest.main()
