# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for Consequence Model, Graph Surgery & Bounded do(A) Analysis (Pass D15/M1).
"""

import unittest
from testbed.phase2.guest.d15_consequence_model import (
    ConsequenceAction,
    ConsequenceEvaluator,
    ConsequenceVerdict,
    DependencyEdge,
    DependencyType,
    QueueParameters,
    ServiceDependencyGraph,
    ServiceNode,
)


class TestD15ConsequenceModel(unittest.TestCase):
    def setUp(self) -> None:
        self.graph = ServiceDependencyGraph(graph_id="test_cluster")
        
        # Vital root services
        self.vital_dns = ServiceNode(
            node_id="svc:dns",
            service_name="CoreDNS",
            is_vital_root=True,
            is_disposable=False,
        )
        self.vital_auth = ServiceNode(
            node_id="svc:auth",
            service_name="AuthAuthority",
            is_vital_root=True,
            is_disposable=False,
        )
        
        # Standard services
        self.frontend = ServiceNode(
            node_id="svc:frontend",
            service_name="WebFrontend",
            is_vital_root=False,
            is_disposable=False,
            queue_params=QueueParameters(arrival_rate_lambda=100.0, service_rate_mu=200.0, retry_rate=0.10),
        )
        self.worker = ServiceNode(
            node_id="svc:worker",
            service_name="WorkerLeaf",
            is_vital_root=False,
            is_disposable=True,
            queue_params=QueueParameters(arrival_rate_lambda=50.0, service_rate_mu=100.0, retry_rate=0.05),
        )
        self.worker_child = ServiceNode(
            node_id="svc:worker_child",
            service_name="WorkerChildTask",
            is_vital_root=False,
            is_disposable=True,
        )

        self.graph.add_node(self.vital_dns)
        self.graph.add_node(self.vital_auth)
        self.graph.add_node(self.frontend)
        self.graph.add_node(self.worker)
        self.graph.add_node(self.worker_child)

        # Dependencies:
        # frontend -> worker (SERVICE_CALL)
        # worker -> worker_child (PARENT_CHILD)
        # frontend -> vital_auth (SERVICE_CALL)
        # worker -> vital_dns (SERVICE_CALL)
        self.graph.add_edge(DependencyEdge("svc:frontend", "svc:worker", DependencyType.SERVICE_CALL))
        self.graph.add_edge(DependencyEdge("svc:worker", "svc:worker_child", DependencyType.PARENT_CHILD))
        self.graph.add_edge(DependencyEdge("svc:frontend", "svc:auth", DependencyType.SERVICE_CALL))
        self.graph.add_edge(DependencyEdge("svc:worker", "svc:dns", DependencyType.SERVICE_CALL))

        self.evaluator = ConsequenceEvaluator(max_allowed_blast_radius=4)

    def test_blast_radius_computation(self) -> None:
        """TEST-D2-071: Blast radius identifies transitive callers dependent on target."""
        # When worker is contained, callers dependent on worker are affected (frontend)
        affected = self.graph.compute_blast_radius("svc:worker")
        self.assertIn("svc:worker", affected)
        self.assertIn("svc:frontend", affected)
        self.assertNotIn("svc:dns", affected)

    def test_vital_root_safety_veto(self) -> None:
        """TEST-D2-072: Containment of vital root service is strictly vetoed."""
        cert = self.evaluator.evaluate_intervention(
            self.graph,
            target_id="svc:dns",
            action=ConsequenceAction.FREEZE,
        )
        self.assertEqual(cert.verdict, ConsequenceVerdict.VETO)
        self.assertIn("Safety Veto", cert.reason)
        self.assertIn("svc:dns", cert.vital_services_protected)
        self.assertFalse(cert.is_admitted())

    def test_vital_service_child_protection(self) -> None:
        """TEST-D2-073: Leaf worker containment protects vital root parents."""
        cert = self.evaluator.evaluate_intervention(
            self.graph,
            target_id="svc:worker",
            action=ConsequenceAction.FREEZE,
        )
        self.assertEqual(cert.verdict, ConsequenceVerdict.ADMIT)
        self.assertTrue(cert.is_admitted())
        self.assertIn("svc:dns", cert.vital_services_protected)
        self.assertIn("svc:auth", cert.vital_services_protected)

    def test_counterfactual_edge_removal(self) -> None:
        """TEST-D2-074: Graph surgery on cloned graph leaves original immutable."""
        orig_digest = self.graph.canonical_digest()
        
        # Clone and remove edge
        cloned = self.graph.clone()
        removed = cloned.remove_edge("svc:frontend", "svc:worker")
        self.assertTrue(removed)
        
        # Original graph digest remains strictly identical
        self.assertEqual(self.graph.canonical_digest(), orig_digest)
        self.assertNotEqual(cloned.canonical_digest(), orig_digest)

    def test_retry_amplification_consequence(self) -> None:
        """TEST-D2-075: Heavy caller retry rate causes predicted queue congestion."""
        # Create caller with high retry rate (0.70)
        fragile_caller = ServiceNode(
            node_id="svc:fragile",
            service_name="FragileClient",
            queue_params=QueueParameters(arrival_rate_lambda=80.0, service_rate_mu=100.0, retry_rate=0.70),
        )
        self.graph.add_node(fragile_caller)
        self.graph.add_edge(DependencyEdge("svc:fragile", "svc:worker", DependencyType.SERVICE_CALL))

        cert = self.evaluator.evaluate_intervention(
            self.graph,
            target_id="svc:worker",
            action=ConsequenceAction.FREEZE,
        )
        self.assertGreater(cert.modeled_retry_amplification, 1.5)
        self.assertIn("QUEUE_OVERFLOW_PREDICTED", cert.uncertainty_flags)

    def test_unknown_target_uncertainty(self) -> None:
        """Explicit uncertainty returns UNKNOWN for unobserved target."""
        cert = self.evaluator.evaluate_intervention(
            self.graph,
            target_id="svc:nonexistent_target",
            action=ConsequenceAction.FREEZE,
        )
        self.assertEqual(cert.verdict, ConsequenceVerdict.UNKNOWN)
        self.assertTrue(cert.is_heuristic)
        self.assertIn("UNKNOWN_TARGET", cert.uncertainty_flags)


if __name__ == "__main__":
    unittest.main()
