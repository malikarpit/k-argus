# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D15/M1.
Comprehensive opaque-box verification for TEST-D2-071 through TEST-D2-075:
- TEST-D2-071: Dependency-aware blast radius
- TEST-D2-072: Root service safety veto
- TEST-D2-073: Vital-service child protection
- TEST-D2-074: Counterfactual edge removal sensitivity
- TEST-D2-075: Retry amplification consequence
"""

import os
import sys

# Ensure repository root and modules are in sys.path
E2E_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TESTBED_DIR = os.path.dirname(E2E_DIR)
REPO_ROOT = os.path.dirname(TESTBED_DIR)
if TESTBED_DIR not in sys.path:
    sys.path.insert(0, TESTBED_DIR)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
if os.path.join(REPO_ROOT, "testbed/phase2/guest") not in sys.path:
    sys.path.insert(0, os.path.join(REPO_ROOT, "testbed/phase2/guest"))

from e2e.common.assertions import (
    assert_equal,
    assert_false,
    assert_ge,
    assert_in,
    assert_not_equal,
    assert_not_in,
    assert_true,
)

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


def _build_ten_node_dependency_topology() -> ServiceDependencyGraph:
    """Builds a realistic 10-service cluster topology with vital roots and workloads."""
    graph = ServiceDependencyGraph(graph_id="phase2_cluster_topo")
    
    # Vital roots (N01: DNS, N02: Auth, N03: Watchdog)
    graph.add_node(ServiceNode("svc:n01_dns", "CoreDNS", is_vital_root=True, is_disposable=False))
    graph.add_node(ServiceNode("svc:n02_auth", "KargusAuth", is_vital_root=True, is_disposable=False))
    graph.add_node(ServiceNode("svc:n03_watchdog", "SystemWatchdog", is_vital_root=True, is_disposable=False))

    # Infrastructure & Gateway
    graph.add_node(ServiceNode("svc:n04_gateway", "APIGateway", is_vital_root=False, is_disposable=False,
                               queue_params=QueueParameters(arrival_rate_lambda=200.0, service_rate_mu=300.0, retry_rate=0.05)))
    graph.add_node(ServiceNode("svc:n05_broker", "ObservationBroker", is_vital_root=False, is_disposable=False))
    
    # Workload microservices
    graph.add_node(ServiceNode("svc:n06_orders", "OrderProcessor", is_vital_root=False, is_disposable=True,
                               queue_params=QueueParameters(arrival_rate_lambda=80.0, service_rate_mu=120.0, retry_rate=0.15)))
    graph.add_node(ServiceNode("svc:n07_payments", "PaymentGateway", is_vital_root=False, is_disposable=True,
                               queue_params=QueueParameters(arrival_rate_lambda=50.0, service_rate_mu=100.0, retry_rate=0.20)))
    graph.add_node(ServiceNode("svc:n08_disposable_worker", "BatchWorker", is_vital_root=False, is_disposable=True,
                               queue_params=QueueParameters(arrival_rate_lambda=30.0, service_rate_mu=60.0, retry_rate=0.10)))
    graph.add_node(ServiceNode("svc:n09_worker_task", "WorkerTaskChild", is_vital_root=False, is_disposable=True))
    graph.add_node(ServiceNode("svc:n10_analytics", "AnalyticsSink", is_vital_root=False, is_disposable=True))

    # Edges
    # Gateway calls Orders and Payments
    graph.add_edge(DependencyEdge("svc:n04_gateway", "svc:n06_orders", DependencyType.SERVICE_CALL))
    graph.add_edge(DependencyEdge("svc:n04_gateway", "svc:n07_payments", DependencyType.SERVICE_CALL))
    
    # Orders calls Payments and Worker
    graph.add_edge(DependencyEdge("svc:n06_orders", "svc:n07_payments", DependencyType.SERVICE_CALL))
    graph.add_edge(DependencyEdge("svc:n06_orders", "svc:n08_disposable_worker", DependencyType.SERVICE_CALL))
    
    # Worker spawns Child task
    graph.add_edge(DependencyEdge("svc:n08_disposable_worker", "svc:n09_worker_task", DependencyType.PARENT_CHILD))

    # Services depend on DNS and Auth
    graph.add_edge(DependencyEdge("svc:n04_gateway", "svc:n01_dns", DependencyType.SERVICE_CALL))
    graph.add_edge(DependencyEdge("svc:n04_gateway", "svc:n02_auth", DependencyType.SERVICE_CALL))
    graph.add_edge(DependencyEdge("svc:n07_payments", "svc:n02_auth", DependencyType.SERVICE_CALL))

    return graph


def test_test_d2_071_dependency_aware_blast_radius() -> None:
    """TEST-D2-071: Affected services reflect declared dependency edges and parameters."""
    graph = _build_ten_node_dependency_topology()
    evaluator = ConsequenceEvaluator(max_allowed_blast_radius=6)
    
    # Contain disposable batch worker
    cert = evaluator.evaluate_intervention(
        graph,
        target_id="svc:n08_disposable_worker",
        action=ConsequenceAction.FREEZE,
    )
    
    # Blast radius should trace callers: batch worker -> orders -> gateway
    assert_equal(cert.verdict, ConsequenceVerdict.ADMIT)
    assert_true(cert.is_admitted())
    assert_in("svc:n08_disposable_worker", cert.blast_radius_nodes)
    assert_in("svc:n06_orders", cert.blast_radius_nodes)
    assert_in("svc:n04_gateway", cert.blast_radius_nodes)
    # Vital roots should NOT be in blast radius
    assert_not_in("svc:n01_dns", cert.blast_radius_nodes)
    assert_not_in("svc:n02_auth", cert.blast_radius_nodes)


def test_test_d2_072_root_service_safety_veto() -> None:
    """TEST-D2-072: Request to contain vital root service is strictly vetoed."""
    graph = _build_ten_node_dependency_topology()
    evaluator = ConsequenceEvaluator()
    
    cert = evaluator.evaluate_intervention(
        graph,
        target_id="svc:n01_dns",
        action=ConsequenceAction.FREEZE,
    )
    
    assert_equal(cert.verdict, ConsequenceVerdict.VETO)
    assert_false(cert.is_admitted())
    assert_in("Safety Veto", cert.reason)
    assert_in("svc:n01_dns", cert.vital_services_protected)


def test_test_d2_073_vital_service_child_protection() -> None:
    """TEST-D2-073: Leaf worker containment protects vital root parents and siblings."""
    graph = _build_ten_node_dependency_topology()
    evaluator = ConsequenceEvaluator()
    
    # Contain payment service
    cert = evaluator.evaluate_intervention(
        graph,
        target_id="svc:n07_payments",
        action=ConsequenceAction.FREEZE,
    )
    
    # Vital auth service and DNS remain fully protected
    assert_in("svc:n01_dns", cert.vital_services_protected)
    assert_in("svc:n02_auth", cert.vital_services_protected)
    assert_in("svc:n03_watchdog", cert.vital_services_protected)


def test_test_d2_074_counterfactual_edge_removal_sensitivity() -> None:
    """TEST-D2-074: Graph surgery clone modification leaves original assessment immutable."""
    graph = _build_ten_node_dependency_topology()
    initial_digest = graph.canonical_digest()
    
    cloned = graph.clone()
    cloned.remove_edge("svc:n04_gateway", "svc:n06_orders")
    
    # Original graph remains untouched
    assert_equal(graph.canonical_digest(), initial_digest)
    assert_not_equal(cloned.canonical_digest(), initial_digest)


def test_test_d2_075_retry_amplification_consequence() -> None:
    """TEST-D2-075: Excessive retries amplify downstream load and surface uncertainty."""
    graph = _build_ten_node_dependency_topology()
    
    # Reconfigure orders with high retry rate
    fragile_orders = ServiceNode("svc:n06_orders", "OrderProcessor",
                                 queue_params=QueueParameters(arrival_rate_lambda=95.0, service_rate_mu=100.0, retry_rate=0.65))
    graph.add_node(fragile_orders)
    
    evaluator = ConsequenceEvaluator()
    cert = evaluator.evaluate_intervention(
        graph,
        target_id="svc:n08_disposable_worker",
        action=ConsequenceAction.FREEZE,
    )
    
    assert_ge(cert.modeled_retry_amplification, 1.2)
    assert_in("QUEUE_OVERFLOW_PREDICTED", cert.uncertainty_flags)
