# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D15/M4.
Comprehensive verification for Pass D15/M4:
- Broader typed consequence modeling bound to canonical target anchors
- Counterfactual do(A) analysis across all 5 actions (HOLD, FREEZE, BLOCK, ISOLATE, TERMINATE)
- Essential-service and blast-radius safety vetoes
- Graceful degradation to UNKNOWN for missing/unsupported models
- Labeled heuristics and Jackson network equation provenance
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
    assert_almost_equal,
    assert_equal,
    assert_false,
    assert_ge,
    assert_in,
    assert_le,
    assert_not_equal,
    assert_true,
)

from testbed.phase2.guest.d15_generic_consequence_model import (
    GenericConsequenceEvaluator,
    ServiceNode,
    DependencyEdge,
    DependencyType,
    QueueParameters,
    ConsequenceAction,
    ConsequenceVerdict,
)


def _build_test_topology(max_radius: int = 6) -> GenericConsequenceEvaluator:
    evaluator = GenericConsequenceEvaluator(max_allowed_blast_radius=max_radius)

    # Vital roots
    evaluator.add_node(ServiceNode("target://node-01/dns", "CoreDNS", is_vital_root=True))
    evaluator.add_node(ServiceNode("target://node-02/auth", "KargusAuth", is_vital_root=True))

    # Business services
    evaluator.add_node(ServiceNode("target://node-03/gateway", "APIGateway", is_vital_root=False, is_disposable=False))
    evaluator.add_node(ServiceNode("target://node-04/orders", "OrderProcessor", is_vital_root=False, is_disposable=True,
                                   queue_params=QueueParameters(arrival_rate_lambda=80.0, service_rate_mu=150.0, retry_rate=0.15)))
    evaluator.add_node(ServiceNode("target://node-05/worker", "BatchWorker", is_vital_root=False, is_disposable=True,
                                   queue_params=QueueParameters(arrival_rate_lambda=30.0, service_rate_mu=60.0, retry_rate=0.10)))

    # Edges
    evaluator.add_edge(DependencyEdge("target://node-03/gateway", "target://node-04/orders", DependencyType.SERVICE_CALL))
    evaluator.add_edge(DependencyEdge("target://node-04/orders", "target://node-05/worker", DependencyType.SERVICE_CALL))
    evaluator.add_edge(DependencyEdge("target://node-03/gateway", "target://node-01/dns", DependencyType.SERVICE_CALL))

    return evaluator


def test_d15_m4_generic_counterfactual_interventions() -> None:
    """Pass D15/M4: Proves counterfactual do(A) analysis across all 5 candidate actions."""
    evaluator = _build_test_topology(max_radius=6)
    target = "target://node-05/worker"

    cert = evaluator.evaluate_interventions(target, ConsequenceAction.FREEZE)

    assert_equal(cert.verdict, ConsequenceVerdict.ADMIT)
    assert_equal(cert.recommended_action, ConsequenceAction.FREEZE)
    assert_in(target, cert.blast_radius_nodes)
    assert_in("target://node-04/orders", cert.blast_radius_nodes)
    assert_in("target://node-03/gateway", cert.blast_radius_nodes)

    # Vital roots safe
    assert_in("target://node-01/dns", cert.vital_services_protected)
    assert_in("target://node-02/auth", cert.vital_services_protected)

    # All 5 actions trade-offs present
    assert_equal(len(cert.tradeoffs), 5)
    for act in ConsequenceAction:
        assert_in(act.value, cert.tradeoffs)
        to = cert.tradeoffs[act.value]
        assert_true(to.is_permitted)
        if act == ConsequenceAction.TERMINATE:
            assert_false(to.state_reversibility)
        else:
            assert_true(to.state_reversibility)


def test_d15_m4_safety_vetoes_and_unknown_cases() -> None:
    """Pass D15/M4: Proves vital root veto, blast radius ceiling veto, and missing UNKNOWN."""
    evaluator = _build_test_topology(max_radius=6)

    # 1. Vital root safety veto
    cert_root = evaluator.evaluate_interventions("target://node-01/dns", ConsequenceAction.FREEZE)
    assert_equal(cert_root.verdict, ConsequenceVerdict.VETO)
    assert_in("Safety Veto", cert_root.reason)

    # 2. Blast radius ceiling veto
    evaluator.max_allowed_blast_radius = 2  # blast radius is 3 (worker, orders, gateway)
    cert_radius = evaluator.evaluate_interventions("target://node-05/worker", ConsequenceAction.FREEZE)
    assert_equal(cert_radius.verdict, ConsequenceVerdict.VETO)
    assert_in("exceeds limit", cert_radius.reason)

    # 3. Missing anchor returns UNKNOWN
    cert_unknown = evaluator.evaluate_interventions("target://node-99/nonexistent")
    assert_equal(cert_unknown.verdict, ConsequenceVerdict.UNKNOWN)
    assert_in("missing", cert_unknown.reason)
    assert_true(any("HEURISTIC_ESTIMATE" in h for h in cert_unknown.heuristic_labels))
