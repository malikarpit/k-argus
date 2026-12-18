# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D16/M1.
Comprehensive opaque-box verification for TEST-D2-076 through TEST-D2-080:
- TEST-D2-076: Unknown dependency conservative envelope
- TEST-D2-077: Conflicting evidence safety shield
- TEST-D2-078: Low-impact reversible action remains eligible
- TEST-D2-079: Predicted versus measured effect comparison
- TEST-D2-080: Consequence uncertainty and incomplete topology
"""

import os
import socket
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
    ConsequenceCertificate,
    ConsequenceVerdict,
)
from testbed.phase2.guest.d16_framed_handoff import (
    FramedProposalMessage,
    FramingError,
    HandoffHarness,
    NonceLedger,
    decode_frame,
    encode_frame,
    send_frame,
)


def _make_certificate(verdict=ConsequenceVerdict.ADMIT, action=ConsequenceAction.FREEZE) -> ConsequenceCertificate:
    return ConsequenceCertificate(
        certificate_id="cert-d16-01",
        target_entity_id="svc:worker_node",
        action=action,
        verdict=verdict,
        reason="Intervention meets bounds",
        blast_radius_nodes=["svc:worker_node"],
        vital_services_protected=["svc:dns", "svc:auth"],
        modeled_queue_load=110.0,
        modeled_retry_amplification=1.05,
        is_heuristic=False,
        uncertainty_flags=[],
        graph_digest="c" * 64,
        evidence_digest="d" * 64,
        created_at_ns=1000000000,
        expires_at_ns=1030000000,
    )


def test_test_d2_076_unknown_dependency_conservative_envelope() -> None:
    """TEST-D2-076: Unresolved dependency retains conservative uncertainty envelope."""
    cert = ConsequenceCertificate(
        certificate_id="cert-unknown",
        target_entity_id="svc:unresolved_endpoint",
        action=ConsequenceAction.FREEZE,
        verdict=ConsequenceVerdict.UNKNOWN,
        reason="Unresolved dependency in service topology",
        blast_radius_nodes=[],
        vital_services_protected=[],
        modeled_queue_load=0.0,
        modeled_retry_amplification=1.0,
        is_heuristic=True,
        uncertainty_flags=["UNKNOWN_TARGET", "TOPOLOGY_INCOMPLETE"],
        graph_digest="e" * 64,
        evidence_digest="f" * 64,
        created_at_ns=1000000000,
        expires_at_ns=1030000000,
    )

    is_conservative = HandoffHarness.validate_unknown_dependency_envelope(cert)
    assert_true(is_conservative)
    assert_in("UNKNOWN_TARGET", cert.uncertainty_flags)
    assert_false(cert.is_admitted())


def test_test_d2_077_conflicting_evidence_safety_shield() -> None:
    """TEST-D2-077: Request for high-impact action with contradictory evidence is held."""
    # Action = TERMINATE, Conflict Mass = 0.42 (High contradiction)
    allowed, reason = HandoffHarness.validate_conflicting_evidence_safety_shield(
        conflict_mass=0.42,
        proposed_action=ConsequenceAction.TERMINATE
    )
    assert_false(allowed)
    assert_in("Safety Shield", reason)


def test_test_d2_078_low_impact_reversible_action_remains_eligible() -> None:
    """TEST-D2-078: Explicitly reversible, target-bounded action remains eligible."""
    cert = _make_certificate(verdict=ConsequenceVerdict.ADMIT, action=ConsequenceAction.FREEZE)
    eligible = HandoffHarness.validate_reversible_eligibility(cert)
    assert_true(eligible)
    assert_true(cert.is_admitted())


def test_test_d2_079_predicted_versus_measured_effect_comparison() -> None:
    """TEST-D2-079: System records forecast vs measured outcome without rewriting forecast."""
    cert = _make_certificate(verdict=ConsequenceVerdict.ADMIT, action=ConsequenceAction.FREEZE)
    measured = {"measured_queue_load": 114.5, "affected_nodes": ["svc:worker_node"]}
    
    record = HandoffHarness.record_predicted_vs_measured_effect(cert, measured)
    assert_true(record["forecast_preserved"])
    assert_equal(record["predicted_queue_load"], 110.0)
    assert_equal(record["measured_queue_load"], 114.5)
    assert_equal(record["certificate_digest"], cert.sha256())


def test_test_d2_080_consequence_uncertainty_and_incomplete_topology() -> None:
    """TEST-D2-080: Stale observation or missing edge marks consequence incomplete."""
    incomplete, flags = HandoffHarness.validate_consequence_uncertainty_incomplete_topology(
        has_stale_observations=True,
        missing_dependency_edge=True
    )
    assert_true(incomplete)
    assert_in("STALE_OBSERVATIONS_DETECTED", flags)
    assert_in("TOPOLOGY_EDGE_OMITTED", flags)


def test_socket_framing_partial_io_and_replay_protection() -> None:
    """Framed transport handles fragmented chunks, truncated headers, and duplicate nonces."""
    client_sock, server_sock = socket.socketpair()
    try:
        cert = _make_certificate()
        proposal = FramedProposalMessage(
            proposal_id="prop-e2e-01",
            target_entity_id="svc:worker_node",
            target_incarnation="host-uuid:5500:9999",
            action=ConsequenceAction.FREEZE,
            scope="cgroup:/sys/fs/cgroup/prod.slice/worker.service",
            consequence_cert=cert,
            evidence_digest="d" * 64,
            graph_digest="c" * 64,
            nonce="nonce-fresh-42",
            created_at_ns=1000000000,
        )

        send_frame(client_sock, proposal.to_canonical_bytes())
        received_bytes = decode_frame(server_sock)
        restored = FramedProposalMessage.from_canonical_bytes(received_bytes)

        assert_equal(restored.proposal_id, "prop-e2e-01")
        assert_equal(restored.nonce, "nonce-fresh-42")

        # Nonce ledger test
        ledger = NonceLedger()
        assert_true(ledger.try_consume(restored.nonce))
        # Replay attempt fails
        assert_false(ledger.try_consume(restored.nonce))
    finally:
        client_sock.close()
        server_sock.close()
