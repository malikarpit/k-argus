# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D22/M1.
Comprehensive opaque-box verification for TEST-D2-096 through TEST-D2-100:
- TEST-D2-096: Assessor process crash during proposal send
- TEST-D2-097: Short stream header/body I/O
- TEST-D2-098: Authority unavailable timeout
- TEST-D2-099: Relay loss and recovery
- TEST-D2-100: Queue exhaustion and backpressure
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

from testbed.phase2.guest.d15_consequence_model import ConsequenceAction
from testbed.phase2.guest.d17_authorization_basis import CapabilityToken
from testbed.phase2.guest.d18_target_admission import AdmissionReceipt, AdmissionVerdict
from testbed.phase2.guest.d19_cgroup_freeze import (
    ExternalWorkloadOracle,
    NodePEPActuator,
)
from testbed.phase2.guest.d22_safe_recovery import (
    FaultSimulationHarness,
    RecoveryStatus,
    SafeRecoveryReconciler,
)


def test_test_d2_096_assessor_process_crash_during_proposal_send() -> None:
    """TEST-D2-096: Crash during frame fails closed without duplicate minting."""
    ledger = {}
    res = FaultSimulationHarness.simulate_assessor_crash(
        crash_stage="DURING_FRAME",
        proposal_ledger=ledger,
        nonce="nonce-crash-test-96"
    )
    assert_false(res["partial_authority_granted"])
    assert_true(res["duplicate_mint_prevented"])


def test_test_d2_097_short_stream_header_body_io() -> None:
    """TEST-D2-097: Partial I/O fails closed; healthy follow-up succeeds."""
    res = FaultSimulationHarness.simulate_short_stream_io()
    assert_true(res["failed_closed_on_partial"])
    assert_true(res["valid_followup_recovered"])


def test_test_d2_098_authority_unavailable_timeout() -> None:
    """TEST-D2-098: Dead authority service triggers bounded timeout with zero capability."""
    res = FaultSimulationHarness.simulate_authority_unavailable_timeout(deadline_ms=60)
    assert_true(res["timed_out"])
    assert_true(res["zero_capability_emitted"])
    assert_ge(res["elapsed_ms"], 45.0)


def test_test_d2_099_relay_loss_and_recovery() -> None:
    """TEST-D2-099: Packet drops surfaced with gap markers; zero false arrivals."""
    res = FaultSimulationHarness.simulate_relay_loss_and_recovery(packets_sent=40, drop_fraction=0.30)
    assert_true(res["loss_surfaced"])
    assert_equal(res["false_arrivals"], 0)
    assert_ge(res["gap_markers_emitted"], 10)


def test_test_d2_100_queue_exhaustion_and_backpressure() -> None:
    """TEST-D2-100: Ingress queue overflow surfaces backpressure and drops; recovers cleanly."""
    res = FaultSimulationHarness.simulate_queue_backpressure(queue_capacity=40, flood_count=100)
    assert_true(res["backpressure_active"])
    assert_ge(res["dropped_events"], 50)
    assert_true(res["fresh_event_recovered"])


def test_safe_lease_auto_expiry_thaw() -> None:
    """Safe recovery reconciler autonomously thaws expired cgroup lease."""
    actuator = NodePEPActuator()
    reconciler = SafeRecoveryReconciler(actuator)
    oracle = ExternalWorkloadOracle("worker", "h", 1, 2, 10)

    now_ns = 1000000000
    cap = CapabilityToken(
        token_id="c-exp", proposal_id="p", target_id="svc:w", target_incarnation="h:1:2",
        action=ConsequenceAction.FREEZE, scope="cgroup:/sys/fs/cgroup/prod.slice/worker.service",
        policy_epoch=1, issued_at_ns=now_ns, expires_at_ns=now_ns + 1_000_000_000,  # 1s lease
        nonce="n-exp", issuer_id="auth", signature="sig", undo_token_id="undo-exp"
    )
    receipt = AdmissionReceipt("a", "c-exp", AdmissionVerdict.ADMITTED, True, "ok", "svc:w", ConsequenceAction.FREEZE, 1, now_ns, "n-exp")
    actuator.execute_cgroup_action(receipt, cap, oracle)
    assert_true(oracle.is_frozen)

    # Reconcile after expiry (monotonic = now_ns + 3s)
    events = reconciler.reconcile_expired_leases(
        current_monotonic_ns=now_ns + 3_000_000_000,
        oracle_map={"cgroup:/sys/fs/cgroup/prod.slice/worker.service": oracle}
    )
    assert_equal(len(events), 1)
    assert_equal(events[0]["status"], RecoveryStatus.AUTO_THAWED_ON_EXPIRY.value)
    assert_false(oracle.is_frozen)
