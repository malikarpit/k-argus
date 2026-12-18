# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D22/M4.
Comprehensive verification for Pass D22/M4:
- Fault recovery matrix recheck under integrated policy adaptation (ENG-10-B02/B04/B05, ENG-11-B03, ENG-12-B04)
- Autonomous lease expiry recovery within <= 2000ms deadline across all enabled backends
- PEP SIGKILL / crash recovery without blind map clears
- Authority loss fail-closed safe hold (E0)
- Failed undo rejection and adaptation engine rollback reconciliation
"""

import dataclasses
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
    assert_le,
    assert_not_equal,
    assert_true,
)

from testbed.phase2.guest.d17_audience_authority_revalidation import AudienceProposal
from testbed.phase2.guest.d22_adaptation_fault_recovery import (
    AdaptationFaultRecoveryReconciler,
    BackendKind,
    TargetExecutionState,
)


def test_d22_m4_fault_recovery_deadline_and_clean_state() -> None:
    """Pass D22/M4: Validates autonomous lease expiry recovery within <= 2000ms across all backends."""
    reconciler = AdaptationFaultRecoveryReconciler(node_id="node-01", initial_epoch=4)
    target = "target://node-01/cgroup/audience-worker-01"
    presenter_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIValidE2EPresenterKeyD22M4"
    now_ns = 1_700_000_000_000_000_000

    for backend in [BackendKind.CGROUP_FREEZE, BackendKind.BPF_DENY_MAP, BackendKind.CGROUP_NEW_CONNECT]:
        reconciler.register_target_backend(target, backend)
        chal = reconciler.pep.issue_challenge(target, now_ns=now_ns)
        prop = AudienceProposal(
            proposal_id=f"e2e-prop-d22-{backend.value}",
            target_id=target,
            target_node="node-01",
            proposer_id="audience-runner",
            action="FREEZE",
            policy_epoch=4,
            proposal_nonce=f"nonce-d22-e2e-{backend.value}",
            created_at_ns=now_ns,
            evidence_summary={"n_eff": 2.5, "uncertainty": 0.05},
            consequence_cert={"verdict": "PERMIT", "blast_radius": 0.10},
            requested_lease_ns=3_000_000_000,
        )
        token, _ = reconciler.store.evaluate_proposal(prop, chal.nonce, presenter_key, now_ns=now_ns)
        applied = reconciler.apply_admitted_containment(target, backend, token, presenter_key, now_ns)
        assert_true(applied, f"Containment must be applied for backend {backend.value}")

        # Execute expiry recovery
        rcpt = reconciler.test_fault_lease_expiry(target, now_ns)

        assert_true(rcpt.deadline_satisfied, "Recovery must complete within <= 2000ms")
        assert_le(rcpt.recovery_duration_ms, 2000.0)
        assert_true(rcpt.blind_map_clear_avoided)
        assert_equal(rcpt.post_state, TargetExecutionState.RECOVERED)


def test_d22_m4_fault_matrix_sigkill_auth_loss_and_rollback() -> None:
    """Pass D22/M4: Validates PEP crash, authority disconnect, bad undo, and adaptation rollback."""
    reconciler = AdaptationFaultRecoveryReconciler(node_id="node-01", initial_epoch=4)
    target = "target://node-01/cgroup/audience-worker-01"
    presenter_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIValidE2EPresenterKeyD22M4"
    now_ns = 1_700_000_000_000_000_000

    reconciler.register_target_backend(target, BackendKind.CGROUP_FREEZE)
    chal = reconciler.pep.issue_challenge(target, now_ns=now_ns)
    prop = AudienceProposal(
        proposal_id="e2e-prop-d22-matrix",
        target_id=target,
        target_node="node-01",
        proposer_id="audience-runner",
        action="FREEZE",
        policy_epoch=4,
        proposal_nonce="nonce-d22-e2e-matrix",
        created_at_ns=now_ns,
        evidence_summary={"n_eff": 2.5, "uncertainty": 0.05},
        consequence_cert={"verdict": "PERMIT", "blast_radius": 0.10},
        requested_lease_ns=3_000_000_000,
    )
    token, undo_token = reconciler.store.evaluate_proposal(prop, chal.nonce, presenter_key, now_ns=now_ns)
    reconciler.apply_admitted_containment(target, BackendKind.CGROUP_FREEZE, token, presenter_key, now_ns)

    # 1. PEP SIGKILL / crash
    r_sigkill = reconciler.test_fault_pep_sigkill_restart(target, now_ns)
    assert_true(r_sigkill.deadline_satisfied)
    assert_true(r_sigkill.blind_map_clear_avoided)
    assert_equal(r_sigkill.post_state, TargetExecutionState.SAFE_HOLD)

    # 2. Authority loss
    r_auth = reconciler.test_fault_authority_loss(target, now_ns)
    assert_true(r_auth.deadline_satisfied)
    assert_equal(r_auth.post_state, TargetExecutionState.SAFE_HOLD)

    # 3. Failed undo rejection
    bad_undo = dataclasses.replace(undo_token, signature="corrupt_sig_99")
    r_undo = reconciler.test_fault_failed_undo_rejection(target, bad_undo, presenter_key, now_ns)
    assert_true(r_undo.deadline_satisfied)
    assert_equal(r_undo.post_state, TargetExecutionState.SAFE_HOLD)

    # 4. Adaptation engine rollback
    r_adapt = reconciler.test_fault_adaptation_rollback_recovery(target, now_ns)
    assert_true(r_adapt.deadline_satisfied)
    assert_true(r_adapt.epoch_incremented)
    assert_equal(r_adapt.post_state, TargetExecutionState.SAFE_HOLD)
