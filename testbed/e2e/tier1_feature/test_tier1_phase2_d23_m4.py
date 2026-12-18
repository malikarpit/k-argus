# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D23/M4.
Comprehensive verification for Pass D23/M4:
- Finite non-escalating analytical policy adaptation lifecycle (ENG-11-B01/B02, ADR-0026, P8)
- Candidate generation, zero-authority shadow observation, refinement, and activation
- Poisoning rejection against untrusted/unadmitted peer feedback
- Anti-cycling and dwell-time oscillation suppression
- Evaluation timeout retaining old safe state (RETAIN_OLD_SAFE_STATE)
- Current-state-verified rollback to baseline safe profile without capability expansion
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
    assert_true,
)

from testbed.phase2.guest.d23_policy_adaptation_lifecycle import (
    MIN_ACTIVATION_DWELL_NS,
    MIN_SHADOW_DWELL_NS,
    LifecycleState,
    PolicyAdaptationEngine,
    PolicyProfile,
)


def test_d23_m4_adaptation_lifecycle_and_transition_receipt() -> None:
    """Pass D23/M4: Validates candidate shadow evaluation, refinement, activation, and receipt generation."""
    engine = PolicyAdaptationEngine(initial_profile_id="BASELINE_STABLE", initial_epoch=1)
    now_ns = 1_700_000_000_000_000_000

    cand, status = engine.propose_candidate(
        target_profile_id="HIGH_ALERT_CONTAINMENT",
        evidence_digest="sha256-e2e-evidence-digest-01",
        proposer_reputation=0.92,
        is_trusted_origin=True,
        now_ns=now_ns,
    )
    assert_true(cand is not None, "Candidate must be proposed successfully")
    assert_equal(status, "PROPOSED")
    assert_equal(cand.state, LifecycleState.CANDIDATE)

    # Move to shadow mode (zero execution authority!)
    ok_shadow, _ = engine.start_shadow_evaluation(cand.candidate_id, now_ns=now_ns)
    assert_true(ok_shadow)
    assert_equal(cand.state, LifecycleState.SHADOW)

    # Accumulate shadow samples
    for idx in range(4):
        ok_obs, _ = engine.feed_shadow_observation(cand.candidate_id, 0.70, 0.65)
        assert_true(ok_obs)

    # Refine candidate after dwell time
    refine_time = now_ns + MIN_SHADOW_DWELL_NS + 500_000_000
    ok_refine, _ = engine.refine_and_verify_candidate(cand.candidate_id, now_ns=refine_time)
    assert_true(ok_refine)
    assert_equal(cand.state, LifecycleState.REFINEMENT)

    # Activate
    rcpt, act_status = engine.activate_candidate(cand.candidate_id, now_ns=refine_time)
    assert_true(rcpt is not None)
    assert_equal(act_status, "ACTIVATION_SUCCESSFUL")
    assert_equal(engine.active_profile.profile_id, "HIGH_ALERT_CONTAINMENT")
    assert_equal(engine.active_epoch, 2)
    assert_equal(rcpt.from_profile, "BASELINE_STABLE")
    assert_equal(rcpt.to_profile, "HIGH_ALERT_CONTAINMENT")
    assert_ge(len(rcpt.state_digest), 32)


def test_d23_m4_adaptation_poisoning_oscillation_and_rollback() -> None:
    """Pass D23/M4: Validates poisoning rejection, anti-cycling suppression, timeout, and safe rollback."""
    engine = PolicyAdaptationEngine(initial_profile_id="BASELINE_STABLE", initial_epoch=1)
    now_ns = 1_700_000_000_000_000_000

    # 1. Poisoning rejection
    cand_poison, p_status = engine.propose_candidate(
        target_profile_id="HIGH_ALERT_CONTAINMENT",
        evidence_digest="sha256-poisoned",
        proposer_reputation=0.30,  # Below threshold
        is_trusted_origin=False,
        now_ns=now_ns,
    )
    assert_true(cand_poison is None)
    assert_equal(p_status, "REJECTED_POISONING_ATTEMPT")

    # 2. Timeout retaining safe state
    cand_to, _ = engine.propose_candidate(
        target_profile_id="HIGH_ALERT_CONTAINMENT",
        evidence_digest="sha256-valid",
        proposer_reputation=0.90,
        is_trusted_origin=True,
        now_ns=now_ns,
    )
    assert_true(cand_to is not None)
    engine.start_shadow_evaluation(cand_to.candidate_id, now_ns=now_ns)
    rcpt_to, to_status = engine.handle_evaluation_timeout(cand_to.candidate_id, now_ns=now_ns + 15_000_000_000)
    assert_equal(to_status, "RETAIN_OLD_SAFE_STATE")
    assert_equal(engine.active_profile.profile_id, "BASELINE_STABLE")
    assert_equal(rcpt_to.action, "TIMEOUT_CANCEL")

    # 3. Successful transition followed by verified rollback
    cand_trans, _ = engine.propose_candidate(
        target_profile_id="HIGH_ALERT_CONTAINMENT",
        evidence_digest="sha256-valid-2",
        proposer_reputation=0.95,
        is_trusted_origin=True,
        now_ns=now_ns,
    )
    assert_true(cand_trans is not None)
    engine.start_shadow_evaluation(cand_trans.candidate_id, now_ns=now_ns)
    for _ in range(4):
        engine.feed_shadow_observation(cand_trans.candidate_id, 0.8, 0.6)
    act_time = now_ns + MIN_SHADOW_DWELL_NS + 100
    engine.refine_and_verify_candidate(cand_trans.candidate_id, now_ns=act_time)
    engine.activate_candidate(cand_trans.candidate_id, now_ns=act_time)
    assert_equal(engine.active_profile.profile_id, "HIGH_ALERT_CONTAINMENT")

    # Anti-cycling check: immediate proposal flapping rejected
    cand_flap, flap_status = engine.propose_candidate(
        target_profile_id="CONSERVATIVE_PARTITION_DEFENSE",
        evidence_digest="sha256-valid-3",
        proposer_reputation=0.95,
        is_trusted_origin=True,
        now_ns=act_time + 5_000_000_000,  # Within 30s dwell window
    )
    assert_true(cand_flap is None)
    assert_in("REJECTED_POLICY_OSCILLATION:DWELL_ACTIVE", flap_status)

    # 4. Verified Rollback to BASELINE_STABLE
    rcpt_rb, rb_status = engine.rollback_to_safe_state(
        "Adversarial drift detected across audience workers",
        now_ns=act_time + 10_000_000_000,
    )
    assert_equal(rb_status, "ROLLBACK_SUCCESSFUL")
    assert_equal(engine.active_profile.profile_id, "BASELINE_STABLE")
    assert_equal(engine.active_epoch, 3)
    assert_equal(rcpt_rb.action, "ROLLBACK")
