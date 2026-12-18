# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D17/M4.
Comprehensive verification for Pass D17/M4:
- Revalidated strict independent authority under generic audience-workload bases
- Authenticated ingestion of consequence certificates and target enrollment
- Independent Zone 3A verification: target, certificate, blast radius, evidence support, lease, undo
- Non-compensatory root service vetoes (vital system slices protected)
- Comprehensive negative refusal matrix with zero execution effect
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

from testbed.phase2.guest.d17_audience_authority_revalidation import (
    AudienceAuthorityStore,
    AudienceCapabilityToken,
    AudienceProposal,
    AudienceTargetEnrollment,
)


def test_d17_m4_audience_authority_enrollment_and_positive_minting() -> None:
    """Pass D17/M4: Validates positive capability minting and paired undo tokens for enrolled audience target."""
    store = AudienceAuthorityStore(policy_epoch=4)
    target = "target://node-01/cgroup/audience-worker-01"
    chal = "pep-chal-node01-778899aabbcc"
    pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIValidPresenterPubkeyAudience"

    prop = AudienceProposal(
        proposal_id="e2e-prop-d17-m4-01",
        target_id=target,
        target_node="node-01",
        proposer_id="audience-runner",
        action="FREEZE",
        policy_epoch=4,
        proposal_nonce="nonce-e2e-d17-m4-pos",
        created_at_ns=1_700_000_000_000_000_000,
        evidence_summary={"n_eff": 2.8, "uncertainty": 0.04, "evidence_count": 5},
        consequence_cert={"verdict": "PERMIT", "blast_radius": 0.15},
        requested_lease_ns=3_000_000_000,
    )

    token, undo_token = store.evaluate_proposal(prop, chal, pubkey)

    assert_false(token.is_refusal, "Expected successful authorization token")
    assert_equal(token.refusal_reason, "")
    assert_equal(token.action, "FREEZE")
    assert_equal(token.target_id, target)
    assert_equal(token.challenge_nonce, chal)
    assert_true(token.signature is not None)
    assert_ge(len(token.signature), 32)

    # Undo token must be minted and paired
    assert_true(undo_token is not None, "Expected paired undo token for mutative action")
    assert_false(undo_token.is_refusal)
    assert_equal(undo_token.action, "THAW")
    assert_equal(token.undo_token_id, undo_token.token_id)
    assert_ge(undo_token.expires_at_ns, token.expires_at_ns)


def test_d17_m4_strict_refusal_matrix_and_zero_effect() -> None:
    """Pass D17/M4: Validates negative refusal matrix fail-closed with zero execution effect."""
    store = AudienceAuthorityStore(policy_epoch=4)
    chal = "pep-chal-node01-778899aabbcc"
    pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIValidPresenterPubkeyAudience"

    # 1. Unenrolled target
    prop_unenrolled = AudienceProposal(
        proposal_id="e2e-prop-unenrolled",
        target_id="target://node-01/cgroup/unregistered_rogue",
        target_node="node-01",
        proposer_id="audience-runner",
        action="FREEZE",
        policy_epoch=4,
        proposal_nonce="nonce-e2e-unenrolled",
        created_at_ns=1_700_000_000_000_000_000,
        evidence_summary={"n_eff": 2.5, "uncertainty": 0.05},
        consequence_cert={"verdict": "PERMIT", "blast_radius": 0.10},
    )
    t1, u1 = store.evaluate_proposal(prop_unenrolled, chal, pubkey)
    assert_true(t1.is_refusal)
    assert_equal(t1.refusal_reason, "REFUSED_UNENROLLED_TARGET")
    assert_true(u1 is None)

    # 2. Vital system service safety veto
    prop_vital = AudienceProposal(
        proposal_id="e2e-prop-vital",
        target_id="target://node-01/cgroup/system.slice/kargus-node",
        target_node="node-01",
        proposer_id="audience-runner",
        action="FREEZE",
        policy_epoch=4,
        proposal_nonce="nonce-e2e-vital",
        created_at_ns=1_700_000_000_000_000_000,
        evidence_summary={"n_eff": 3.0, "uncertainty": 0.01},
        consequence_cert={"verdict": "PERMIT", "blast_radius": 0.05},
    )
    t2, u2 = store.evaluate_proposal(prop_vital, chal, pubkey)
    assert_true(t2.is_refusal)
    assert_equal(t2.refusal_reason, "REFUSED_VITAL_SERVICE")
    assert_true(u2 is None)

    # 3. Excessive blast radius
    prop_blast = AudienceProposal(
        proposal_id="e2e-prop-blast",
        target_id="target://node-01/cgroup/audience-worker-01",
        target_node="node-01",
        proposer_id="audience-runner",
        action="FREEZE",
        policy_epoch=4,
        proposal_nonce="nonce-e2e-blast",
        created_at_ns=1_700_000_000_000_000_000,
        evidence_summary={"n_eff": 2.5, "uncertainty": 0.05},
        consequence_cert={"verdict": "PERMIT", "blast_radius": 0.75},  # Exceeds max 0.35
    )
    t3, u3 = store.evaluate_proposal(prop_blast, chal, pubkey)
    assert_true(t3.is_refusal)
    assert_equal(t3.refusal_reason, "REFUSED_EXCESSIVE_BLAST_RADIUS")
    assert_true(u3 is None)

    # 4. Low support calculus (N_eff < 1.20)
    prop_low_sup = AudienceProposal(
        proposal_id="e2e-prop-low-sup",
        target_id="target://node-01/cgroup/audience-worker-01",
        target_node="node-01",
        proposer_id="audience-runner",
        action="FREEZE",
        policy_epoch=4,
        proposal_nonce="nonce-e2e-low-sup",
        created_at_ns=1_700_000_000_000_000_000,
        evidence_summary={"n_eff": 1.05, "uncertainty": 0.05},
        consequence_cert={"verdict": "PERMIT", "blast_radius": 0.10},
    )
    t4, u4 = store.evaluate_proposal(prop_low_sup, chal, pubkey)
    assert_true(t4.is_refusal)
    assert_equal(t4.refusal_reason, "REFUSED_INSUFFICIENT_EVIDENCE_SUPPORT")
    assert_true(u4 is None)

    # 5. Nonce replay
    prop_replay = AudienceProposal(
        proposal_id="e2e-prop-replay-1",
        target_id="target://node-01/cgroup/audience-worker-01",
        target_node="node-01",
        proposer_id="audience-runner",
        action="FREEZE",
        policy_epoch=4,
        proposal_nonce="nonce-e2e-will-replay",
        created_at_ns=1_700_000_000_000_000_000,
        evidence_summary={"n_eff": 2.5, "uncertainty": 0.05},
        consequence_cert={"verdict": "PERMIT", "blast_radius": 0.10},
    )
    t5_first, _ = store.evaluate_proposal(prop_replay, chal, pubkey)
    assert_false(t5_first.is_refusal)

    # Second presentation of same nonce
    t5_second, u5_second = store.evaluate_proposal(prop_replay, chal, pubkey)
    assert_true(t5_second.is_refusal)
    assert_equal(t5_second.refusal_reason, "REFUSED_REPLAY_NONCE")
    assert_true(u5_second is None)
