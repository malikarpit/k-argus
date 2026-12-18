# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D17/M1.
Comprehensive opaque-box verification for TEST-D2-081 through TEST-D2-085:
- TEST-D2-081: Proposal carries zero authority
- TEST-D2-082: Capability issuer and signature
- TEST-D2-083: Capability expiration boundary
- TEST-D2-084: Nonce replay at target
- TEST-D2-085: Target and action scope
"""

import os
import sys
import time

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
from testbed.phase2.guest.d16_framed_handoff import FramedProposalMessage
from testbed.phase2.guest.d17_authorization_basis import (
    DEFAULT_AUTH_SECRET,
    AuthorizationAuthority,
    CapabilityToken,
)


def _build_test_proposal(target_id="svc:n08_disposable_worker", nonce="nonce-d17-01") -> FramedProposalMessage:
    cert = ConsequenceCertificate(
        certificate_id="cert-e2e-01",
        target_entity_id=target_id,
        action=ConsequenceAction.FREEZE,
        verdict=ConsequenceVerdict.ADMIT,
        reason="Action within safe bounds",
        blast_radius_nodes=[target_id],
        vital_services_protected=["svc:n01_dns"],
        modeled_queue_load=40.0,
        modeled_retry_amplification=1.0,
        is_heuristic=False,
        uncertainty_flags=[],
        graph_digest="1" * 64,
        evidence_digest="2" * 64,
        created_at_ns=1000000000,
        expires_at_ns=1030000000,
    )
    return FramedProposalMessage(
        proposal_id="prop-e2e-17",
        target_entity_id=target_id,
        target_incarnation="host-uuid:8080:12345",
        action=ConsequenceAction.FREEZE,
        scope=f"cgroup:/sys/fs/cgroup/prod.slice/{target_id}.service",
        consequence_cert=cert,
        evidence_digest="2" * 64,
        graph_digest="1" * 64,
        nonce=nonce,
        created_at_ns=1000000000,
    )


def test_test_d2_081_proposal_carries_zero_authority() -> None:
    """TEST-D2-081: Raw proposal carries zero execution authority."""
    proposal = _build_test_proposal()
    # A proposal is not a signed capability token and cannot be admitted by PEP
    assert_false(isinstance(proposal, CapabilityToken))
    assert_false(hasattr(proposal, "signature"))


def test_test_d2_082_capability_issuer_and_signature() -> None:
    """TEST-D2-082: Forged and wrong-key tokens fail cryptographic verification."""
    auth = AuthorizationAuthority()
    auth.enroll_target("svc:n08_disposable_worker")
    
    proposal = _build_test_proposal(nonce="nonce-sig-valid")
    cap = auth.authorize_proposal(proposal)

    # Valid token passes
    assert_false(cap.is_refusal)
    assert_true(cap.verify_signature(DEFAULT_AUTH_SECRET))

    # Forged secret fails
    assert_false(cap.verify_signature("attacker_counterfeit_secret"))


def test_test_d2_083_capability_expiration_boundary() -> None:
    """TEST-D2-083: Capability token lease strictly bounds validity window."""
    now_ns = 5000000000
    lease_window_ns = 10_000_000_000  # 10s
    cap = CapabilityToken(
        token_id="cap-lease", proposal_id="p", target_id="svc:t", target_incarnation="i",
        action=ConsequenceAction.FREEZE, scope="s", policy_epoch=1,
        issued_at_ns=now_ns, expires_at_ns=now_ns + lease_window_ns,
        nonce="n-lease", issuer_id="auth", signature=""
    )

    # 1ns before expiry -> active
    assert_false(cap.is_expired(now_ns + lease_window_ns - 1))
    # Exactly at expiry -> expired
    assert_true(cap.is_expired(now_ns + lease_window_ns))
    # After expiry -> expired
    assert_true(cap.is_expired(now_ns + lease_window_ns + 100))


def test_test_d2_084_nonce_replay_at_target() -> None:
    """TEST-D2-084: Duplicate submission of identical nonce fails with refusal token."""
    auth = AuthorizationAuthority()
    auth.enroll_target("svc:n08_disposable_worker")
    
    p1 = _build_test_proposal(nonce="nonce-single-use-77")
    cap1 = auth.authorize_proposal(p1)
    assert_false(cap1.is_refusal)

    # Replay
    p2 = _build_test_proposal(nonce="nonce-single-use-77")
    cap2 = auth.authorize_proposal(p2)
    assert_true(cap2.is_refusal)
    assert_in("already consumed", cap2.refusal_reason)


def test_test_d2_085_target_and_action_scope() -> None:
    """TEST-D2-085: Target scope mismatch results in refusal token with zero capability."""
    auth = AuthorizationAuthority()
    # Do NOT enroll unenrolled target
    p_bad = _build_test_proposal(target_id="svc:unauthorized_bystander", nonce="nonce-bystander")
    cap_bad = auth.authorize_proposal(p_bad)

    assert_true(cap_bad.is_refusal)
    assert_in("not enrolled", cap_bad.refusal_reason)
    assert_equal(cap_bad.signature, "")
