# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D18/M1.
Comprehensive opaque-box verification for TEST-D2-086 through TEST-D2-090:
- TEST-D2-086: Blast-radius local veto
- TEST-D2-087: Policy epoch fencing
- TEST-D2-088: Unknown local policy denies
- TEST-D2-089: PEP partition sovereignty
- TEST-D2-090: Strict same-incident PEP BPF block / admission effect
"""

import hashlib
import hmac
import json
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
from testbed.phase2.guest.d17_authorization_basis import (
    DEFAULT_AUTH_SECRET,
    CapabilityToken,
)
from testbed.phase2.guest.d18_target_admission import (
    AdmissionVerdict,
    TargetAdmissionController,
    TargetPEPAdmissionPolicy,
)


def _mint_token(
    target_id="svc:n08_disposable_worker",
    action=ConsequenceAction.BLOCK,
    scope="cgroup:/sys/fs/cgroup/prod.slice/svc:n08_disposable_worker.service",
    policy_epoch=2,
    lease_offset_ns=15_000_000_000,
    nonce="nonce-d18-01",
    secret_key=DEFAULT_AUTH_SECRET,
) -> CapabilityToken:
    now_ns = 1000000000
    token_id = "cap-d18-e2e"
    raw = {
        "token_id": token_id, "proposal_id": "p-18", "target_id": target_id,
        "target_incarnation": "host-uuid:8080:12345", "action": action.value,
        "scope": scope, "policy_epoch": policy_epoch, "issued_at_ns": now_ns,
        "expires_at_ns": now_ns + lease_offset_ns, "nonce": nonce,
        "issuer_id": "auth-n01", "undo_token_id": "undo-18", "is_refusal": False
    }
    payload = json.dumps(raw, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(secret_key.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return CapabilityToken(
        token_id=token_id, proposal_id="p-18", target_id=target_id,
        target_incarnation="host-uuid:8080:12345", action=action, scope=scope,
        policy_epoch=policy_epoch, issued_at_ns=now_ns, expires_at_ns=now_ns + lease_offset_ns,
        nonce=nonce, issuer_id="auth-n01", signature=sig, undo_token_id="undo-18"
    )


def test_test_d2_086_blast_radius_local_veto() -> None:
    """TEST-D2-086: Scope exceeding local target policy is vetoed by target PEP."""
    controller = TargetAdmissionController()
    # Present token whose declared scope exceeds local blast radius policy
    excessive_cap = _mint_token(scope="cgroup:/sys/fs/cgroup/prod.slice/svc:n08_disposable_worker.service?scope=cluster_wide")
    receipt = controller.admit_capability(excessive_cap, current_monotonic_ns=1001000000)

    assert_false(receipt.is_admitted)
    assert_equal(receipt.verdict, AdmissionVerdict.VETOED_LOCAL_BLAST_RADIUS)
    assert_in("Local Veto", receipt.reason)


def test_test_d2_087_policy_epoch_fencing() -> None:
    """TEST-D2-087: Capability with stale policy epoch is rejected."""
    controller = TargetAdmissionController(policy=TargetPEPAdmissionPolicy(current_policy_epoch=3))
    stale_cap = _mint_token(policy_epoch=2, nonce="nonce-epoch-stale")
    receipt = controller.admit_capability(stale_cap, current_monotonic_ns=1001000000)

    assert_false(receipt.is_admitted)
    assert_equal(receipt.verdict, AdmissionVerdict.REJECTED_STALE_EPOCH)


def test_test_d2_088_unknown_local_policy_denies() -> None:
    """TEST-D2-088: Corrupted policy fixture fails closed without permissive fallback."""
    controller = TargetAdmissionController(policy=TargetPEPAdmissionPolicy(is_corrupted=True))
    cap = _mint_token(nonce="nonce-corrupt-test")
    receipt = controller.admit_capability(cap, current_monotonic_ns=1001000000)

    assert_false(receipt.is_admitted)
    assert_equal(receipt.verdict, AdmissionVerdict.REJECTED_POLICY_CORRUPTED)


def test_test_d2_089_pep_partition_sovereignty() -> None:
    """TEST-D2-089: During network partition, target monotonic clock rejects expired token."""
    controller = TargetAdmissionController()
    # Token valid for 2 seconds (expires at 3,000,000,000 ns)
    short_cap = _mint_token(lease_offset_ns=2_000_000_000, nonce="nonce-part-test")
    
    # Target monotonic clock is at 5 seconds (well after expiry)
    receipt = controller.admit_capability(short_cap, current_monotonic_ns=5000000000, is_partitioned=True)
    assert_false(receipt.is_admitted)
    assert_equal(receipt.verdict, AdmissionVerdict.REJECTED_EXPIRED_LEASE)


def test_test_d2_090_strict_same_incident_pep_bpf_admission_effect() -> None:
    """TEST-D2-090: Exact authorized scope is admitted; only scoped action is permitted."""
    controller = TargetAdmissionController()
    cap = _mint_token(action=ConsequenceAction.BLOCK, nonce="nonce-admit-90")
    receipt = controller.admit_capability(cap, current_monotonic_ns=1001000000)

    assert_true(receipt.is_admitted)
    assert_equal(receipt.verdict, AdmissionVerdict.ADMITTED)
    assert_equal(receipt.action, ConsequenceAction.BLOCK)
    assert_equal(receipt.target_id, "svc:n08_disposable_worker")
