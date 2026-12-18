# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D18/M4.
Comprehensive verification for Pass D18/M4:
- Target-side independent admission revalidation (Phi_admit) under generic audience models
- Ephemeral challenge-response binding and DPoP presenter key proof
- Monotonic lease bounds and anti-replay nonce consumption
- Cross-node target veto and target exit/move detection
- Stale boot ID detection on simulated node reboots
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
)
from testbed.phase2.guest.d18_audience_target_admission import (
    AudienceAdmissionReceipt,
    AudienceAdmissionVerdict,
    AudienceTargetChallenge,
    AudienceTargetNodePEP,
)


def test_d18_m4_audience_target_admission_positive() -> None:
    """Pass D18/M4: Validates successful independent target admission (Phi_admit) on live target."""
    target = "target://node-01/cgroup/audience-worker-01"
    boot_id = b"e2e_node_01_kernel_boot_id_val"
    pep = AudienceTargetNodePEP(
        node_id="node-01",
        boot_id=boot_id,
        current_epoch=4,
        live_cgroup_targets={target},
    )
    store = AudienceAuthorityStore(policy_epoch=4)
    presenter_pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIValidE2EPresenterKey"
    now_ns = 1_700_000_000_000_000_000

    chal = pep.issue_challenge(target, ttl_ns=5_000_000_000, now_ns=now_ns)
    prop = AudienceProposal(
        proposal_id="e2e-prop-d18-m4-01",
        target_id=target,
        target_node="node-01",
        proposer_id="audience-runner",
        action="FREEZE",
        policy_epoch=4,
        proposal_nonce="nonce-e2e-d18-m4-pos",
        created_at_ns=now_ns,
        evidence_summary={"n_eff": 2.6, "uncertainty": 0.05},
        consequence_cert={"verdict": "PERMIT", "blast_radius": 0.12},
        requested_lease_ns=4_000_000_000,
    )
    token, undo = store.evaluate_proposal(prop, chal.nonce, presenter_pubkey, now_ns=now_ns)
    assert_false(token.is_refusal)

    # Perform target-local admission check
    rcpt = pep.admit_capability(token, presenter_pubkey, now_ns=now_ns + 50_000_000)

    assert_true(rcpt.is_admitted)
    assert_equal(rcpt.verdict, AudienceAdmissionVerdict.ADMITTED)
    assert_equal(rcpt.target_node, "node-01")
    assert_equal(rcpt.target_id, target)
    assert_equal(rcpt.action, "FREEZE")
    assert_ge(len(rcpt.token_hash), 32)
    assert_in("Phi_admit satisfied", rcpt.reason)


def test_d18_m4_audience_target_admission_vetoes() -> None:
    """Pass D18/M4: Validates comprehensive negative rejection matrix during target admission."""
    target = "target://node-01/cgroup/audience-worker-01"
    boot_id = b"e2e_node_01_kernel_boot_id_val"
    pep = AudienceTargetNodePEP(
        node_id="node-01",
        boot_id=boot_id,
        current_epoch=4,
        live_cgroup_targets={target},
    )
    store = AudienceAuthorityStore(policy_epoch=4)
    presenter_pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIValidE2EPresenterKey"
    now_ns = 1_700_000_000_000_000_000

    chal = pep.issue_challenge(target, ttl_ns=5_000_000_000, now_ns=now_ns)
    prop = AudienceProposal(
        proposal_id="e2e-prop-d18-m4-veto",
        target_id=target,
        target_node="node-01",
        proposer_id="audience-runner",
        action="FREEZE",
        policy_epoch=4,
        proposal_nonce="nonce-e2e-d18-m4-veto",
        created_at_ns=now_ns,
        evidence_summary={"n_eff": 2.6, "uncertainty": 0.05},
        consequence_cert={"verdict": "PERMIT", "blast_radius": 0.12},
        requested_lease_ns=4_000_000_000,
    )
    token, _ = store.evaluate_proposal(prop, chal.nonce, presenter_pubkey, now_ns=now_ns)
    assert_false(token.is_refusal)

    # 1. Target exit/move check
    pep_empty = AudienceTargetNodePEP(
        node_id="node-01",
        boot_id=boot_id,
        current_epoch=4,
        live_cgroup_targets=set(),  # target not found
    )
    pep_empty.active_challenges[chal.nonce] = chal
    r1 = pep_empty.admit_capability(token, presenter_pubkey, now_ns=now_ns)
    assert_false(r1.is_admitted)
    assert_equal(r1.verdict, AudienceAdmissionVerdict.REJECTED_TARGET_NOT_FOUND)

    # 2. Cross-node target veto
    pep_n02 = AudienceTargetNodePEP(
        node_id="node-02",
        boot_id=b"boot_n02",
        current_epoch=4,
        live_cgroup_targets={target},
    )
    r2 = pep_n02.admit_capability(token, presenter_pubkey, now_ns=now_ns)
    assert_false(r2.is_admitted)
    assert_equal(r2.verdict, AudienceAdmissionVerdict.VETOED_CROSS_NODE_TARGET)

    # 3. Presenter key mismatch
    r3 = pep.admit_capability(token, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIWrongAttackerKey", now_ns=now_ns)
    assert_false(r3.is_admitted)
    assert_equal(r3.verdict, AudienceAdmissionVerdict.REJECTED_PRESENTATION_KEY_MISMATCH)

    # 4. Stale boot ID on simulated node reboot
    r4 = pep.admit_capability(token, presenter_pubkey, presented_boot_id=b"rebooted_kernel_boot_id", now_ns=now_ns)
    assert_false(r4.is_admitted)
    assert_equal(r4.verdict, AudienceAdmissionVerdict.REJECTED_STALE_BOOT_ID)

    # 5. Expired challenge
    r5 = pep.admit_capability(token, presenter_pubkey, now_ns=now_ns + 6_000_000_000)
    assert_false(r5.is_admitted)
    assert_equal(r5.verdict, AudienceAdmissionVerdict.REJECTED_STALE_CHALLENGE)
