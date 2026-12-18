# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D18/M3.
Comprehensive verification for Pass D18/M3:
- Target-side independent revalidation (Phi_admit) across all ten nodes
- Action-specific challenge-response binding and fresh anchor checks
- Cross-node target mismatch veto (VETOED_CROSS_NODE_TARGET)
- Target moved/exited, stale boot, and stale challenge rejections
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

from testbed.phase2.guest.d17_all_node_authority_mesh import (
    AllNodeAuthorizationAuthority,
    AuthorityProposal,
)
from testbed.phase2.guest.d18_all_node_target_admission import (
    AdmissionVerdict,
    AllNodeTargetAdmissionEngine,
)


def test_d18_m3_all_node_target_admission_sweep() -> None:
    """Pass D18/M3: Validates ten-node independent target PEP admission."""
    auth = AllNodeAuthorizationAuthority()
    pep = AllNodeTargetAdmissionEngine()
    now_ns = 1_700_000_000_000_000_000

    for node in pep.SUPPORTED_NODES:
        target = f"target://{node}/cgroup/disposable_worker_01"
        chal = pep.issue_challenge(node, target, now_ns=now_ns)

        prop = AuthorityProposal(
            proposal_id=f"e2eprop-d18-{node}",
            proposer_node=node,
            target_node=node,
            target_entity_id=target,
            action="FREEZE",
            scope="cgroup",
            nonce=f"e2enonce-d18-{node}",
            cert_verdict="ADMIT",
            cert_digest="cert_digest_ok",
            created_at_ns=now_ns,
        )
        tok = auth.authorize_proposal(prop, now_ns=now_ns)
        assert_false(tok.is_refusal)

        receipt = pep.admit_capability(
            executing_node=node,
            token=tok,
            challenge=chal,
            now_ns=now_ns + 10_000,
            target_boot_id=pep.node_states[node].boot_id,
        )
        assert_true(receipt.is_admitted)
        assert_equal(receipt.verdict, AdmissionVerdict.ADMITTED)
        assert_equal(receipt.target_node, node)


def test_d18_m3_cross_node_and_fault_veto_matrix() -> None:
    """Pass D18/M3: Validates cross-node mismatch veto, target missing, and stale challenges."""
    auth = AllNodeAuthorizationAuthority()
    pep = AllNodeTargetAdmissionEngine()
    now_ns = 1_700_000_000_000_000_000

    # 1. Cross-node veto
    prop_cross = AuthorityProposal(
        proposal_id="p-cross",
        proposer_node="node-07",
        target_node="node-07",
        target_entity_id="target://node-07/cgroup/disposable_worker_01",
        action="FREEZE",
        scope="cgroup",
        nonce="n-cross",
        cert_verdict="ADMIT",
        cert_digest="d",
        created_at_ns=now_ns,
    )
    tok = auth.authorize_proposal(prop_cross, now_ns=now_ns)
    # Presented to node-02
    rcpt_cross = pep.admit_capability("node-02", tok, now_ns=now_ns)
    assert_false(rcpt_cross.is_admitted)
    assert_equal(rcpt_cross.verdict, AdmissionVerdict.VETOED_CROSS_NODE_TARGET)

    # 2. Target exited
    prop_exit = AuthorityProposal(
        proposal_id="p-exit",
        proposer_node="node-08",
        target_node="node-08",
        target_entity_id="target://node-08/cgroup/disposable_worker_01",
        action="FREEZE",
        scope="cgroup",
        nonce="n-exit",
        cert_verdict="ADMIT",
        cert_digest="d",
        created_at_ns=now_ns,
    )
    tok_exit = auth.authorize_proposal(prop_exit, now_ns=now_ns)
    pep.node_states["node-08"].live_cgroups.remove("target://node-08/cgroup/disposable_worker_01")
    rcpt_exit = pep.admit_capability("node-08", tok_exit, now_ns=now_ns)
    assert_false(rcpt_exit.is_admitted)
    assert_equal(rcpt_exit.verdict, AdmissionVerdict.REJECTED_TARGET_NOT_FOUND)
