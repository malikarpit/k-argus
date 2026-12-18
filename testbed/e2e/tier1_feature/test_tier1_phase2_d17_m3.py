# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D17/M3.
Comprehensive verification for Pass D17/M3:
- Multi-node authority enrollment and scoped capability minting across all ten nodes
- Vital daemon and system slice protection (system.slice, kargus-node)
- Cross-node authorization boundary enforcement and delegation
- Strict refusal paths for unadmitted certs, replay nonces, and unenrolled targets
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


def test_d17_m3_all_node_authority_and_enrollment() -> None:
    """Pass D17/M3: Validates ten-node authority enrollment and capability minting."""
    auth = AllNodeAuthorizationAuthority()
    now_ns = 1_700_000_000_000_000_000

    for idx, node in enumerate(auth.SUPPORTED_NODES):
        target = f"target://{node}/cgroup/disposable_worker_01"
        prop = AuthorityProposal(
            proposal_id=f"e2eprop-{node}",
            proposer_node=node,
            target_node=node,
            target_entity_id=target,
            action="FREEZE",
            scope="cgroup",
            nonce=f"e2enonce-{node}",
            cert_verdict="ADMIT",
            cert_digest="sha256_cert_ok",
            created_at_ns=now_ns,
        )
        token = auth.authorize_proposal(prop, now_ns=now_ns)
        assert_false(token.is_refusal)
        assert_equal(token.action, "FREEZE")
        assert_equal(token.target_entity_id, target)
        assert_true(token.verify_signature(auth.node_secrets[node]))
        assert_true(token.undo_token_id is not None)
        assert_false(token.is_expired(now_ns + 1_000_000))


def test_d17_m3_negative_refusal_matrix() -> None:
    """Pass D17/M3: Validates strict negative refusals with zero residual effect."""
    auth = AllNodeAuthorizationAuthority()
    now_ns = 1_700_000_000_000_000_000

    # 1. Cross-node authority violation
    prop_cross = AuthorityProposal(
        proposal_id="p-cross",
        proposer_node="node-01",
        target_node="node-04",
        target_entity_id="target://node-04/cgroup/disposable_worker_01",
        action="FREEZE",
        scope="cgroup",
        nonce="n-cross",
        cert_verdict="ADMIT",
        cert_digest="d",
        created_at_ns=now_ns,
    )
    tok_cross = auth.authorize_proposal(prop_cross, now_ns=now_ns)
    assert_true(tok_cross.is_refusal)
    assert_equal(tok_cross.refusal_reason, "REFUSED_CROSS_NODE_AUTHORITY")

    # 2. Vital daemon protection
    prop_vital = AuthorityProposal(
        proposal_id="p-vital",
        proposer_node="node-02",
        target_node="node-02",
        target_entity_id="target://node-02/cgroup/system.slice/kargus-pep",
        action="KILL",
        scope="cgroup",
        nonce="n-vital",
        cert_verdict="ADMIT",
        cert_digest="d",
        created_at_ns=now_ns,
    )
    tok_vital = auth.authorize_proposal(prop_vital, now_ns=now_ns)
    assert_true(tok_vital.is_refusal)
    assert_equal(tok_vital.refusal_reason, "REFUSED_VITAL_SERVICE")

    # 3. Unadmitted cert rejection
    prop_unadmitted = AuthorityProposal(
        proposal_id="p-unadmitted",
        proposer_node="node-03",
        target_node="node-03",
        target_entity_id="target://node-03/cgroup/disposable_worker_01",
        action="FREEZE",
        scope="cgroup",
        nonce="n-unadmitted",
        cert_verdict="REJECTED",
        cert_digest="d",
        created_at_ns=now_ns,
    )
    tok_unadmitted = auth.authorize_proposal(prop_unadmitted, now_ns=now_ns)
    assert_true(tok_unadmitted.is_refusal)
    assert_equal(tok_unadmitted.refusal_reason, "REFUSED_UNADMITTED_CERT")
