# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D20/M3.
Comprehensive verification for Pass D20/M3:
- Qualified scoped BPF hook and deny-map behavior through narrow mutation gate (D03/M3)
- LSM hooks: bprm_check_security, socket_connect, file_open
- Read opens (O_RDONLY) allowed while write opens (O_WRONLY/O_RDWR/O_CREAT) blocked
- Established descriptors explicitly remain outside the promise
- Ten-node non-interference: target isolated, 9 bystanders completely unaffected
- Scoped exact release removes only owned flags without broad map clear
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

from testbed.phase2.guest.d20_scoped_bpf_block_release import (
    BPFDenyFlags,
    FileOpenMode,
    ScopedBPFBlockReleaseEngine,
)


def test_d20_m3_scoped_bpf_block_and_release_isolation() -> None:
    """Pass D20/M3: Validates scoped BPF block, 9 bystander non-interference, and exact release."""
    engine = ScopedBPFBlockReleaseEngine()
    res = engine.run_ten_node_isolation_proof()

    assert_true(res["overall_pass"])
    assert_equal(res["target_node"], "node-04")
    assert_equal(res["bystander_count"], 9)
    assert_true(res["target_denials_verified"])
    assert_true(res["established_outside_promise"])
    assert_true(res["bystanders_unaffected"])
    assert_true(res["retry_success"])


def test_d20_m3_mutation_gate_and_hook_enforcement() -> None:
    """Pass D20/M3: Validates mutation gate bounds, hook evaluation and negative refusal matrix."""
    engine = ScopedBPFBlockReleaseEngine()
    now_ns = 1_700_000_000_000_000_000
    node = "node-07"
    cgroup = f"target://{node}/cgroup/disposable_worker_01"

    # Verify read open allowed while write-open denied under rule
    from testbed.phase2.guest.d17_all_node_authority_mesh import AuthorityProposal
    chal = engine.pep_admission.issue_challenge(node, cgroup, now_ns=now_ns)
    prop = AuthorityProposal(
        proposal_id="prop-t1-d20",
        proposer_node=node,
        target_node=node,
        target_entity_id=cgroup,
        action="BLOCK",
        scope="cgroup",
        nonce="nonce-t1-d20",
        cert_verdict="ADMIT",
        cert_digest="sha_cert",
        created_at_ns=now_ns,
    )
    token = engine.auth.authorize_proposal(prop, now_ns=now_ns)
    ok, _, entry = engine.apply_scoped_bpf_block(
        caller_spiffe_id=f"spiffe://kargus.mesh/node/{node}/pep",
        target_node=node,
        target_cgroup=cgroup,
        rule_pattern="payload_x",
        deny_flags=BPFDenyFlags.DENY_WRITE_OPEN | BPFDenyFlags.DENY_EXEC,
        token=token,
        challenge=chal,
        now_ns=now_ns,
    )
    assert_true(ok)
    assert_true(entry is not None)

    # Read open succeeds
    h_read = engine.hook_file_open(node, cgroup, "/data/payload_x.csv", FileOpenMode.O_RDONLY, now_ns)
    assert_true(h_read.allowed)

    # Write open blocked
    h_write = engine.hook_file_open(node, cgroup, "/data/payload_x.csv", FileOpenMode.O_WRONLY, now_ns)
    assert_false(h_write.allowed)
    assert_equal(h_write.errno, 1)

    # Negative bounds
    mat = engine.run_negative_refusal_matrix()
    assert_true(mat["cross_node_refused"])
    assert_true(mat["parent_cgroup_refused"])
    assert_true(mat["wrong_undo_refused"])


if __name__ == "__main__":
    test_d20_m3_scoped_bpf_block_and_release_isolation()
    test_d20_m3_mutation_gate_and_hook_enforcement()
    print("All D20/M3 Tier 1 tests passed successfully.")
