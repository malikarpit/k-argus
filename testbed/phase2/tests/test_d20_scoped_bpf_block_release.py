# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for Scoped BPF Block and Release Engine for Pass D20/M3.
"""

from __future__ import annotations

import unittest
import time

from testbed.phase2.guest.d20_scoped_bpf_block_release import (
    BPFDenyFlags,
    FileOpenMode,
    ScopedBPFBlockReleaseEngine,
)


class TestD20ScopedBPFBlockRelease(unittest.TestCase):

    def setUp(self) -> None:
        self.engine = ScopedBPFBlockReleaseEngine()

    def test_ten_node_isolation_proof(self) -> None:
        """
        Pass D20/M3: Proves BPF deny-map containment on target node,
        read open pass, established fds outside promise, 9 active bystanders,
        and successful exact release and retry.
        """
        res = self.engine.run_ten_node_isolation_proof()
        self.assertTrue(res["overall_pass"])
        self.assertEqual(res["target_node"], "node-04")
        self.assertEqual(res["bystander_count"], 9)
        self.assertTrue(res["target_denials_verified"])
        self.assertTrue(res["established_outside_promise"])
        self.assertTrue(res["bystanders_unaffected"])
        self.assertTrue(res["retry_success"])

    def test_hook_evaluations(self) -> None:
        """Verifies individual hook behavior for exec, connect, and read/write open."""
        now_ns = 1_700_000_000_000_000_000
        node = "node-02"
        cgroup = f"target://{node}/cgroup/disposable_worker_01"

        # Initially everything allowed
        h_exec = self.engine.hook_bprm_check(node, cgroup, "/bin/evil", now_ns)
        self.assertTrue(h_exec.allowed)
        self.assertEqual(h_exec.errno, 0)

        h_conn = self.engine.hook_socket_connect(node, cgroup, "1.2.3.4:80", now_ns)
        self.assertTrue(h_conn.allowed)

        h_write = self.engine.hook_file_open(node, cgroup, "/tmp/f", FileOpenMode.O_WRONLY, now_ns)
        self.assertTrue(h_write.allowed)

        h_read = self.engine.hook_file_open(node, cgroup, "/tmp/f", FileOpenMode.O_RDONLY, now_ns)
        self.assertTrue(h_read.allowed)

    def test_negative_refusal_matrix(self) -> None:
        """Verifies cross-node, parent cgroup, and wrong undo token refusals."""
        mat = self.engine.run_negative_refusal_matrix()
        self.assertTrue(mat["cross_node_refused"])
        self.assertTrue(mat["parent_cgroup_refused"])
        self.assertTrue(mat["wrong_undo_refused"])

    def test_lease_expiry_bypass(self) -> None:
        """Verifies that expired deny-map entries are automatically bypassed."""
        now_ns = 1_700_000_000_000_000_000
        node = "node-05"
        cgroup = f"target://{node}/cgroup/disposable_worker_01"

        from testbed.phase2.guest.d17_all_node_authority_mesh import AuthorityProposal
        chal = self.engine.pep_admission.issue_challenge(node, cgroup, now_ns=now_ns)
        prop = AuthorityProposal(
            proposal_id="prop-exp-bpf",
            proposer_node=node,
            target_node=node,
            target_entity_id=cgroup,
            action="BLOCK",
            scope="cgroup",
            nonce="nonce-exp-bpf",
            cert_verdict="ADMIT",
            cert_digest="sha_cert",
            created_at_ns=now_ns,
        )
        token = self.engine.auth.authorize_proposal(prop, now_ns=now_ns)

        ok, _, entry = self.engine.apply_scoped_bpf_block(
            caller_spiffe_id=f"spiffe://kargus.mesh/node/{node}/pep",
            target_node=node,
            target_cgroup=cgroup,
            rule_pattern="blocked_cmd",
            deny_flags=BPFDenyFlags.DENY_EXEC,
            token=token,
            challenge=chal,
            now_ns=now_ns,
        )
        self.assertTrue(ok)
        self.assertIsNotNone(entry)

        # Before expiry: blocked
        h_before = self.engine.hook_bprm_check(node, cgroup, "/bin/blocked_cmd", token.expires_at_ns - 1000)
        self.assertFalse(h_before.allowed)

        # After expiry: allowed
        h_after = self.engine.hook_bprm_check(node, cgroup, "/bin/blocked_cmd", token.expires_at_ns + 1000)
        self.assertTrue(h_after.allowed)


if __name__ == "__main__":
    unittest.main()
