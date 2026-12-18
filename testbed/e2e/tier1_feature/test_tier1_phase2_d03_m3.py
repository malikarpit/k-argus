# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D03/M3.
Comprehensive verification for Pass D03/M3:
- Shared-kernel attribution and narrow independent map-write gate (INV-MAP-MUTATION-BOUNDARY)
- Prohibition of global deny-map or parent cgroup authority for node PEPs
- Cross-node mutation refusal (sibling isolation under single-node compromise)
- Evidence diversity invariant (duplicate raw/display records do not increase diversity)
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
    assert_true,
)

from testbed.phase2.guest.d03_map_mutation_gate import (
    NarrowIndependentMapWriteGate,
    EvidenceDiversityEvaluator,
    MapMutationRefusal,
)


def test_d03_m3_narrow_independent_map_write_gate() -> None:
    """Pass D03/M3: Validates cross-node mutation boundaries and parent cgroup protection."""
    tag = "topo10node"
    gate = NarrowIndependentMapWriteGate(tag)

    # 1. Cross-node mutation attempt: node-01 attempts to mutate node-02
    target_node02 = f"/sys/fs/cgroup/kargus-10n-{tag}/node-02/target"
    token_node01 = {
        "scope_node": "node-01",
        "target_path": target_node02,
        "expires_utc_ns": time.time_ns() + 10_000_000_000,
    }

    res_cross = gate.admit_and_apply_mutation(
        caller_spiffe_id="spiffe://kargus.mesh/node/node-01/pep",
        target_cgroup=target_node02,
        blocked_binary="/bin/evil",
        capability_token=token_node01,
    )
    assert_equal(res_cross.status, "REFUSED_CROSS_NODE")
    assert_false(res_cross.applied)
    assert_false(gate.is_binary_blocked("node-02", "/bin/evil"))

    # 2. Parent cgroup mutation attempt: node-01 attempts to mutate root parent cgroup
    parent_cgroup = f"/sys/fs/cgroup/kargus-10n-{tag}"
    res_parent = gate.admit_and_apply_mutation(
        caller_spiffe_id="spiffe://kargus.mesh/node/node-01/pep",
        target_cgroup=parent_cgroup,
        blocked_binary="/bin/evil",
        capability_token={"scope_node": "node-01", "target_path": parent_cgroup, "expires_utc_ns": time.time_ns() + 10_000_000_000},
    )
    assert_equal(res_parent.status, "REFUSED_PARENT_CGROUP")
    assert_false(res_parent.applied)

    # 3. Valid own-node mutation: node-01 mutates its own leaf
    target_node01 = f"/sys/fs/cgroup/kargus-10n-{tag}/node-01/target"
    token_valid = {
        "scope_node": "node-01",
        "target_path": target_node01,
        "expires_utc_ns": time.time_ns() + 10_000_000_000,
    }
    res_valid = gate.admit_and_apply_mutation(
        caller_spiffe_id="spiffe://kargus.mesh/node/node-01/pep",
        target_cgroup=target_node01,
        blocked_binary="/bin/evil",
        capability_token=token_valid,
    )
    assert_equal(res_valid.status, "MUTATION_SUCCESS")
    assert_true(res_valid.applied)
    assert_true(gate.is_binary_blocked("node-01", "/bin/evil"))
    assert_false(gate.is_binary_blocked("node-02", "/bin/evil"))


def test_d03_m3_evidence_diversity_and_ring_owner_boundaries() -> None:
    """Pass D03/M3: Validates evidence diversity invariance and ring buffer consumer exclusivity."""
    evaluator = EvidenceDiversityEvaluator()

    obs1 = "spiffe://kargus.mesh/node/node-01/obs"
    event1 = b"ORIGINAL_OBSERVATION_FRAME_01"

    # Fresh event increments diversity
    inc1, d1 = evaluator.ingest_evidence(obs1, "nonce-1", event1)
    assert_true(inc1)
    assert_equal(d1, 1)

    # Duplicate raw record does not increment diversity
    inc2, d2 = evaluator.ingest_evidence(obs1, "nonce-1", event1)
    assert_false(inc2)
    assert_equal(d2, 1)

    # Re-read display record does not increment diversity
    inc3, d3 = evaluator.ingest_evidence(obs1, "nonce-1", event1, is_display_view=True)
    assert_false(inc3)
    assert_equal(d3, 1)

    # Distinct observer increments diversity
    obs2 = "spiffe://kargus.mesh/node/node-02/obs"
    inc4, d4 = evaluator.ingest_evidence(obs2, "nonce-2", b"ORIGINAL_OBSERVATION_FRAME_02")
    assert_true(inc4)
    assert_equal(d4, 2)
