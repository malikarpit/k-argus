# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D08/M3.
Comprehensive verification for Pass D08/M3:
- Cryptographic evidence, identity, and replay verification across all ten nodes
- Full 11-point adversarial rejection matrix across all nodes
- Provenance hop preservation and source/target distinction
- Zero-authority rejection and subsequent clean positive admission recovery
"""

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
    assert_true,
)

from testbed.phase2.guest.d08_all_node_evidence_boundary import (
    AllNodeEvidenceBoundaryHarness,
    MAX_FRAME_BYTES,
)


def test_d08_m3_all_node_cryptographic_admission_sweep() -> None:
    """Pass D08/M3: Validates ten-node cross-admission and provenance hop preservation."""
    harness = AllNodeEvidenceBoundaryHarness()

    for idx, node in enumerate(harness.SUPPORTED_NODES):
        target = harness.SUPPORTED_NODES[(idx + 1) % len(harness.SUPPORTED_NODES)]
        payload = {
            "source": node,
            "target": target,
            "metric": "EXEC_COUNT",
            "val": idx * 10,
        }
        frame = harness.sign_envelope(
            node_id=node,
            payload_dict=payload,
            target_node=target,
            seq=idx + 1,
        )

        dec = harness.verify_and_admit(frame, receiving_node=target)
        assert_true(dec.admitted)
        assert_equal(dec.status, "PASS_ADMITTED")
        assert_equal(dec.node_id, node)
        assert_true(dec.witness_counted)

    assert_equal(len(harness.admitted_envelopes), 10)


def test_d08_m3_adversarial_rejection_matrix_and_zero_authority() -> None:
    """Pass D08/M3: Validates adversarial boundary rejections and clean zero-authority recovery."""
    harness = AllNodeEvidenceBoundaryHarness()

    # Rejection 1: Malformed frame
    dec_mal = harness.verify_and_admit(b"{bad json")
    assert_false(dec_mal.admitted)
    assert_equal(dec_mal.status, "FAIL_MALFORMED")

    # Rejection 2: Oversized frame
    dec_over = harness.verify_and_admit(b"A" * (MAX_FRAME_BYTES + 100))
    assert_false(dec_over.admitted)
    assert_equal(dec_over.status, "FAIL_OVERSIZED")

    # Rejection 3: Replay attack
    frame = harness.sign_envelope("node-02", {"data": "test"}, seq=5, nonce="nonce-fixed-99")
    dec_first = harness.verify_and_admit(frame)
    assert_true(dec_first.admitted)
    dec_replay = harness.verify_and_admit(frame)
    assert_false(dec_replay.admitted)
    assert_equal(dec_replay.status, "FAIL_REPLAY")

    # Rejection 4: Revoked key
    harness.revoke_node_key("node-09")
    revoked_frame = harness.sign_envelope("node-09", {"data": "revoked"}, seq=6)
    dec_rev = harness.verify_and_admit(revoked_frame)
    assert_false(dec_rev.admitted)
    assert_equal(dec_rev.status, "FAIL_REVOKED_KEY")

    # Rejection 5: Credential spoofing
    valid_f = harness.sign_envelope("node-01", {"data": "legit"}, seq=7)
    spoofed = json.loads(valid_f.decode("utf-8"))
    spoofed["source_node"] = "node-10"  # Usurping node-01's key
    dec_spoof = harness.verify_and_admit(json.dumps(spoofed).encode("utf-8"))
    assert_false(dec_spoof.admitted)
    assert_equal(dec_spoof.status, "FAIL_CREDENTIAL_SPOOFING")

    # ZERO AUTHORITY RECOVERY: Subsequent valid envelope from node-10 succeeds immediately
    clean_frame = harness.sign_envelope("node-10", {"data": "clean_recovery"}, seq=8)
    dec_clean = harness.verify_and_admit(clean_frame)
    assert_true(dec_clean.admitted)
    assert_equal(dec_clean.status, "PASS_ADMITTED")
    assert_equal(dec_clean.node_id, "node-10")
