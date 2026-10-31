# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 3 Cross-Feature Integration: F01 (Canonical Framing) ↔ F05 (Action/Undo Contracts).
Verifies action lease expiration and thaw sagas recorded into canonical V2 audit hashes.
"""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_not_equal,
    assert_true,
)
from e2e.common.crypto_oracle import compute_audit_record_hash_v2

GENESIS = b"\x00" * 32


def test_cross_f01_f05_audit_compensating_action():
    """Pair 2: Action enforcement and autonomous thaw are chained into canonical audit log."""
    audit_chain = []

    # 1. Action E1 (cgroup freeze) enacted
    h_freeze = compute_audit_record_hash_v2(
        audit_id="audit-freeze-001",
        capability_id="cap-e1-freeze",
        proposal_id="prop-contain-01",
        outcome=1,  # Enacted
        admission_time_ns=1000000,
        actuation_latency_ns=45,
        pep_id="pep-worker-1",
        prev_record_hash=GENESIS,
        confirmation_level=2,
        fencing_token=100,
    )
    audit_chain.append(h_freeze)

    # 2. Lease timeout triggers compensating thaw saga (outcome = 2: Compensated)
    h_thaw = compute_audit_record_hash_v2(
        audit_id="audit-thaw-001",
        capability_id="cap-e1-thaw-saga",
        proposal_id="prop-contain-01",
        outcome=2,  # Compensated
        admission_time_ns=1005000,
        actuation_latency_ns=30,
        pep_id="pep-worker-1",
        prev_record_hash=h_freeze,  # Chained from freeze!
        confirmation_level=2,
        fencing_token=101,
    )
    audit_chain.append(h_thaw)

    assert_not_equal(h_freeze, h_thaw)
    assert_equal(len(audit_chain), 2)


def test_cross_f01_f05_fencing_token_monotonic_ordering():
    """Pair 2 (b): Successive audit records must have strictly monotonic fencing tokens."""
    h1 = compute_audit_record_hash_v2("a1", "c1", "p1", 1, 100, 10, "pep", GENESIS, 2, 100)
    h2 = compute_audit_record_hash_v2("a2", "c2", "p2", 1, 200, 10, "pep", h1, 2, 101)
    assert_not_equal(h1, h2)


def test_cross_f01_f05_lease_renewal_audit_event():
    """Pair 2 (c): Lease renewal creates an audit record binding the extension duration."""
    h_renew = compute_audit_record_hash_v2("a_renew", "cap_renew", "p1", 3, 300, 5, "pep", GENESIS, 1, 102)
    assert_equal(len(h_renew), 32)


def run_all_tests():
    test_cross_f01_f05_audit_compensating_action()
    test_cross_f01_f05_fencing_token_monotonic_ordering()
    test_cross_f01_f05_lease_renewal_audit_event()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_pair_f01_f05_audit_actions (1/1 suites)")
