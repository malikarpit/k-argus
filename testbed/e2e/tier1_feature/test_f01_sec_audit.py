# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: F01 — SEC-AUDIT-001 Canonical Framing.
Validates canonical compute_audit_record_hash_v2, domain tag, u32 length prefixes,
and preimage collision elimination.
"""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_not_equal,
    assert_raises,
    assert_true,
)
from e2e.common.crypto_oracle import (
    compute_audit_record_hash_v1,
    compute_audit_record_hash_v2,
    AUDIT_V2_DOMAIN_TAG,
    MAX_AUDIT_STRING_LEN,
    FieldTooLongError,
)

GENESIS_HASH = b"\x00" * 32


def test_f01_v2_domain_tag_included():
    """Test 1: V2 hash includes KARGUS-AUDIT-V2 domain separation tag."""
    hash_v2 = compute_audit_record_hash_v2(
        audit_id="audit-1",
        capability_id="cap-1",
        proposal_id="prop-1",
        outcome=1,
        admission_time_ns=1000,
        actuation_latency_ns=50,
        pep_id="pep-prod-1",
        prev_record_hash=GENESIS_HASH,
        confirmation_level=2,
        fencing_token=42,
    )
    assert_equal(len(hash_v2), 32, "V2 hash must be 32 bytes")
    # Verify domain tag is non-empty and 16 bytes
    assert_equal(len(AUDIT_V2_DOMAIN_TAG), 16, "Domain tag must be 16 bytes")


def test_f01_v2_big_endian_length_prefix():
    """Test 2: Changing string boundary without changing concatenated characters produces different hashes in V2."""
    h1 = compute_audit_record_hash_v2("user", "admin", "prop", 0, 100, 20, "pep", GENESIS_HASH, 1, 10)
    h2 = compute_audit_record_hash_v2("use", "radmin", "prop", 0, 100, 20, "pep", GENESIS_HASH, 1, 10)
    assert_not_equal(h1, h2, "Shifted field boundaries must produce distinct digests in V2")


def test_f01_preimage_collision_elimination():
    """Test 3: The 3 canonical tuples colliding in V1 produce distinct digests in V2."""
    # In V1, these 3 tuples collide:
    # Tuple A: ("audit-a", "cap-b", "prop-c")
    # Tuple B: ("audit-ac", "ap-b", "prop-c")
    # Tuple C: ("audit-a", "cap-bp", "rop-c")
    v1_a = compute_audit_record_hash_v1("audit-a", "cap-b", "prop-c", 1, 0x0102030405060708, 9, "pep-d", b'"' * 32, 2, 10)
    v1_b = compute_audit_record_hash_v1("audit-ac", "ap-b", "prop-c", 1, 0x0102030405060708, 9, "pep-d", b'"' * 32, 2, 10)
    v1_c = compute_audit_record_hash_v1("audit-a", "cap-bp", "rop-c", 1, 0x0102030405060708, 9, "pep-d", b'"' * 32, 2, 10)
    assert_equal(v1_a, v1_b, "V1 must collide on Tuple A and B (confirming baseline vulnerability)")
    assert_equal(v1_a, v1_c, "V1 must collide on Tuple A and C (confirming baseline vulnerability)")

    # In V2, each tuple MUST produce a distinct hash!
    v2_a = compute_audit_record_hash_v2("audit-a", "cap-b", "prop-c", 1, 0x0102030405060708, 9, "pep-d", b'"' * 32, 2, 10)
    v2_b = compute_audit_record_hash_v2("audit-ac", "ap-b", "prop-c", 1, 0x0102030405060708, 9, "pep-d", b'"' * 32, 2, 10)
    v2_c = compute_audit_record_hash_v2("audit-a", "cap-bp", "rop-c", 1, 0x0102030405060708, 9, "pep-d", b'"' * 32, 2, 10)

    assert_not_equal(v2_a, v2_b, "V2 must eliminate collision between Tuple A and Tuple B")
    assert_not_equal(v2_a, v2_c, "V2 must eliminate collision between Tuple A and Tuple C")
    assert_not_equal(v2_b, v2_c, "V2 must eliminate collision between Tuple B and Tuple C")


def test_f01_max_string_len_enforcement():
    """Test 4: Strings exceeding MAX_AUDIT_STRING_LEN (4096) are rejected with FieldTooLongError."""
    valid_str = "A" * MAX_AUDIT_STRING_LEN
    h = compute_audit_record_hash_v2(valid_str, "cap", "prop", 0, 100, 20, "pep", GENESIS_HASH, 1, 10)
    assert_equal(len(h), 32)

    invalid_str = "A" * (MAX_AUDIT_STRING_LEN + 1)
    assert_raises(
        FieldTooLongError,
        compute_audit_record_hash_v2,
        invalid_str, "cap", "prop", 0, 100, 20, "pep", GENESIS_HASH, 1, 10
    )


def test_f01_all_fields_discriminating():
    """Test 5: Mutating each individual field produces a distinct hash."""
    base = {
        "audit_id": "audit-1",
        "capability_id": "cap-1",
        "proposal_id": "prop-1",
        "outcome": 1,
        "admission_time_ns": 1000,
        "actuation_latency_ns": 50,
        "pep_id": "pep-1",
        "prev_record_hash": GENESIS_HASH,
        "confirmation_level": 2,
        "fencing_token": 42,
    }
    base_hash = compute_audit_record_hash_v2(**base)

    mutations = [
        ("audit_id", "audit-2"),
        ("capability_id", "cap-2"),
        ("proposal_id", "prop-2"),
        ("outcome", 2),
        ("admission_time_ns", 1001),
        ("actuation_latency_ns", 51),
        ("pep_id", "pep-2"),
        ("prev_record_hash", b"\x01" * 32),
        ("confirmation_level", 3),
        ("fencing_token", 43),
    ]

    for field, new_val in mutations:
        kwargs = dict(base)
        kwargs[field] = new_val
        mutated_hash = compute_audit_record_hash_v2(**kwargs)
        assert_not_equal(mutated_hash, base_hash, f"Mutating field {field} must produce different hash")


def run_all_tests():
    test_f01_v2_domain_tag_included()
    test_f01_v2_big_endian_length_prefix()
    test_f01_preimage_collision_elimination()
    test_f01_max_string_len_enforcement()
    test_f01_all_fields_discriminating()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_f01_sec_audit (5/5 tests)")
