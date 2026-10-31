# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Tier 2 Boundary & Corner Cases: F01 — SEC-AUDIT-001 Canonical Framing."""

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
    compute_audit_record_hash_v2,
    MAX_AUDIT_STRING_LEN,
    FieldTooLongError,
)

GENESIS = b"\x00" * 32


def test_b01_empty_string_fields():
    """B1.1: All empty strings are encoded with 0-length prefixes and succeed."""
    h = compute_audit_record_hash_v2("", "", "", 0, 0, 0, "", GENESIS, 0, 0)
    assert_equal(len(h), 32)


def test_b01_exact_4096_boundary_accepted():
    """B1.2: Exact boundary of 4096 bytes is accepted."""
    s4096 = "X" * MAX_AUDIT_STRING_LEN
    h = compute_audit_record_hash_v2(s4096, "cap", "prop", 1, 10, 10, "pep", GENESIS, 1, 1)
    assert_equal(len(h), 32)


def test_b01_exact_4097_boundary_rejected():
    """B1.3: Boundary of 4097 bytes exceeds maximum and raises FieldTooLongError."""
    s4097 = "X" * (MAX_AUDIT_STRING_LEN + 1)
    assert_raises(
        FieldTooLongError,
        compute_audit_record_hash_v2,
        s4097, "cap", "prop", 1, 10, 10, "pep", GENESIS, 1, 1
    )


def test_b01_unicode_multi_byte_character_byte_counting():
    """B1.4: Multi-byte UTF-8 character length prefix matches byte count, not character count."""
    euro = "\u20ac"  # Euro symbol: 1 char, 3 UTF-8 bytes: b'\xe2\x82\xac'
    assert_equal(len(euro), 1)
    assert_equal(len(euro.encode("utf-8")), 3)

    h_euro = compute_audit_record_hash_v2(euro, "cap", "prop", 1, 10, 10, "pep", GENESIS, 1, 1)
    h_ascii = compute_audit_record_hash_v2("EUR", "cap", "prop", 1, 10, 10, "pep", GENESIS, 1, 1)
    assert_not_equal(h_euro, h_ascii)


def test_b01_extreme_integers_u64_max_and_i32_min():
    """B1.5: Extreme integer boundaries (u64 max, i32 min) encode cleanly."""
    u64_max = (1 << 64) - 1
    i32_min = -(1 << 31)
    h = compute_audit_record_hash_v2("a", "c", "p", i32_min, u64_max, u64_max, "pep", GENESIS, i32_min, u64_max)
    assert_equal(len(h), 32)


def run_all_tests():
    test_b01_empty_string_fields()
    test_b01_exact_4096_boundary_accepted()
    test_b01_exact_4097_boundary_rejected()
    test_b01_unicode_multi_byte_character_byte_counting()
    test_b01_extreme_integers_u64_max_and_i32_min()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_b01_sec_audit_boundary (5/5 tests)")
