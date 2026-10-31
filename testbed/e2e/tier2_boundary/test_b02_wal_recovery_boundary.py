# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Tier 2 Boundary & Corner Cases: F02 — Inverted WAL Recovery & Rotation."""

import struct
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_raises,
    assert_true,
)
from e2e.common.wal_codec import (
    WALReader,
    WAL_HEADER_LEN,
    HEAD_LEN,
    InvalidWALMagic,
    CorruptedRecord,
)


def test_b02_zero_byte_wal_file():
    """B2.1: 0-byte WAL file raises InvalidWALMagic without crash."""
    assert_raises(InvalidWALMagic, WALReader.parse_and_validate, b"", version=2)


def test_b02_truncated_header_83_bytes():
    """B2.2: Truncated header (83 bytes instead of 84) raises InvalidWALMagic."""
    assert_raises(InvalidWALMagic, WALReader.parse_and_validate, b"A" * 83, version=2)


def test_b02_wal_with_corrupted_record_length_overflow():
    """B2.3: Record length claiming more bytes than file safely stops parsing without memory blowup."""
    buf = bytearray(WAL_HEADER_LEN)
    buf[0:8] = b"KGAUDT02"
    # Claim record length is 10,000,000 bytes, but no bytes follow
    buf.extend(struct.pack(">I", 10000000))
    records, final_hash = WALReader.parse_and_validate(bytes(buf), version=2)
    assert_equal(len(records), 0, "Truncated/overflow length prefix must safely yield 0 valid records")


def test_b02_head_file_exact_length_48_bytes():
    """B2.4: Anchor head shorter than 48 bytes rejected."""
    wal_bytes = bytearray(WAL_HEADER_LEN)
    wal_bytes[0:8] = b"KGAUDT02"
    short_head = b"A" * (HEAD_LEN - 1)
    assert_raises(ValueError, WALReader.recover_wal_with_head_check, bytes(wal_bytes), short_head, version=2)


def test_b02_bit_flip_in_record_payload_detectable():
    """B2.5: Flipped bit in record payload payload stops recovery at the corrupted boundary."""
    buf = bytearray(WAL_HEADER_LEN)
    buf[0:8] = b"KGAUDT02"
    # Append garbage record
    buf.extend(struct.pack(">I", 10) + b"corrupt123")
    records, _ = WALReader.parse_and_validate(bytes(buf), version=2)
    assert_equal(len(records), 0)


def run_all_tests():
    test_b02_zero_byte_wal_file()
    test_b02_truncated_header_83_bytes()
    test_b02_wal_with_corrupted_record_length_overflow()
    test_b02_head_file_exact_length_48_bytes()
    test_b02_bit_flip_in_record_payload_detectable()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_b02_wal_recovery_boundary (5/5 tests)")
