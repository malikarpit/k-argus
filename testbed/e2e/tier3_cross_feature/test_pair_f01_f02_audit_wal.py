# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 3 Cross-Feature Integration: F01 (Canonical Framing) ↔ F02 (WAL Recovery & Rotation).
Verifies canonical length-prefixed audit records serialized into KGAUDT02 WAL
and recovered with reader-before-writer validation.
"""

import struct
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_not_equal,
    assert_true,
)
from e2e.common.crypto_oracle import compute_audit_record_hash_v2
from e2e.common.wal_codec import WALReader, WAL_MAGIC_V2, HEAD_MAGIC_V2, WAL_HEADER_LEN, HEAD_LEN

GENESIS = b"\x00" * 32


def test_cross_f01_f02_wal_pipeline():
    """Pair 1: Write V2 length-prefixed records to WAL and verify chain recovery."""
    records_meta = [
        {"audit_id": "audit-v2-01", "cap": "cap-pep-01", "prop": "prop-01", "outcome": 0, "adm": 1000, "lat": 25, "conf": 2, "fence": 1},
        {"audit_id": "audit-v2-02", "cap": "cap-pep-02", "prop": "prop-02", "outcome": 0, "adm": 1050, "lat": 30, "conf": 2, "fence": 2},
    ]

    wal_buf = bytearray(WAL_HEADER_LEN)
    wal_buf[0:8] = WAL_MAGIC_V2
    wal_buf[8:40] = b"pep-prod-01".ljust(32, b"\x00")
    wal_buf[40:72] = GENESIS

    chain_hash = GENESIS
    for r in records_meta:
        rec_buf = bytearray()
        for s in [r["audit_id"], r["cap"], r["prop"], "pep-prod-01"]:
            b = s.encode("utf-8")
            rec_buf.extend(struct.pack(">I", len(b)) + b)
        rec_buf.extend(struct.pack(">iQQiQ", r["outcome"], r["adm"], r["lat"], r["conf"], r["fence"]))
        wal_buf.extend(struct.pack(">I", len(rec_buf)) + bytes(rec_buf))

        chain_hash = compute_audit_record_hash_v2(
            r["audit_id"], r["cap"], r["prop"], r["outcome"], r["adm"], r["lat"], "pep-prod-01", chain_hash, r["conf"], r["fence"]
        )

    # Build head
    head_buf = bytearray(HEAD_LEN)
    head_buf[0:8] = HEAD_MAGIC_V2
    struct.pack_into(">Q", head_buf, 8, 2)
    head_buf[16:48] = chain_hash

    # Validate with WALReader
    recs, count = WALReader.recover_wal_with_head_check(bytes(wal_buf), bytes(head_buf), version=2)
    assert_equal(count, 2)
    assert_equal(recs[0].audit_id, "audit-v2-01")
    assert_equal(recs[1].audit_id, "audit-v2-02")
    assert_equal(recs[1].record_hash, chain_hash)


def test_cross_f01_f02_corrupted_v2_hash_halts_recovery():
    """Pair 1 (b): Bit flip in V2 record payload halts recovery at corrupted boundary."""
    buf = bytearray(WAL_HEADER_LEN)
    buf[0:8] = WAL_MAGIC_V2
    buf[8:40] = b"pep-prod-01".ljust(32, b"\x00")
    buf[40:72] = GENESIS
    # Add corrupted record
    buf.extend(struct.pack(">I", 8) + b"corrupt!")
    recs, _ = WALReader.parse_and_validate(bytes(buf), version=2)
    assert_equal(len(recs), 0)


def test_cross_f01_f02_empty_wal_v2_roundtrip():
    """Pair 1 (c): Empty WAL header parses 0 records and returns genesis hash."""
    buf = bytearray(WAL_HEADER_LEN)
    buf[0:8] = WAL_MAGIC_V2
    buf[8:40] = b"pep-prod-01".ljust(32, b"\x00")
    buf[40:72] = GENESIS
    recs, final_hash = WALReader.parse_and_validate(bytes(buf), version=2)
    assert_equal(len(recs), 0)
    assert_equal(final_hash, GENESIS)


def run_all_tests():
    test_cross_f01_f02_wal_pipeline()
    test_cross_f01_f02_corrupted_v2_hash_halts_recovery()
    test_cross_f01_f02_empty_wal_v2_roundtrip()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_pair_f01_f02_audit_wal (1/1 suites)")
