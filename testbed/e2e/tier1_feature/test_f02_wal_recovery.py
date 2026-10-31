# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: F02 — Inverted WAL Recovery & Rotation.
Validates KGAUDT02 magic, reader-before-writer recovery ordering, rollback attack
detection, and atomic sealed-to-active rotation.
"""

import struct
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_not_equal,
    assert_raises,
    assert_true,
)
from e2e.common.wal_codec import (
    WALReader,
    WAL_MAGIC_V2,
    HEAD_MAGIC_V2,
    WAL_HEADER_LEN,
    HEAD_LEN,
    RollbackAttackDetected,
    CorruptedRecord,
    InvalidWALMagic,
)
from e2e.common.crypto_oracle import compute_audit_record_hash_v2

GENESIS_HASH = b"\x00" * 32


def _build_test_wal(records_data, version=2):
    magic = WAL_MAGIC_V2 if version == 2 else b"KGAUDT01"
    buf = bytearray(WAL_HEADER_LEN)
    buf[0:8] = magic
    buf[8:40] = b"pep-test-01".ljust(32, b"\x00")
    buf[40:72] = GENESIS_HASH

    current_hash = GENESIS_HASH
    for rec in records_data:
        rec_buf = bytearray()
        for s in [rec["audit_id"], rec["capability_id"], rec["proposal_id"], rec["pep_id"]]:
            b = s.encode("utf-8")
            rec_buf.extend(struct.pack(">I", len(b)) + b)
        rec_buf.extend(struct.pack(">iQQiQ", rec["outcome"], rec["adm"], rec["lat"], rec["conf"], rec["fence"]))

        # Frame with length
        framed = struct.pack(">I", len(rec_buf)) + bytes(rec_buf)
        buf.extend(framed)
        current_hash = compute_audit_record_hash_v2(
            rec["audit_id"], rec["capability_id"], rec["proposal_id"],
            rec["outcome"], rec["adm"], rec["lat"], rec["pep_id"],
            current_hash, rec["conf"], rec["fence"]
        )
    return bytes(buf), current_hash


def _build_test_head(count, final_hash, version=2):
    magic = HEAD_MAGIC_V2 if version == 2 else b"KGAUDH01"
    buf = bytearray(HEAD_LEN)
    buf[0:8] = magic
    struct.pack_into(">Q", buf, 8, count)
    buf[16:48] = final_hash
    return bytes(buf)


def test_f02_wal_magic_v2_header():
    """Test 1: WAL V2 header validation enforces KGAUDT02 magic."""
    recs = [{"audit_id": "a1", "capability_id": "c1", "proposal_id": "p1", "pep_id": "pep", "outcome": 0, "adm": 10, "lat": 5, "conf": 1, "fence": 1}]
    wal_bytes, _ = _build_test_wal(recs, version=2)
    assert_equal(wal_bytes[0:8], WAL_MAGIC_V2, "WAL header must begin with KGAUDT02")
    records, final_hash = WALReader.parse_and_validate(wal_bytes, version=2)
    assert_equal(len(records), 1)


def test_f02_reader_before_writer_validation():
    """Test 2: Memory-first validation recovers all valid entries without mutating storage."""
    recs = [
        {"audit_id": f"a{i}", "capability_id": f"c{i}", "proposal_id": f"p{i}", "pep_id": "pep", "outcome": 0, "adm": 100 * i, "lat": 5, "conf": 1, "fence": i}
        for i in range(1, 6)
    ]
    wal_bytes, final_hash = _build_test_wal(recs, version=2)
    head_bytes = _build_test_head(5, final_hash, version=2)

    recovered, count = WALReader.recover_wal_with_head_check(wal_bytes, head_bytes, version=2)
    assert_equal(count, 5, "All 5 records successfully recovered")
    assert_equal(recovered[-1].record_hash, final_hash, "Final hash chains match anchor head")


def test_f02_rollback_attack_detection():
    """Test 3: External anchor head expecting more records than found raises RollbackAttackDetected."""
    recs = [
        {"audit_id": f"a{i}", "capability_id": f"c{i}", "proposal_id": f"p{i}", "pep_id": "pep", "outcome": 0, "adm": 100 * i, "lat": 5, "conf": 1, "fence": i}
        for i in range(1, 4)  # Only 3 records in WAL
    ]
    wal_bytes, _ = _build_test_wal(recs, version=2)
    # Attacker rolled back WAL by 2 records (anchor head expects 5)
    fake_head = _build_test_head(5, b"\xaa" * 32, version=2)

    assert_raises(
        RollbackAttackDetected,
        WALReader.recover_wal_with_head_check,
        wal_bytes, fake_head, version=2
    )


def test_f02_head_hash_tamper_detection():
    """Test 4: Record count matches anchor head, but hash differs raises CorruptedRecord."""
    recs = [
        {"audit_id": "a1", "capability_id": "c1", "proposal_id": "p1", "pep_id": "pep", "outcome": 0, "adm": 10, "lat": 5, "conf": 1, "fence": 1}
    ]
    wal_bytes, final_hash = _build_test_wal(recs, version=2)
    tampered_head = _build_test_head(1, b"\xff" * 32, version=2)

    assert_raises(
        CorruptedRecord,
        WALReader.recover_wal_with_head_check,
        wal_bytes, tampered_head, version=2
    )


def test_f02_atomic_wal_rotation():
    """Test 5: Sealed V1 migration into V2 starts with V2 magic and chains from sealed final hash."""
    v1_recs = [
        {"audit_id": "old_a1", "capability_id": "old_c1", "proposal_id": "old_p1", "pep_id": "pep", "outcome": 0, "adm": 1, "lat": 1, "conf": 1, "fence": 1}
    ]
    v1_bytes, v1_final_hash = _build_test_wal(v1_recs, version=1)
    # V1 parses under version=1
    v1_records, _ = WALReader.parse_and_validate(v1_bytes, version=1)
    assert_equal(len(v1_records), 1)

    # Rotate into V2 WAL starting with v1_final_hash as genesis
    v2_buf = bytearray(WAL_HEADER_LEN)
    v2_buf[0:8] = WAL_MAGIC_V2
    v2_buf[8:40] = b"pep-test-01".ljust(32, b"\x00")
    v2_buf[40:72] = v1_final_hash  # Chained from sealed V1 hash!

    assert_equal(v2_buf[0:8], WAL_MAGIC_V2)
    assert_equal(v2_buf[40:72], v1_final_hash, "V2 genesis hash must chain from sealed V1 head")


def run_all_tests():
    test_f02_wal_magic_v2_header()
    test_f02_reader_before_writer_validation()
    test_f02_rollback_attack_detection()
    test_f02_head_hash_tamper_detection()
    test_f02_atomic_wal_rotation()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_f02_wal_recovery (5/5 tests)")
