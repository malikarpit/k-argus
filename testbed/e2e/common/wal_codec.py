# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Binary WAL and Anchor Head parser, validator, and rotation oracle.
Conforms to crates/kargus-pep/src/audit.rs, ADR-0004/0005/0008, and SPEC-REMED-2026-01 §2.2.
"""

import os
import struct
from dataclasses import dataclass
from typing import List, Optional, Tuple
from .crypto_oracle import (
    b3_digest,
    compute_audit_record_hash_v1,
    compute_audit_record_hash_v2,
)

WAL_MAGIC_V1: bytes = b"KGAUDT01"
WAL_MAGIC_V2: bytes = b"KGAUDT02"
HEAD_MAGIC_V1: bytes = b"KGAUDH01"
HEAD_MAGIC_V2: bytes = b"KGAUDH02"

WAL_HEADER_LEN: int = 84
HEAD_LEN: int = 48


class WALError(Exception):
    pass


class RollbackAttackDetected(WALError):
    pass


class InvalidWALMagic(WALError):
    pass


class CorruptedRecord(WALError):
    pass


@dataclass
class AuditRecordEntry:
    audit_id: str
    capability_id: str
    proposal_id: str
    outcome: int
    admission_time_ns: int
    actuation_latency_ns: int
    pep_id: str
    confirmation_level: int
    fencing_token: int
    prev_hash: bytes
    record_hash: bytes


class WALReader:
    """Reader-before-writer WAL verification engine."""

    @staticmethod
    def parse_and_validate(wal_bytes: bytes, version: int = 2) -> Tuple[List[AuditRecordEntry], bytes]:
        """
        Parses all valid audit records in memory.
        Enforces cryptographic hash chaining.
        Stops at first invalid or truncated record.
        """
        if len(wal_bytes) < WAL_HEADER_LEN:
            raise InvalidWALMagic(f"WAL file too short: {len(wal_bytes)} < {WAL_HEADER_LEN}")

        magic = wal_bytes[0:8]
        expected_magic = WAL_MAGIC_V2 if version == 2 else WAL_MAGIC_V1
        if magic != expected_magic:
            raise InvalidWALMagic(f"Invalid WAL magic: expected {expected_magic!r}, got {magic!r}")

        pep_id_raw = wal_bytes[8:40]
        genesis_hash = wal_bytes[40:72]
        records: List[AuditRecordEntry] = []
        current_hash = genesis_hash
        offset = WAL_HEADER_LEN
        total = len(wal_bytes)

        hash_fn = compute_audit_record_hash_v2 if version == 2 else compute_audit_record_hash_v1

        while offset < total:
            # Each record in WAL is framed with 4-byte record length prefix
            if offset + 4 > total:
                break
            (rec_len,) = struct.unpack_from(">I", wal_bytes, offset)
            if rec_len == 0 or offset + 4 + rec_len > total:
                # Truncated or incomplete record
                break

            rec_bytes = wal_bytes[offset + 4 : offset + 4 + rec_len]
            # Parse record payload (fields)
            try:
                entry = WALReader._parse_record_payload(rec_bytes, current_hash, hash_fn)
                records.append(entry)
                current_hash = entry.record_hash
                offset += 4 + rec_len
            except Exception:
                # Stop at corrupt record
                break

        return records, current_hash

    @staticmethod
    def _parse_record_payload(rec_bytes: bytes, prev_hash: bytes, hash_fn) -> AuditRecordEntry:
        # Helper to unpack field values
        off = 0
        def read_str():
            nonlocal off
            (s_len,) = struct.unpack_from(">I", rec_bytes, off)
            off += 4
            s = rec_bytes[off : off + s_len].decode("utf-8")
            off += s_len
            return s

        audit_id = read_str()
        capability_id = read_str()
        proposal_id = read_str()
        pep_id = read_str()

        outcome, adm_time, act_lat, conf_lvl, fencing = struct.unpack_from(">iQQiQ", rec_bytes, off)
        off += 4 + 8 + 8 + 4 + 8

        computed_hash = hash_fn(
            audit_id=audit_id,
            capability_id=capability_id,
            proposal_id=proposal_id,
            outcome=outcome,
            admission_time_ns=adm_time,
            actuation_latency_ns=act_lat,
            pep_id=pep_id,
            prev_record_hash=prev_hash,
            confirmation_level=conf_lvl,
            fencing_token=fencing,
        )

        return AuditRecordEntry(
            audit_id=audit_id,
            capability_id=capability_id,
            proposal_id=proposal_id,
            outcome=outcome,
            admission_time_ns=adm_time,
            actuation_latency_ns=act_lat,
            pep_id=pep_id,
            confirmation_level=conf_lvl,
            fencing_token=fencing,
            prev_hash=prev_hash,
            record_hash=computed_hash,
        )

    @staticmethod
    def recover_wal_with_head_check(
        wal_bytes: bytes,
        head_bytes: Optional[bytes],
        version: int = 2,
    ) -> Tuple[List[AuditRecordEntry], int]:
        """
        Inverted recovery order:
        Validates records in memory FIRST against expected head anchor.
        Only if rollback check passes does it determine valid recovery offset.
        """
        records, final_hash = WALReader.parse_and_validate(wal_bytes, version=version)
        count = len(records)

        if head_bytes is not None:
            if len(head_bytes) < HEAD_LEN:
                raise ValueError("Corrupt head anchor file: too short")
            head_magic = head_bytes[0:8]
            expected_head_magic = HEAD_MAGIC_V2 if version == 2 else HEAD_MAGIC_V1
            if head_magic != expected_head_magic:
                raise InvalidWALMagic(f"Invalid head magic: {head_magic!r}")

            (expected_count,) = struct.unpack_from(">Q", head_bytes, 8)
            expected_hash = head_bytes[16:48]

            if count < expected_count:
                # Rollback attack detected!
                raise RollbackAttackDetected(
                    f"Audit WAL rollback attack detected! Anchor head expected {expected_count} records, "
                    f"but only {count} valid records found."
                )
            if count == expected_count and final_hash != expected_hash:
                raise CorruptedRecord(
                    f"Head hash mismatch! Expected {expected_hash.hex()}, got {final_hash.hex()}"
                )

        return records, count
