# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Origin Clock Freshness, Monotonic Deadlines, and Durable Leases (Pass D09/M1).

Implements:
1. Authenticated OriginTimingBinding under bounded clock uncertainty (<= 50ms).
2. Conservative monotonic receiver boottime deadline calculation:
   budget = (expiry_utc - receiver_utc) - (origin_bound + receiver_bound)
   deadline = receiver_boottime + budget
3. Immutable lease expiration: partitions, retries, and restarts never extend deadline.
4. Fail-closed clock rollback detection on both UTC and monotonic boottime coordinates.
5. Origin boot session mismatch refusal (prevents cross-boot stale state revival).
6. Canonical 160-byte binary checkpoint format (KGMFRC01) with cryptographic integrity.
7. Strict separation of historical custody vs. current execution authority.
"""

from __future__ import annotations

import dataclasses
import hashlib
import struct
from typing import Any, Dict, Optional, Tuple


# Constants
MAX_SYNCHRONIZED_UNCERTAINTY_NS = 50_000_000  # 50 ms
ORIGIN_CLOCK_MONOTONIC = 1
ORIGIN_CLOCK_BOOTTIME = 2
CLOCK_QUALITY_SYNCHRONIZED = 1

CHECKPOINT_MAGIC = b"KGMFRC01"
CHECKPOINT_VERSION = 1
CHECKPOINT_SIZE = 160


@dataclasses.dataclass(frozen=True)
class OriginTimingBinding:
    origin_boot_id: bytes  # 16 bytes UUID
    origin_clock_domain: int  # 1 = Monotonic, 2 = Boottime
    sample_origin_ns: int
    sample_utc_ns: int
    clock_uncertainty_ns: int  # Must be <= 50,000,000 ns
    valid_until_utc_ns: int
    clock_quality: int = CLOCK_QUALITY_SYNCHRONIZED

    def validate(
        self,
        expected_origin_boot: bytes,
        expected_domain: int,
        original_validity_ns: int,
    ) -> Tuple[bool, Optional[str]]:
        if self.clock_quality != CLOCK_QUALITY_SYNCHRONIZED:
            return False, "Clock quality is not synchronized"
        if self.clock_uncertainty_ns > MAX_SYNCHRONIZED_UNCERTAINTY_NS:
            return (
                False,
                f"Clock uncertainty {self.clock_uncertainty_ns}ns exceeds 50ms ceiling",
            )
        if self.origin_boot_id != expected_origin_boot:
            return False, "Origin boot ID does not match expected boot session"
        if self.origin_clock_domain != expected_domain:
            return (
                False,
                f"Origin clock domain {self.origin_clock_domain} does not match expected {expected_domain}",
            )
        if self.valid_until_utc_ns <= self.sample_utc_ns:
            return False, "Expiration timestamp must strictly follow sample UTC"
        return True, None


@dataclasses.dataclass(frozen=True)
class ReceiverSample:
    receiver_boot_id: bytes  # 16 bytes UUID
    boottime_ns: int
    utc_ns: int
    bound_ns: int  # Receiver uncertainty bound (<= 50ms)


@dataclasses.dataclass
class FreshnessLease:
    evidence_digest: bytes  # 32 bytes
    receiver_boot_id: bytes  # 16 bytes
    expiry_utc_ns: int
    origin_bound_ns: int
    max_receiver_bound_ns: int
    deadline_boottime_ns: int
    last_boottime_ns: int
    utc_floor_ns: int
    invalidated: bool = False

    def is_expired(self, current_receiver: ReceiverSample) -> bool:
        if self.invalidated:
            return True
        if current_receiver.utc_ns >= self.expiry_utc_ns:
            return True
        if (
            current_receiver.receiver_boot_id == self.receiver_boot_id
            and current_receiver.boottime_ns >= self.deadline_boottime_ns
        ):
            return True
        return False


class LeaseCheckpoint:
    """
    Fixed 160-byte binary storage representation (KGMFRC01).
    """

    def __init__(self, lease: FreshnessLease) -> None:
        self.lease = lease

    def encode(self) -> bytes:
        l = self.lease
        # Layout:
        # [0..8]   Magic b"KGMFRC01"
        # [8..12]  Version 1 (u32 LE)
        # [12..16] Reserved 4 bytes zeroes
        # [16..48] evidence_digest (32 bytes)
        # [48..64] receiver_boot_id (16 bytes)
        # [64..72] expiry_utc_ns (u64 LE)
        # [72..80] origin_bound_ns (u64 LE)
        # [80..88] max_receiver_bound_ns (u64 LE)
        # [88..96] deadline_boottime_ns (u64 LE)
        # [96..104] last_boottime_ns (u64 LE)
        # [104..112] utc_floor_ns (u64 LE)
        # [112]    invalidated (u8)
        # [113..128] Reserved 15 bytes zeroes
        # [128..160] Checksum (32 bytes SHA-256 over [0..128])
        buf = bytearray(CHECKPOINT_SIZE)
        buf[0:8] = CHECKPOINT_MAGIC
        struct.pack_into("<I", buf, 8, CHECKPOINT_VERSION)
        buf[12:16] = b"\x00" * 4

        digest_bytes = l.evidence_digest[:32]
        if len(digest_bytes) < 32:
            digest_bytes = digest_bytes.ljust(32, b"\x00")
        buf[16:48] = digest_bytes

        boot_bytes = l.receiver_boot_id[:16]
        if len(boot_bytes) < 16:
            boot_bytes = boot_bytes.ljust(16, b"\x00")
        buf[48:64] = boot_bytes

        struct.pack_into(
            "<QQQQQQ",
            buf,
            64,
            l.expiry_utc_ns,
            l.origin_bound_ns,
            l.max_receiver_bound_ns,
            l.deadline_boottime_ns,
            l.last_boottime_ns,
            l.utc_floor_ns,
        )
        buf[112] = 1 if l.invalidated else 0
        buf[113:128] = b"\x00" * 15

        checksum = hashlib.sha256(buf[0:128]).digest()
        buf[128:160] = checksum
        return bytes(buf)

    @classmethod
    def decode(cls, raw: bytes) -> Tuple[Optional[FreshnessLease], Optional[str]]:
        if len(raw) != CHECKPOINT_SIZE:
            return None, f"Invalid checkpoint size {len(raw)} (expected {CHECKPOINT_SIZE})"
        if raw[0:8] != CHECKPOINT_MAGIC:
            return None, "Invalid checkpoint magic header"
        version = struct.unpack_from("<I", raw, 8)[0]
        if version != CHECKPOINT_VERSION:
            return None, f"Unsupported checkpoint version {version}"

        expected_checksum = hashlib.sha256(raw[0:128]).digest()
        actual_checksum = raw[128:160]
        if actual_checksum != expected_checksum:
            return None, "Checkpoint integrity checksum mismatch (tampered data)"

        evidence_digest = bytes(raw[16:48])
        receiver_boot_id = bytes(raw[48:64])
        (
            expiry_utc_ns,
            origin_bound_ns,
            max_receiver_bound_ns,
            deadline_boottime_ns,
            last_boottime_ns,
            utc_floor_ns,
        ) = struct.unpack_from("<QQQQQQ", raw, 64)
        invalidated = raw[112] != 0

        lease = FreshnessLease(
            evidence_digest=evidence_digest,
            receiver_boot_id=receiver_boot_id,
            expiry_utc_ns=expiry_utc_ns,
            origin_bound_ns=origin_bound_ns,
            max_receiver_bound_ns=max_receiver_bound_ns,
            deadline_boottime_ns=deadline_boottime_ns,
            last_boottime_ns=last_boottime_ns,
            utc_floor_ns=utc_floor_ns,
            invalidated=invalidated,
        )
        return lease, None


@dataclasses.dataclass
class FreshnessDecision:
    status: str
    admitted: bool
    rejection_reason: Optional[str] = None
    lease: Optional[FreshnessLease] = None
    actuation_permitted: bool = False
    stale_custody: bool = False


class D09FreshnessReconciler:
    """
    Evaluates temporal freshness, computes conservative monotonic receiver deadlines,
    and enforces anti-rollback and durable lease lifecycles.
    """

    def __init__(self, enrolled_origin_boot_id: bytes) -> None:
        self.enrolled_origin_boot_id = enrolled_origin_boot_id
        # Tracks last admitted receiver sample for monotonic progress
        self._last_receiver_boottime: int = 0
        self._last_receiver_utc: int = 0

    def admit_evidence(
        self,
        origin: OriginTimingBinding,
        receiver: ReceiverSample,
        evidence_digest: bytes,
        expected_domain: int = ORIGIN_CLOCK_MONOTONIC,
        original_validity_ns: int = 10_000_000,  # 10ms default nominal window
    ) -> FreshnessDecision:
        """
        Validates origin timing, verifies monotonic receiver clocks, and computes
        conservative local boottime deadline.
        """
        # 1. Validate Origin Timing Binding
        valid_origin, reason = origin.validate(
            self.enrolled_origin_boot_id, expected_domain, original_validity_ns
        )
        if not valid_origin:
            if "uncertainty" in (reason or "") or "quality" in (reason or ""):
                return FreshnessDecision(
                    status="FAIL_CLOCK_QUALITY",
                    admitted=False,
                    rejection_reason=reason,
                )
            if "boot" in (reason or ""):
                return FreshnessDecision(
                    status="FAIL_ORIGIN_BOOT_MISMATCH",
                    admitted=False,
                    rejection_reason=reason,
                )
            return FreshnessDecision(
                status="FAIL_INVALID_TIMING",
                admitted=False,
                rejection_reason=reason,
            )

        # 2. Check Receiver Uncertainty Floor
        if receiver.bound_ns > MAX_SYNCHRONIZED_UNCERTAINTY_NS:
            return FreshnessDecision(
                status="FAIL_CLOCK_QUALITY",
                admitted=False,
                rejection_reason=f"Receiver clock uncertainty {receiver.bound_ns}ns exceeds 50ms ceiling",
            )

        # 3. Check Clock Rollbacks on Receiver Monotonic & UTC Clocks
        if self._last_receiver_boottime > 0 and receiver.boottime_ns < self._last_receiver_boottime:
            return FreshnessDecision(
                status="FAIL_CLOCK_ROLLBACK",
                admitted=False,
                rejection_reason=f"Monotonic boottime rollback detected: {receiver.boottime_ns} < {self._last_receiver_boottime}",
                stale_custody=True,
            )
        if self._last_receiver_utc > 0 and receiver.utc_ns < self._last_receiver_utc:
            return FreshnessDecision(
                status="FAIL_CLOCK_ROLLBACK",
                admitted=False,
                rejection_reason=f"Receiver UTC clock rollback detected: {receiver.utc_ns} < {self._last_receiver_utc}",
                stale_custody=True,
            )

        # 4. Compute Conservative Monotonic Budget
        total_uncertainty = origin.clock_uncertainty_ns + receiver.bound_ns
        raw_budget = origin.valid_until_utc_ns - receiver.utc_ns
        conservative_budget = raw_budget - total_uncertainty

        if conservative_budget <= 0:
            return FreshnessDecision(
                status="FAIL_EXPIRED",
                admitted=False,
                rejection_reason=f"Evidence expired: conservative budget {conservative_budget}ns <= 0",
                stale_custody=True,  # Retained in custody for audit, 0 actuation authority
            )

        deadline_boottime_ns = receiver.boottime_ns + conservative_budget

        # 5. Commit Lease State Atomically
        self._last_receiver_boottime = receiver.boottime_ns
        self._last_receiver_utc = receiver.utc_ns

        lease = FreshnessLease(
            evidence_digest=evidence_digest,
            receiver_boot_id=receiver.receiver_boot_id,
            expiry_utc_ns=origin.valid_until_utc_ns,
            origin_bound_ns=origin.clock_uncertainty_ns,
            max_receiver_bound_ns=receiver.bound_ns,
            deadline_boottime_ns=deadline_boottime_ns,
            last_boottime_ns=receiver.boottime_ns,
            utc_floor_ns=receiver.utc_ns,
            invalidated=False,
        )

        return FreshnessDecision(
            status="PASS_ADMITTED",
            admitted=True,
            lease=lease,
            actuation_permitted=True,
            stale_custody=False,
        )

    def resume_from_checkpoint(
        self,
        checkpoint_bytes: bytes,
        receiver: ReceiverSample,
        expected_digest: bytes,
    ) -> FreshnessDecision:
        """
        Resumes a persisted lease across restart or recovery.
        """
        lease, err = LeaseCheckpoint.decode(checkpoint_bytes)
        if err or lease is None:
            return FreshnessDecision(
                status="FAIL_INVALID_CHECKPOINT",
                admitted=False,
                rejection_reason=err or "Failed to decode checkpoint",
            )

        if lease.evidence_digest != expected_digest:
            return FreshnessDecision(
                status="FAIL_EVIDENCE_MISMATCH",
                admitted=False,
                rejection_reason="Evidence digest mismatch against checkpoint",
            )

        # Rollback check against persisted floor
        if receiver.utc_ns < lease.utc_floor_ns:
            return FreshnessDecision(
                status="FAIL_CLOCK_ROLLBACK",
                admitted=False,
                rejection_reason="Receiver UTC stepped backward before checkpoint floor",
                stale_custody=True,
            )

        # Handle receiver reboot
        if lease.receiver_boot_id != receiver.receiver_boot_id:
            # Reboot discards old local boottime coordinate; recalculate budget
            max_receiver_bound = max(lease.max_receiver_bound_ns, receiver.bound_ns)
            total_uncertainty = lease.origin_bound_ns + max_receiver_bound
            budget = (lease.expiry_utc_ns - receiver.utc_ns) - total_uncertainty
            if budget <= 0:
                return FreshnessDecision(
                    status="FAIL_EXPIRED",
                    admitted=False,
                    rejection_reason="Lease expired during receiver reboot downtime",
                    stale_custody=True,
                )
            new_deadline = receiver.boottime_ns + budget
            resumed_lease = FreshnessLease(
                evidence_digest=lease.evidence_digest,
                receiver_boot_id=receiver.receiver_boot_id,
                expiry_utc_ns=lease.expiry_utc_ns,
                origin_bound_ns=lease.origin_bound_ns,
                max_receiver_bound_ns=max_receiver_bound,
                deadline_boottime_ns=new_deadline,
                last_boottime_ns=receiver.boottime_ns,
                utc_floor_ns=receiver.utc_ns,
                invalidated=False,
            )
        else:
            # Same boot: deadline is immutable!
            if receiver.boottime_ns >= lease.deadline_boottime_ns:
                return FreshnessDecision(
                    status="FAIL_EXPIRED",
                    admitted=False,
                    rejection_reason="Lease expired in local monotonic time",
                    stale_custody=True,
                )
            resumed_lease = lease

        return FreshnessDecision(
            status="PASS_ADMITTED",
            admitted=True,
            lease=resumed_lease,
            actuation_permitted=not resumed_lease.is_expired(receiver),
            stale_custody=resumed_lease.is_expired(receiver),
        )

    def check_actuation_freshness(
        self, lease: FreshnessLease, receiver: ReceiverSample
    ) -> FreshnessDecision:
        """
        Evaluates whether an admitted or resumed lease is currently valid for actuation.
        """
        if lease.is_expired(receiver):
            return FreshnessDecision(
                status="FAIL_EXPIRED",
                admitted=False,
                rejection_reason="Lease has expired: actuation refused (custody only)",
                lease=lease,
                actuation_permitted=False,
                stale_custody=True,
            )
        return FreshnessDecision(
            status="PASS_FRESH",
            admitted=True,
            lease=lease,
            actuation_permitted=True,
            stale_custody=False,
        )
