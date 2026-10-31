# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Canonical 56-byte Process Anchor serialization and validation.
Conforms to PROCESS_LINKING_PREDICTION_PIPELINE_AND_OPERATIONAL_FAULT_REPORT.md
and SPEC-REMED-2026-01 §2.6.
"""

import struct
import uuid
from dataclasses import dataclass
from typing import Optional

ANCHOR_SIZE_BYTES: int = 56


@dataclass(frozen=True)
class ProcessAnchor:
    """Canonical 56-byte immutable process identity anchor."""
    host_boot_uuid: bytes       # 16 bytes
    cgroup_uuid: bytes          # 16 bytes
    pidfd_birth_nsec: int       # uint64
    host_pid: int               # uint32
    reserved0: int              # uint32 (alignment, must be 0)
    mnt_ns_id: int              # uint64

    def __post_init__(self):
        if len(self.host_boot_uuid) != 16:
            raise ValueError(f"host_boot_uuid must be 16 bytes, got {len(self.host_boot_uuid)}")
        if len(self.cgroup_uuid) != 16:
            raise ValueError(f"cgroup_uuid must be 16 bytes, got {len(self.cgroup_uuid)}")
        if self.pidfd_birth_nsec < 0 or self.pidfd_birth_nsec >= (1 << 64):
            raise ValueError(f"pidfd_birth_nsec out of range [0, 2^64-1]: {self.pidfd_birth_nsec}")
        if self.host_pid < 0 or self.host_pid >= (1 << 32):
            raise ValueError(f"host_pid out of range [0, 2^32-1]: {self.host_pid}")
        if self.mnt_ns_id < 0 or self.mnt_ns_id >= (1 << 64):
            raise ValueError(f"mnt_ns_id out of range [0, 2^64-1]: {self.mnt_ns_id}")

    def serialize(self) -> bytes:
        """Packs the 56-byte struct matching kernel `struct kargus_process_anchor_raw`."""
        buf = bytearray(56)
        buf[0:16] = self.host_boot_uuid
        buf[16:32] = self.cgroup_uuid
        struct.pack_into("<Q", buf, 32, self.pidfd_birth_nsec)
        struct.pack_into("<I", buf, 40, self.host_pid)
        struct.pack_into("<I", buf, 44, self.reserved0)
        struct.pack_into("<Q", buf, 48, self.mnt_ns_id)
        return bytes(buf)

    @classmethod
    def deserialize(cls, data: bytes) -> "ProcessAnchor":
        """Unpacks 56 bytes into a ProcessAnchor instance."""
        if len(data) != ANCHOR_SIZE_BYTES:
            raise ValueError(f"Invalid anchor size: expected {ANCHOR_SIZE_BYTES} bytes, got {len(data)}")
        host_boot = data[0:16]
        cgroup = data[16:32]
        birth_nsec, pid, reserved0, mnt_ns = struct.unpack_from("<QIIQ", data, 32)
        return cls(
            host_boot_uuid=host_boot,
            cgroup_uuid=cgroup,
            pidfd_birth_nsec=birth_nsec,
            host_pid=pid,
            reserved0=reserved0,
            mnt_ns_id=mnt_ns,
        )

    @classmethod
    def create_synthetic(
        cls,
        host_pid: int = 1234,
        birth_nsec: int = 1700000000000000,
        mnt_ns_id: int = 4026531840,
        boot_uuid: Optional[bytes] = None,
        cgroup_uuid: Optional[bytes] = None,
    ) -> "ProcessAnchor":
        """Factory for generating valid test anchors."""
        return cls(
            host_boot_uuid=boot_uuid or uuid.uuid4().bytes,
            cgroup_uuid=cgroup_uuid or uuid.uuid4().bytes,
            pidfd_birth_nsec=birth_nsec,
            host_pid=host_pid,
            reserved0=0,
            mnt_ns_id=mnt_ns_id,
        )
