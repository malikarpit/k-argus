# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Canonical 640-byte Zone 0 eBPF Event Record serialization and parser.
Conforms to PROJECT.md § Interface Contracts (Zone 0 eBPF ↔ Zone 1 Broker).
"""

import struct
from dataclasses import dataclass
from typing import Optional
from .process_anchor import ProcessAnchor, ANCHOR_SIZE_BYTES

EVENT_RECORD_SIZE: int = 640
PAYLOAD_SIZE: int = 512

# Standard event types
EVENT_TYPE_EXEC: int = 1
EVENT_TYPE_CONNECT: int = 2
EVENT_TYPE_FILE_OPEN: int = 3
EVENT_TYPE_TASK_LIFECYCLE: int = 4
EVENT_TYPE_XDP_PACKET: int = 5


@dataclass
class EventRecord:
    """Represents a 640-byte kernel event record."""
    event_type: int
    event_flags: int
    timestamp_ns: int
    dropped_counter: int
    anchor: ProcessAnchor
    observe_time_ns: int
    payload: bytes  # 512 bytes

    def __post_init__(self):
        if len(self.payload) > PAYLOAD_SIZE:
            raise ValueError(f"Payload size {len(self.payload)} exceeds max {PAYLOAD_SIZE}")

    def serialize(self) -> bytes:
        buf = bytearray(EVENT_RECORD_SIZE)
        # Header (0..63)
        struct.pack_into("<IIQI", buf, 0, self.event_type, self.event_flags, self.timestamp_ns, self.dropped_counter)
        # Anchor (64..119)
        anchor_bytes = self.anchor.serialize()
        buf[64:64 + ANCHOR_SIZE_BYTES] = anchor_bytes
        # Observe time (120..127)
        struct.pack_into("<Q", buf, 120, self.observe_time_ns)
        # Payload (128..639)
        padded_payload = self.payload.ljust(PAYLOAD_SIZE, b"\0")
        buf[128:640] = padded_payload[:PAYLOAD_SIZE]
        return bytes(buf)

    @classmethod
    def deserialize(cls, data: bytes) -> "EventRecord":
        if len(data) != EVENT_RECORD_SIZE:
            raise ValueError(f"Expected exactly {EVENT_RECORD_SIZE} bytes, got {len(data)}")
        event_type, event_flags, timestamp_ns, dropped_counter = struct.unpack_from("<IIQI", data, 0)
        anchor = ProcessAnchor.deserialize(data[64:120])
        observe_time_ns = struct.unpack_from("<Q", data, 120)[0]
        payload = data[128:640]
        return cls(
            event_type=event_type,
            event_flags=event_flags,
            timestamp_ns=timestamp_ns,
            dropped_counter=dropped_counter,
            anchor=anchor,
            observe_time_ns=observe_time_ns,
            payload=payload,
        )

    @classmethod
    def create_synthetic(
        cls,
        event_type: int = EVENT_TYPE_EXEC,
        event_flags: int = 0,
        timestamp_ns: int = 1700000000000000,
        dropped_counter: int = 0,
        anchor: Optional[ProcessAnchor] = None,
        observe_time_ns: int = 1700000000001000,
        payload: bytes = b"test_payload_data",
    ) -> "EventRecord":
        return cls(
            event_type=event_type,
            event_flags=event_flags,
            timestamp_ns=timestamp_ns,
            dropped_counter=dropped_counter,
            anchor=anchor or ProcessAnchor.create_synthetic(),
            observe_time_ns=observe_time_ns,
            payload=payload,
        )
