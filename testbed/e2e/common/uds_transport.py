# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Length-delimited stream codec and Peer-Zero wire contract verification.
Conforms to ADR-0006, PROJECT.md § Interface Contracts, and SPEC-REMED-2026-01 §1.2.
"""

import struct
from typing import List, Tuple


class CodecError(Exception):
    """Base class for wire codec errors."""
    pass


class UnexpectedEmptyFrame(CodecError):
    """Raised when a 0-byte frame is encountered (Peer-Zero violation)."""
    pass


class FrameTooLarge(CodecError):
    """Raised when frame length exceeds MAX_FRAME_LEN."""
    pass


class IncompleteFrame(CodecError):
    """Raised when stream data ends mid-frame."""
    pass


MAX_FRAME_LEN: int = 16 * 1024 * 1024  # 16 MiB


def encode_frame(payload: bytes) -> bytes:
    """Encode a message frame with a 4-byte big-endian length prefix."""
    length = len(payload)
    if length > MAX_FRAME_LEN:
        raise FrameTooLarge(f"Payload length {length} exceeds {MAX_FRAME_LEN}")
    return struct.pack(">I", length) + payload


def decode_frames(stream_data: bytes) -> Tuple[List[bytes], bytes]:
    """
    Decodes all complete frames from the stream buffer.
    Returns (list_of_frames, remaining_bytes).
    Enforces Peer-Zero: 0-byte frame length raises UnexpectedEmptyFrame immediately.
    """
    frames: List[bytes] = []
    offset = 0
    total = len(stream_data)

    while offset + 4 <= total:
        (frame_len,) = struct.unpack_from(">I", stream_data, offset)
        if frame_len == 0:
            raise UnexpectedEmptyFrame(
                f"Peer-Zero violation: Encountered 0-byte frame at offset {offset}. "
                "Empty frames are forbidden to prevent silent liveness deception."
            )
        if frame_len > MAX_FRAME_LEN:
            raise FrameTooLarge(f"Frame length {frame_len} exceeds max {MAX_FRAME_LEN}")

        if offset + 4 + frame_len > total:
            # Incomplete frame payload, leave in buffer
            break

        payload = stream_data[offset + 4 : offset + 4 + frame_len]
        frames.append(payload)
        offset += 4 + frame_len

    remaining = stream_data[offset:]
    return frames, remaining
