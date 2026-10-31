# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Tier 2 Boundary & Corner Cases: F04 — Peer-Zero Wire Policy."""

import struct
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_raises,
    assert_true,
)
from e2e.common.uds_transport import (
    encode_frame,
    decode_frames,
    UnexpectedEmptyFrame,
    FrameTooLarge,
    MAX_FRAME_LEN,
)


def test_b04_minimal_valid_frame_1_byte():
    """B4.1: Minimal 1-byte payload is framed and parsed successfully."""
    wire = encode_frame(b"Z")
    assert_equal(len(wire), 5)
    frames, rem = decode_frames(wire)
    assert_equal(frames, [b"Z"])
    assert_equal(rem, b"")


def test_b04_max_frame_len_16_mib():
    """B4.2: Payload exceeding MAX_FRAME_LEN (16 MiB) raises FrameTooLarge."""
    huge_header = struct.pack(">I", MAX_FRAME_LEN + 1)
    assert_raises(FrameTooLarge, decode_frames, huge_header)


def test_b04_partial_header_1_to_3_bytes():
    """B4.3: Incomplete length prefix (1 to 3 bytes) leaves buffer in remainder without error."""
    for partial_len in (1, 2, 3):
        buf = b"\x00" * partial_len
        frames, rem = decode_frames(buf)
        assert_equal(len(frames), 0)
        assert_equal(rem, buf)


def test_b04_partial_payload_split():
    """B4.4: Complete header but incomplete payload waits in remainder buffer."""
    header = struct.pack(">I", 50)
    partial_payload = b"X" * 20  # 30 bytes missing
    stream = header + partial_payload
    frames, rem = decode_frames(stream)
    assert_equal(len(frames), 0)
    assert_equal(rem, stream)

    # Deliver remaining 30 bytes
    complete_stream = rem + b"X" * 30
    frames, rem = decode_frames(complete_stream)
    assert_equal(len(frames), 1)
    assert_equal(len(frames[0]), 50)
    assert_equal(rem, b"")


def test_b04_repeated_zero_byte_attacks():
    """B4.5: Consecutive 0-byte frames fail closed immediately on the first attempt."""
    stream = b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    assert_raises(UnexpectedEmptyFrame, decode_frames, stream)


def run_all_tests():
    test_b04_minimal_valid_frame_1_byte()
    test_b04_max_frame_len_16_mib()
    test_b04_partial_header_1_to_3_bytes()
    test_b04_partial_payload_split()
    test_b04_repeated_zero_byte_attacks()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_b04_peer_zero_boundary (5/5 tests)")
