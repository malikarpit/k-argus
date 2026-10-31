# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: F04 — Peer-Zero Wire Policy.
Validates fail-closed rejection of 0-byte frames (UnexpectedEmptyFrame)
and valid length-delimited streaming.
"""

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
)


def test_f04_encode_decode_valid_frame():
    """Test 1: Valid frame with non-empty payload encodes and decodes properly."""
    payload = b"evidence_object_protobuf_bytes"
    wire = encode_frame(payload)
    assert_equal(len(wire), 4 + len(payload))
    frames, remaining = decode_frames(wire)
    assert_equal(len(frames), 1)
    assert_equal(frames[0], payload)
    assert_equal(remaining, b"")


def test_f04_reject_zero_byte_frame():
    """Test 2: A 0-byte frame length triggers UnexpectedEmptyFrame immediately."""
    zero_frame = encode_frame(b"")  # 4-byte length = 0
    assert_equal(zero_frame, b"\x00\x00\x00\x00")
    assert_raises(UnexpectedEmptyFrame, decode_frames, zero_frame)


def test_f04_fail_closed_teardown():
    """Test 3: Stream containing a 0-byte frame between valid frames raises error and stops."""
    f1 = encode_frame(b"frame_1")
    f_empty = encode_frame(b"")
    f2 = encode_frame(b"frame_2")
    stream = f1 + f_empty + f2

    # f1 is before empty frame, but overall decoding will fail closed on f_empty
    assert_raises(UnexpectedEmptyFrame, decode_frames, stream)


def test_f04_multiple_valid_frames_stream():
    """Test 4: Stream of multiple valid frames decodes sequentially in FIFO order."""
    messages = [b"msg_alpha", b"msg_beta", b"msg_gamma", b"msg_delta"]
    stream = b"".join(encode_frame(m) for m in messages)
    frames, rem = decode_frames(stream)
    assert_equal(frames, messages)
    assert_equal(rem, b"")


def test_f04_heartbeat_uses_explicit_typed_payload():
    """Test 5: Heartbeats must use explicit typed payload bytes, never zero-byte frames."""
    heartbeat_ping = b"KARGUS_HEARTBEAT_PING\x01"
    wire = encode_frame(heartbeat_ping)
    frames, rem = decode_frames(wire)
    assert_equal(len(frames), 1)
    assert_equal(frames[0], heartbeat_ping)


def run_all_tests():
    test_f04_encode_decode_valid_frame()
    test_f04_reject_zero_byte_frame()
    test_f04_fail_closed_teardown()
    test_f04_multiple_valid_frames_stream()
    test_f04_heartbeat_uses_explicit_typed_payload()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_f04_peer_zero_wire (5/5 tests)")
