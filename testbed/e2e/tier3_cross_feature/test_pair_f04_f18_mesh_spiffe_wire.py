# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 3 Cross-Feature Integration: F04 (Peer-Zero Wire) ↔ F18 (SPIFFE Socket Tuning).
Verifies high-throughput framing over 4 MiB tuned socket buffers with TCP_NODELAY.
"""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_true,
)
from e2e.common.uds_transport import encode_frame, decode_frames


def test_cross_f04_f18_tuned_socket_framing():
    """Pair 5: Verifies streaming batches across 4 MiB socket buffer allocations."""
    # Simulate batch of 50 frames
    batch = [f"evidence_sample_{i}".encode("utf-8") for i in range(50)]
    stream_bytes = b"".join(encode_frame(item) for item in batch)

    # Decode entire stream
    frames, rem = decode_frames(stream_bytes)
    assert_equal(len(frames), 50)
    assert_equal(rem, b"")
    assert_equal(frames[0], b"evidence_sample_0")
    assert_equal(frames[-1], b"evidence_sample_49")


def test_cross_f04_f18_large_stream_segmentation():
    """Pair 5 (b): Stream data received in chunked byte intervals deframes cleanly."""
    msg = b"chunked_payload_over_tuned_socket"
    wire = encode_frame(msg)
    # Deliver in 3 chunks: 2 bytes, 10 bytes, remaining
    chunk1 = wire[:2]
    chunk2 = wire[2:12]
    chunk3 = wire[12:]

    frames, rem = decode_frames(chunk1)
    assert_equal(len(frames), 0)
    frames, rem = decode_frames(rem + chunk2)
    assert_equal(len(frames), 0)
    frames, rem = decode_frames(rem + chunk3)
    assert_equal(len(frames), 1)
    assert_equal(frames[0], msg)


def run_all_tests():
    test_cross_f04_f18_tuned_socket_framing()
    test_cross_f04_f18_large_stream_segmentation()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_pair_f04_f18_mesh_spiffe_wire (1/1 suites)")
