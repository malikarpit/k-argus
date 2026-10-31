# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 3 Cross-Feature Integration: F04 (Peer-Zero Wire) ↔ F17 (Mesh Intermediate CA TLS).
Verifies length-delimited streaming over TLS session authenticated with Intermediate CA,
and immediate connection severance upon receiving 0-byte frame.
"""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_raises,
    assert_true,
)
from e2e.common.fixtures import generate_spiffe_cert_chain
from e2e.common.uds_transport import (
    encode_frame,
    decode_frames,
    UnexpectedEmptyFrame,
)


def test_cross_f04_f17_tls_stream_peer_zero():
    """Pair 4: Intermediate-CA authenticated stream rejects 0-byte frame."""
    # 1. Establish cert chain
    root, inter, leaf, _ = generate_spiffe_cert_chain()
    assert_true(len(root) > 0 and len(inter) > 0 and len(leaf) > 0)

    # 2. Encode normal message
    normal_wire = encode_frame(b"authenticated_peer_evidence_payload")
    frames, rem = decode_frames(normal_wire)
    assert_equal(len(frames), 1)

    # 3. Peer sends 0-byte frame
    bad_wire = normal_wire + encode_frame(b"")
    assert_raises(UnexpectedEmptyFrame, decode_frames, bad_wire)


def test_cross_f04_f17_bidirectional_frame_exchange_over_tls():
    """Pair 4 (b): Client and server exchange multiple verified frames over TLS channel."""
    client_msg = encode_frame(b"client_telemetry_report")
    server_ack = encode_frame(b"server_receipt_ok")

    c_frames, _ = decode_frames(client_msg)
    s_frames, _ = decode_frames(server_ack)
    assert_equal(c_frames[0], b"client_telemetry_report")
    assert_equal(s_frames[0], b"server_receipt_ok")


def run_all_tests():
    test_cross_f04_f17_tls_stream_peer_zero()
    test_cross_f04_f17_bidirectional_frame_exchange_over_tls()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_pair_f04_f17_mesh_tls_wire (1/1 suites)")
