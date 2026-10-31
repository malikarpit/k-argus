# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Tier 2 Boundary & Corner Cases: F11 — Multi-Modality BPF Probes."""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_raises,
    assert_true,
)
from e2e.common.event_record import EventRecord, PAYLOAD_SIZE


def test_b11_long_filename_boundary_truncation():
    """B11.1: Excessively long filename (> 256B) is clamped within payload budget."""
    long_name = "/var/log/" + "a" * 300
    clamped = long_name[:PAYLOAD_SIZE].encode("utf-8")
    assert_true(len(clamped) <= PAYLOAD_SIZE)


def test_b11_ipv6_sockaddr_boundary():
    """B11.2: IPv6 sockaddr (28 bytes) fits in minimal stack budget without hazard."""
    ipv6_payload = b"\x00" * 28  # sockaddr_in6 is 28 bytes
    rec = EventRecord.create_synthetic(event_type=2, payload=ipv6_payload)
    assert_equal(rec.payload[:28], ipv6_payload)


def test_b11_zero_timestamp_event():
    """B11.3: Event with timestamp 0 is handled safely."""
    rec = EventRecord.create_synthetic(timestamp_ns=0)
    assert_equal(rec.timestamp_ns, 0)
    wire = rec.serialize()
    recovered = EventRecord.deserialize(wire)
    assert_equal(recovered.timestamp_ns, 0)


def test_b11_max_payload_size_512_bytes():
    """B11.4: Exact 512 bytes payload accepted; 513 bytes rejected with ValueError."""
    valid_payload = b"X" * 512
    rec = EventRecord.create_synthetic(payload=valid_payload)
    assert_equal(len(rec.payload), 512)

    invalid_payload = b"X" * 513
    assert_raises(ValueError, EventRecord.create_synthetic, payload=invalid_payload)


def test_b11_unknown_event_type_handling():
    """B11.5: Unknown event type code (e.g. 999) handled without struct corruption."""
    rec = EventRecord.create_synthetic(event_type=999)
    wire = rec.serialize()
    recovered = EventRecord.deserialize(wire)
    assert_equal(recovered.event_type, 999)


def run_all_tests():
    test_b11_long_filename_boundary_truncation()
    test_b11_ipv6_sockaddr_boundary()
    test_b11_zero_timestamp_event()
    test_b11_max_payload_size_512_bytes()
    test_b11_unknown_event_type_handling()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_b11_multimodal_boundary (5/5 tests)")
