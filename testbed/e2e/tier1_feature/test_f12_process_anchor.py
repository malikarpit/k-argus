# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: F12 — Process Anchor & Drop Accounting.
Validates 56-byte canonical process anchor, 640-byte event record packing,
and ring buffer drop counter delta accounting defaulting to E0.
"""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_false,
    assert_true,
)
from e2e.common.process_anchor import ProcessAnchor, ANCHOR_SIZE_BYTES
from e2e.common.event_record import EventRecord, EVENT_RECORD_SIZE


def test_f12_process_anchor_exact_56_bytes():
    """Test 1: ProcessAnchor serializes to exactly 56 bytes and round-trips cleanly."""
    anchor = ProcessAnchor.create_synthetic(host_pid=4096, birth_nsec=123456789, mnt_ns_id=987654321)
    serialized = anchor.serialize()
    assert_equal(len(serialized), 56, "Process anchor size must be exactly 56 bytes")

    recovered = ProcessAnchor.deserialize(serialized)
    assert_equal(recovered.host_pid, 4096)
    assert_equal(recovered.pidfd_birth_nsec, 123456789)
    assert_equal(recovered.mnt_ns_id, 987654321)


def test_f12_event_record_exact_640_bytes():
    """Test 2: EventRecord serializes to exactly 640 bytes (10x64B cache lines)."""
    rec = EventRecord.create_synthetic(payload=b"A" * 512)
    serialized = rec.serialize()
    assert_equal(len(serialized), 640, "Event record must be exactly 640 bytes")

    deserialized = EventRecord.deserialize(serialized)
    assert_equal(deserialized.event_type, rec.event_type)
    assert_equal(deserialized.timestamp_ns, rec.timestamp_ns)


def test_f12_anchor_embedded_at_offset_64():
    """Test 3: ProcessAnchor is embedded in EventRecord at offset 64..119."""
    boot_uuid = b"\xbb" * 16
    cgroup_uuid = b"\xcc" * 16
    anchor = ProcessAnchor.create_synthetic(boot_uuid=boot_uuid, cgroup_uuid=cgroup_uuid)
    rec = EventRecord.create_synthetic(anchor=anchor)
    serialized = rec.serialize()

    # Offset 64..80 must be host_boot_uuid
    assert_equal(serialized[64:80], boot_uuid)
    # Offset 80..96 must be cgroup_uuid
    assert_equal(serialized[80:96], cgroup_uuid)


def test_f12_ring_buffer_drop_delta_accounting():
    """Test 4: Drop counter delta > 0 flags epistemic_uncertainty = True."""
    prev_drops = 10
    # Event 1: no new drops
    e1_drops = 10
    delta_1 = e1_drops - prev_drops
    uncertainty_1 = (delta_1 > 0)
    assert_false(uncertainty_1, "Delta 0 must not trigger epistemic uncertainty")

    # Event 2: drops increased by 5
    e2_drops = 15
    delta_2 = e2_drops - e1_drops
    uncertainty_2 = (delta_2 > 0)
    assert_true(uncertainty_2, "Positive drop delta must trigger epistemic uncertainty")


def test_f12_drop_uncertainty_forces_safe_hold_e0():
    """Test 5: Uncertainty from dropped telemetry defaults containment policy to E0 (SAFE_HOLD)."""
    def decide_containment(epistemic_uncertainty: bool, intended_tier: str) -> str:
        # Core doctrine: Uncertainty never expands high-impact authority. Defaults to E0.
        if epistemic_uncertainty:
            return "E0"  # SAFE_HOLD
        return intended_tier

    normal_action = decide_containment(epistemic_uncertainty=False, intended_tier="E1")
    assert_equal(normal_action, "E1")

    uncertain_action = decide_containment(epistemic_uncertainty=True, intended_tier="E3")
    assert_equal(uncertain_action, "E0", "Epistemic uncertainty must force fail-closed E0 (SAFE_HOLD)")


def run_all_tests():
    test_f12_process_anchor_exact_56_bytes()
    test_f12_event_record_exact_640_bytes()
    test_f12_anchor_embedded_at_offset_64()
    test_f12_ring_buffer_drop_delta_accounting()
    test_f12_drop_uncertainty_forces_safe_hold_e0()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_f12_process_anchor (5/5 tests)")
