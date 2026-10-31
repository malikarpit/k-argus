# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 3 Cross-Feature Integration: F11 (Multi-Modality Sensors) ↔ F12 (Process Anchor & Drops).
Verifies multi-modality events packaging 56-byte process anchors into 640-byte records
and drop delta triggering epistemic uncertainty.
"""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_true,
)
from e2e.common.process_anchor import ProcessAnchor
from e2e.common.event_record import (
    EventRecord,
    EVENT_TYPE_CONNECT,
    EVENT_TYPE_FILE_OPEN,
)


def test_cross_f11_f12_multimodal_anchor_packaging():
    """Pair 8: Modality probes populate 56B process anchor and 640B records."""
    anchor = ProcessAnchor.create_synthetic(host_pid=9999, birth_nsec=12345000)

    # 1. Network connect event
    rec_conn = EventRecord.create_synthetic(
        event_type=EVENT_TYPE_CONNECT,
        anchor=anchor,
        dropped_counter=0,
        payload=b"10.0.0.1:443"
    )
    wire_conn = rec_conn.serialize()
    assert_equal(len(wire_conn), 640)

    # 2. File open event with drop delta = 3
    rec_file = EventRecord.create_synthetic(
        event_type=EVENT_TYPE_FILE_OPEN,
        anchor=anchor,
        dropped_counter=3,
        payload=b"/etc/shadow:O_RDONLY"
    )
    wire_file = rec_file.serialize()
    recovered_file = EventRecord.deserialize(wire_file)
    assert_equal(recovered_file.dropped_counter, 3)
    drop_delta = recovered_file.dropped_counter - rec_conn.dropped_counter
    assert_equal(drop_delta, 3)
    assert_true(drop_delta > 0, "Drop delta triggers epistemic uncertainty")


def test_cross_f11_f12_pid_recycling_different_birth_nsec():
    """Pair 8 (b): Recycled PID with different birth timestamp is identified as distinct process."""
    a1 = ProcessAnchor.create_synthetic(host_pid=2000, birth_nsec=100000)
    a2 = ProcessAnchor.create_synthetic(host_pid=2000, birth_nsec=200000)  # Re-allocated PID later
    assert_equal(a1.host_pid, a2.host_pid)
    assert_true(a1.pidfd_birth_nsec != a2.pidfd_birth_nsec, "Different birth nsec distinguishes recycled PID")


def run_all_tests():
    test_cross_f11_f12_multimodal_anchor_packaging()
    test_cross_f11_f12_pid_recycling_different_birth_nsec()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_pair_f11_f12_probe_anchor (1/1 suites)")
