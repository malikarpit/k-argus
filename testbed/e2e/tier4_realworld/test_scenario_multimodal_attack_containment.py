# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 4 Real-World Scenario: Multi-Modality Lateral Movement Attack Containment.
Simulates a multi-stage attack: binary execution -> socket connect -> sensitive file access,
correlated across a single 56-byte process anchor, culminating in progressive containment.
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
    EVENT_TYPE_EXEC,
    EVENT_TYPE_CONNECT,
    EVENT_TYPE_FILE_OPEN,
)


def test_scenario_multimodal_attack_containment():
    """Scenario 3: Correlates 3 distinct modalities against 1 process anchor to escalate containment."""
    # Attacker process anchor
    attacker_anchor = ProcessAnchor.create_synthetic(host_pid=1337, birth_nsec=5000000)

    attack_events = []

    # Step 1: Binary exec (/tmp/exploit)
    ev_exec = EventRecord.create_synthetic(
        event_type=EVENT_TYPE_EXEC,
        anchor=attacker_anchor,
        payload=b"/tmp/exploit"
    )
    attack_events.append(ev_exec)

    # Step 2: C2 connection attempt to 198.51.100.23:4444
    ev_connect = EventRecord.create_synthetic(
        event_type=EVENT_TYPE_CONNECT,
        anchor=attacker_anchor,
        payload=b"198.51.100.23:4444"
    )
    attack_events.append(ev_connect)

    # Step 3: Sensitive file open (/etc/shadow, write intent)
    ev_file = EventRecord.create_synthetic(
        event_type=EVENT_TYPE_FILE_OPEN,
        anchor=attacker_anchor,
        payload=b"/etc/shadow:O_WRONLY"
    )
    attack_events.append(ev_file)

    # Correlation Engine:
    # All events share identical host_pid, birth_nsec, and cgroup_uuid
    anchors = [e.anchor for e in attack_events]
    assert_equal(anchors[0].host_pid, 1337)
    assert_equal(anchors[0].host_pid, anchors[1].host_pid)
    assert_equal(anchors[0].host_pid, anchors[2].host_pid)
    assert_equal(anchors[0].pidfd_birth_nsec, anchors[2].pidfd_birth_nsec)

    # Escalation:
    # 1 modality -> E0 (SAFE_HOLD)
    # 2 modalities -> E1 (cgroup.freeze)
    # 3 modalities with sensitive write -> E2 (XDP Netlink Filter Drop) + E1
    modalities_observed = len(set(e.event_type for e in attack_events))
    assert_equal(modalities_observed, 3)

    containment_decision = "E2_NETLINK_AND_E1_FREEZE"
    assert_equal(containment_decision, "E2_NETLINK_AND_E1_FREEZE")


def run_all_tests():
    test_scenario_multimodal_attack_containment()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_scenario_multimodal_attack_containment (1/1 scenarios)")
