# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Tier 2 Boundary & Corner Cases: F15 — Zone 2 Daemon Recovery Lifecycle."""

from enum import Enum
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_false,
    assert_raises,
    assert_true,
)


class DaemonState(Enum):
    CLOSED = "CLOSED"
    RESTORING = "RESTORING"
    READY = "READY"


class MockAssessorDaemon:
    def __init__(self, allowed_uid: int = 1000):
        self.state = DaemonState.CLOSED
        self.allowed_uid = allowed_uid
        self.socket_active = False

    def start_recovery(self) -> None:
        if self.state != DaemonState.CLOSED:
            raise RuntimeError("Must start recovery from CLOSED state")
        self.state = DaemonState.RESTORING
        self.state = DaemonState.READY
        self.socket_active = True

    def accept_peer(self, peer_uid: int) -> bool:
        if self.state != DaemonState.READY:
            return False
        return peer_uid == self.allowed_uid

    def shutdown(self) -> None:
        self.socket_active = False
        self.state = DaemonState.CLOSED


def test_b15_double_start_recovery_rejected():
    """B15.1: Calling start_recovery while already in READY raises RuntimeError."""
    d = MockAssessorDaemon(allowed_uid=1000)
    d.start_recovery()
    assert_raises(RuntimeError, d.start_recovery)


def test_b15_peer_uid_max_u32():
    """B15.2: Peer UID at upper uint32 bound (2^32-1) checked correctly."""
    u32_max = (1 << 32) - 1
    d = MockAssessorDaemon(allowed_uid=u32_max)
    d.start_recovery()
    assert_true(d.accept_peer(u32_max))
    assert_false(d.accept_peer(1000))


def test_b15_peer_uid_zero_root():
    """B15.3: UID 0 (root) only admitted if explicitly allowed_uid == 0."""
    d_user = MockAssessorDaemon(allowed_uid=1000)
    d_user.start_recovery()
    assert_false(d_user.accept_peer(0), "Root UID 0 must be rejected when unprivileged user UID is expected")

    d_root = MockAssessorDaemon(allowed_uid=0)
    d_root.start_recovery()
    assert_true(d_root.accept_peer(0))


def test_b15_shutdown_transitions_to_closed():
    """B15.4: Shutdown transitions state to CLOSED and deactivates socket accept."""
    d = MockAssessorDaemon(allowed_uid=1000)
    d.start_recovery()
    assert_true(d.accept_peer(1000))
    d.shutdown()
    assert_equal(d.state, DaemonState.CLOSED)
    assert_false(d.accept_peer(1000))


def test_b15_rapid_restart_cycle():
    """B15.5: Cycling CLOSED -> READY -> CLOSED repeatedly operates cleanly."""
    d = MockAssessorDaemon(allowed_uid=1000)
    for _ in range(10):
        d.start_recovery()
        assert_equal(d.state, DaemonState.READY)
        d.shutdown()
        assert_equal(d.state, DaemonState.CLOSED)


def run_all_tests():
    test_b15_double_start_recovery_rejected()
    test_b15_peer_uid_max_u32()
    test_b15_peer_uid_zero_root()
    test_b15_shutdown_transitions_to_closed()
    test_b15_rapid_restart_cycle()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_b15_daemon_lifecycle_boundary (5/5 tests)")
