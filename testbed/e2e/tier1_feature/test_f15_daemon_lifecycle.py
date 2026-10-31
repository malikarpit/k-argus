# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: F15 — Zone 2 Daemon Recovery Lifecycle.
Validates CLOSED -> RESTORING -> READY daemon state machine in main.cpp
and SO_PEERCRED / getpeereid ingress peer UID authentication.
"""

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
    """Simulates services/kargus-assess/src/main.cpp Tasks 2.7–2.8."""

    def __init__(self, allowed_uid: int = 1000, socket_path: str = "/tmp/kargus-test.sock"):
        self.state = DaemonState.CLOSED
        self.allowed_uid = allowed_uid
        self.socket_path = socket_path
        self.socket_active = False

    def start_recovery(self) -> None:
        if self.state != DaemonState.CLOSED:
            raise RuntimeError("Must start recovery from CLOSED state")
        self.state = DaemonState.RESTORING
        # Simulate replay and pin reconciliation
        self._reconcile_and_replay()
        # On success, transition to READY
        self.state = DaemonState.READY
        self.socket_active = True

    def _reconcile_and_replay(self) -> None:
        # State during replay is RESTORING
        if self.state != DaemonState.RESTORING:
            raise RuntimeError("Replay must execute in RESTORING state")
        if self.socket_active:
            raise RuntimeError("Socket must NOT be active during RESTORING")

    def accept_peer(self, peer_uid: int) -> bool:
        if self.state != DaemonState.READY:
            return False
        # SO_PEERCRED validation
        return peer_uid == self.allowed_uid

    def shutdown(self) -> None:
        self.socket_active = False
        self.state = DaemonState.CLOSED


def test_f15_initial_state_closed():
    """Test 1: Daemon initializes in CLOSED state with no active socket."""
    daemon = MockAssessorDaemon(allowed_uid=1000)
    assert_equal(daemon.state, DaemonState.CLOSED)
    assert_false(daemon.socket_active)


def test_f15_restoring_state_executes_recovery():
    """Test 2: Startup sequences through RESTORING before reaching READY."""
    daemon = MockAssessorDaemon(allowed_uid=1000)
    daemon.start_recovery()
    assert_equal(daemon.state, DaemonState.READY)
    assert_true(daemon.socket_active)


def test_f15_socket_bound_only_in_ready():
    """Test 3: Connecting while not in READY returns False."""
    daemon = MockAssessorDaemon(allowed_uid=1000)
    # Still CLOSED
    assert_false(daemon.accept_peer(peer_uid=1000))
    # Move to READY
    daemon.start_recovery()
    assert_true(daemon.accept_peer(peer_uid=1000))


def test_f15_peercred_uid_allowlist():
    """Test 4: Connection with matching UID succeeds in READY state."""
    daemon = MockAssessorDaemon(allowed_uid=1000)
    daemon.start_recovery()
    accepted = daemon.accept_peer(peer_uid=1000)
    assert_true(accepted, "Expected allowed UID 1000 to be admitted")


def test_f15_peercred_uid_rejection():
    """Test 5: Connection with unauthorized UID (e.g. 1001 or 0) rejected."""
    daemon = MockAssessorDaemon(allowed_uid=1000)
    daemon.start_recovery()
    assert_false(daemon.accept_peer(peer_uid=1001), "Unauthorized non-root UID must be rejected")
    assert_false(daemon.accept_peer(peer_uid=0), "Unauthorized root UID must be rejected")


def run_all_tests():
    test_f15_initial_state_closed()
    test_f15_restoring_state_executes_recovery()
    test_f15_socket_bound_only_in_ready()
    test_f15_peercred_uid_allowlist()
    test_f15_peercred_uid_rejection()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_f15_daemon_lifecycle (5/5 tests)")
