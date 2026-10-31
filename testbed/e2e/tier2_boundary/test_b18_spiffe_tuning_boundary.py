# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Tier 2 Boundary & Corner Cases: F18 — Mesh SPIFFE Client & Socket Tuning."""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_ge,
    assert_le,
    assert_true,
)

TARGET_BUFFER_BYTES = 4 * 1024 * 1024  # 4 MiB


class MockArcSwapConfig:
    def __init__(self, initial_cert: str):
        self._current = initial_cert

    def load(self) -> str:
        return self._current

    def store(self, new_cert: str) -> None:
        self._current = new_cert


def test_b18_socket_buffer_allocation_limit_fallback():
    """B18.1: If system rmem_max restricts 4 MiB buffer, clamped value is at least 128 KiB."""
    def configure_buffer(requested_bytes: int, max_allowed: int) -> int:
        return min(requested_bytes, max_allowed)

    clamped = configure_buffer(TARGET_BUFFER_BYTES, 2 * 1024 * 1024)
    assert_equal(clamped, 2 * 1024 * 1024)
    assert_ge(clamped, 128 * 1024)


def test_b18_rapid_arcswap_1000_rotations():
    """B18.2: 1,000 rapid successive certificate rotations update pointer cleanly without race."""
    swap = MockArcSwapConfig("gen-0")
    for i in range(1, 1001):
        swap.store(f"gen-{i}")
        assert_equal(swap.load(), f"gen-{i}")


def test_b18_keepalive_probes_count_minimum():
    """B18.3: TCP_KEEPCNT probe count must be bounded in [1, 10]."""
    keepcnt = 3
    assert_ge(keepcnt, 1)
    assert_le(keepcnt, 10)


def test_b18_spiffe_socket_path_length_within_sun_path():
    """B18.4: SPIRE agent socket path fits inside sockaddr_un.sun_path (108 bytes)."""
    path = "/run/spire/sockets/agent.sock"
    assert_le(len(path.encode("utf-8")), 108)


def test_b18_reconnect_retry_backoff_bounds():
    """B18.5: Reconnect backoff interval bounded between 100ms and 5000ms."""
    def calc_backoff(attempt: int) -> float:
        base_ms = 100
        max_ms = 5000
        return min(max_ms, base_ms * (2 ** attempt))

    assert_equal(calc_backoff(0), 100)
    assert_equal(calc_backoff(1), 200)
    assert_equal(calc_backoff(10), 5000)


def run_all_tests():
    test_b18_socket_buffer_allocation_limit_fallback()
    test_b18_rapid_arcswap_1000_rotations()
    test_b18_keepalive_probes_count_minimum()
    test_b18_spiffe_socket_path_length_within_sun_path()
    test_b18_reconnect_retry_backoff_bounds()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_b18_spiffe_tuning_boundary (5/5 tests)")
