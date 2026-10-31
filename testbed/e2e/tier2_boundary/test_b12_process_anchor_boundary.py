# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Tier 2 Boundary & Corner Cases: F12 — Process Anchor & Drop Accounting."""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_raises,
    assert_true,
)
from e2e.common.process_anchor import ProcessAnchor, ANCHOR_SIZE_BYTES


def test_b12_host_pid_boundary_u32_max():
    """B12.1: host_pid at upper uint32 bound (2^32-1) serializes and deserializes."""
    u32_max = (1 << 32) - 1
    anchor = ProcessAnchor.create_synthetic(host_pid=u32_max)
    serialized = anchor.serialize()
    recovered = ProcessAnchor.deserialize(serialized)
    assert_equal(recovered.host_pid, u32_max)


def test_b12_pidfd_birth_nsec_u64_max():
    """B12.2: pidfd_birth_nsec at upper uint64 bound (2^64-1) serializes and deserializes."""
    u64_max = (1 << 64) - 1
    anchor = ProcessAnchor.create_synthetic(birth_nsec=u64_max)
    serialized = anchor.serialize()
    recovered = ProcessAnchor.deserialize(serialized)
    assert_equal(recovered.pidfd_birth_nsec, u64_max)


def test_b12_mnt_ns_id_boundary():
    """B12.3: mnt_ns_id at upper uint64 bound serializes and deserializes."""
    u64_max = (1 << 64) - 1
    anchor = ProcessAnchor.create_synthetic(mnt_ns_id=u64_max)
    serialized = anchor.serialize()
    recovered = ProcessAnchor.deserialize(serialized)
    assert_equal(recovered.mnt_ns_id, u64_max)


def test_b12_truncated_anchor_data_rejected():
    """B12.4: 55 bytes of anchor data raises ValueError (< 56 bytes)."""
    assert_raises(ValueError, ProcessAnchor.deserialize, b"X" * (ANCHOR_SIZE_BYTES - 1))


def test_b12_oversized_anchor_data_rejected():
    """B12.5: 57 bytes of anchor data raises ValueError (> 56 bytes)."""
    assert_raises(ValueError, ProcessAnchor.deserialize, b"X" * (ANCHOR_SIZE_BYTES + 1))


def run_all_tests():
    test_b12_host_pid_boundary_u32_max()
    test_b12_pidfd_birth_nsec_u64_max()
    test_b12_mnt_ns_id_boundary()
    test_b12_truncated_anchor_data_rejected()
    test_b12_oversized_anchor_data_rejected()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_b12_process_anchor_boundary (5/5 tests)")
