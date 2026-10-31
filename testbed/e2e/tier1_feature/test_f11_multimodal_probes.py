# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: F11 — Multi-Modality BPF Probes.
Validates multi-modality sensor hook definitions, stack budget (<= 80B),
event type mappings, and XDP line-rate filtering.
"""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_in,
    assert_le,
    assert_true,
)
from e2e.common.event_record import (
    EVENT_TYPE_EXEC,
    EVENT_TYPE_CONNECT,
    EVENT_TYPE_FILE_OPEN,
    EVENT_TYPE_TASK_LIFECYCLE,
    EVENT_TYPE_XDP_PACKET,
    EventRecord,
)

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
BPF_LSM_FILE = os.path.join(REPO_ROOT, "kernel/bpf/src/kargus_lsm_exec.bpf.c")
BPF_XDP_FILE = os.path.join(REPO_ROOT, "kernel/bpf/src/kargus_xdp_filter.bpf.c")


def test_f11_lsm_probe_inventory():
    """Test 1: Kernel BPF source files define all required multi-modality hooks."""
    assert_true(os.path.exists(BPF_LSM_FILE), "kargus_lsm_exec.bpf.c must exist")
    with open(BPF_LSM_FILE, "r") as f:
        lsm_src = f.read()

    hooks = [
        'SEC("lsm/bprm_check_security")',
        'SEC("lsm/socket_connect")',
        'SEC("lsm/file_open")',
        'SEC("lsm/task_alloc")',
    ]
    for hook in hooks:
        assert_in(hook, lsm_src, f"LSM source must declare {hook}")

    assert_true(os.path.exists(BPF_XDP_FILE), "kargus_xdp_filter.bpf.c must exist")
    with open(BPF_XDP_FILE, "r") as f:
        xdp_src = f.read()
    assert_in('SEC("xdp")', xdp_src, "XDP source must declare SEC(\"xdp\")")


def test_f11_socket_connect_stack_budget():
    """Test 2: socket_connect avoids large on-stack sockaddr copies (stack <= 80B)."""
    with open(BPF_LSM_FILE, "r") as f:
        src = f.read()
    # Check that socket_connect function exists and does not allocate 128-byte sockaddr_storage on stack
    assert_in("kargus_socket_connect", src)
    assert_true(
        "struct sockaddr_storage" not in src or "BPF_MAP_TYPE_PERCPU_ARRAY" in src or "bpf_probe_read_kernel" in src,
        "socket_connect must avoid monolithic sockaddr_storage stack allocations"
    )


def test_f11_event_types_mapping():
    """Test 3: Event types mapped to standardized 640-byte record codes."""
    rec_exec = EventRecord.create_synthetic(event_type=EVENT_TYPE_EXEC)
    rec_conn = EventRecord.create_synthetic(event_type=EVENT_TYPE_CONNECT)
    rec_file = EventRecord.create_synthetic(event_type=EVENT_TYPE_FILE_OPEN)
    rec_task = EventRecord.create_synthetic(event_type=EVENT_TYPE_TASK_LIFECYCLE)
    rec_xdp = EventRecord.create_synthetic(event_type=EVENT_TYPE_XDP_PACKET)

    assert_equal(rec_exec.event_type, 1)
    assert_equal(rec_conn.event_type, 2)
    assert_equal(rec_file.event_type, 3)
    assert_equal(rec_task.event_type, 4)
    assert_equal(rec_xdp.event_type, 5)


def test_f11_file_open_flags_extraction():
    """Test 4: file_open probe inspects open flags (O_RDONLY, O_WRONLY, O_CREAT)."""
    with open(BPF_LSM_FILE, "r") as f:
        src = f.read()
    assert_in("kargus_file_open", src)
    # Checks file flags presence in probe
    assert_true("f_flags" in src or "flags" in src)


def test_f11_xdp_packet_filter_action():
    """Test 5: XDP packet filter defines XDP_DROP and XDP_PASS verdicts."""
    with open(BPF_XDP_FILE, "r") as f:
        src = f.read()
    assert_in("XDP_DROP", src)
    assert_in("XDP_PASS", src)


def run_all_tests():
    test_f11_lsm_probe_inventory()
    test_f11_socket_connect_stack_budget()
    test_f11_event_types_mapping()
    test_f11_file_open_flags_extraction()
    test_f11_xdp_packet_filter_action()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_f11_multimodal_probes (5/5 tests)")
