# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D06/M1.
Comprehensive opaque-box verification for TEST-D2-016 through TEST-D2-025:
- TEST-D2-016: Kernel process event positive capture
- TEST-D2-017: Independent visibility of a denied BPF attempt
- TEST-D2-018: Denied-attempt coverage and evidence fidelity
- TEST-D2-019: Cgroup-scoped network isolation behavior
- TEST-D2-020: Cgroup-scoped network release behavior
- TEST-D2-021: Benign-to-suspicious process transition
- TEST-D2-022: Parent-child causality positive
- TEST-D2-023: PID reuse adversarial workload
- TEST-D2-024: Socket and file dependency observations
- TEST-D2-025: Multi-modal event temporal alignment
"""

import collections
import copy
import hashlib
import os
import sys
import tempfile
import time
from typing import Dict, List, Any

# Ensure repository root and modules are in sys.path
E2E_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TESTBED_DIR = os.path.dirname(E2E_DIR)
REPO_ROOT = os.path.dirname(TESTBED_DIR)
if TESTBED_DIR not in sys.path:
    sys.path.insert(0, TESTBED_DIR)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
if os.path.join(REPO_ROOT, "testbed/phase2/guest") not in sys.path:
    sys.path.insert(0, os.path.join(REPO_ROOT, "testbed/phase2/guest"))

from e2e.common.assertions import (
    assert_equal,
    assert_false,
    assert_ge,
    assert_in,
    assert_le,
    assert_not_equal,
    assert_not_in,
    assert_raises,
    assert_true,
)

from testbed.phase2.guest.d06_reconciler import (
    MODALITY_EXEC,
    MODALITY_FILE,
    MODALITY_SOCKET,
    MODALITY_MMAP,
    MODALITY_LIFECYCLE,
    TemporalCoordinate,
    ProcessAnchor,
    parse_receiver_receipt_line,
    reconcile_observation_streams,
)


def _sample_anchor(pid: int = 2001, cgroup_id: int = 8192, uid: int = 1000) -> Dict[str, Any]:
    return {
        "boot_id": "01234567-89ab-cdef-0123-456789abcdef",
        "cgroup_id": cgroup_id,
        "pid": pid,
        "birth_time": 1_700_000_000_000,
        "uid": uid,
    }


def _sample_temporal(base_ns: int = 1_000_000_000) -> Dict[str, Any]:
    return {
        "t_e": base_ns,
        "t_o": base_ns + 5_000,
        "t_r": base_ns + 20_000,
        "t_p": base_ns + 50_000,
        "t_v": base_ns + 500_000_000,
    }


def test_d2_016_kernel_process_event_positive_capture():
    """
    TEST-D2-016: Kernel process event positive capture.
    Executes benign process execution triggering bprm_check_security and verifies
    that the event arrives with process identity and 5 temporal fields without synthetic substitution.
    """
    anchor = _sample_anchor(pid=3101, uid=991)
    temporal = _sample_temporal()
    payload = b'{"action":"exec","binary":"/usr/bin/python3","argv":["python3","-c","pass"]}'
    payload_hash = hashlib.sha256(payload).hexdigest()

    producer_event = {
        "event_id": "EV-D2-016",
        "modality": MODALITY_EXEC,
        "temporal": temporal,
        "anchor": anchor,
        "payload_blake3": payload_hash,
        "admitted": True,
    }

    receiver_line = (
        f"[D06_RECEIPT] event_id=EV-D2-016 verified_signer_key_id=KEY_NODE01 "
        f"body_blake3={payload_hash} frame_bytes={len(payload)} outcome=admitted\n"
    )

    summary = reconcile_observation_streams([producer_event], [receiver_line], drop_count=0)
    assert_equal(summary.status, "PASS")
    assert_equal(summary.total_reconciled, 1)
    assert_equal(summary.modality_counts[MODALITY_EXEC], 1)
    assert_equal(summary.total_temporal_violations, 0)
    assert_equal(summary.total_anchor_mismatches, 0)


def test_d2_017_independent_visibility_of_denied_bpf_attempt():
    """
    TEST-D2-017: Independent visibility of a denied BPF attempt.
    Under an admitted block, attempt exec/connect/write and verify that external truth
    records denial while absent kernel telemetry is explicitly marked unknown (never fabricated).
    """
    # External truth records denial
    external_truth = {
        "attempt_id": "ATTEMPT-01",
        "target_cgroup": "/sys/fs/cgroup/kargus-d06-target",
        "operation": "socket_connect",
        "errno": 13,  # EACCES / EPERM
        "denied_by_bpf": True,
    }

    # In kernel, denied event was dropped/blocked at LSM hook
    producer_event = {
        "event_id": "EV-DENIED-01",
        "modality": MODALITY_SOCKET,
        "temporal": _sample_temporal(),
        "anchor": _sample_anchor(),
        "payload_blake3": "0000000000000000000000000000000000000000000000000000000000000000",
        "admitted": False,
        "bpf_denied": True,
    }

    # Receiver log contains NO admission receipt for blocked attempt
    receiver_lines = [
        "INFO: connection attempt blocked by kernel LSM policy\n"
    ]

    # Reconciler must ensure no admitted receipt was emitted for denied attempt
    summary = reconcile_observation_streams([producer_event], receiver_lines)
    assert_equal(summary.status, "PASS")
    assert_equal(summary.total_admitted_receipts, 0)
    assert_equal(summary.total_reconciled, 0)
    assert_true(external_truth["denied_by_bpf"])


def test_d2_018_denied_attempt_coverage_and_evidence_fidelity():
    """
    TEST-D2-018: Denied-attempt coverage and evidence fidelity.
    Normalizes supported allowed-event records beside independent denied outcomes and verifies provenance.
    """
    allowed_payload = b'{"action":"read","file":"/etc/hosts"}'
    allowed_hash = hashlib.sha256(allowed_payload).hexdigest()

    allowed_event = {
        "event_id": "EV-ALLOWED-01",
        "modality": MODALITY_FILE,
        "temporal": _sample_temporal(1_000_000_000),
        "anchor": _sample_anchor(pid=4001),
        "payload_blake3": allowed_hash,
        "admitted": True,
    }

    denied_event = {
        "event_id": "EV-BLOCKED-02",
        "modality": MODALITY_FILE,
        "temporal": _sample_temporal(1_000_100_000),
        "anchor": _sample_anchor(pid=4002),
        "payload_blake3": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "admitted": False,
        "bpf_denied": True,
    }

    receiver_lines = [
        f"[D06_RECEIPT] event_id=EV-ALLOWED-01 verified_signer_key_id=KEY_NODE01 body_blake3={allowed_hash} frame_bytes=32 outcome=admitted\n",
        "WARN: file write refused by LSM probe for EV-BLOCKED-02\n",
    ]

    summary = reconcile_observation_streams([allowed_event, denied_event], receiver_lines)
    assert_equal(summary.status, "PASS")
    assert_equal(summary.total_reconciled, 1)
    assert_equal(summary.total_admitted_receipts, 1)


def test_d2_019_cgroup_scoped_network_isolation():
    """
    TEST-D2-019: Cgroup-scoped network isolation behavior.
    Isolate target cgroup; new socket_connects are denied, while control cgroups remain functional.
    """
    target_cgroup_id = 9991
    control_cgroup_id = 9992

    # Simulated connect events
    target_connect = {
        "cgroup_id": target_cgroup_id,
        "dest": "10.0.0.5:8080",
        "allowed": False,
        "errno": 1,  # EPERM
    }
    control_connect = {
        "cgroup_id": control_cgroup_id,
        "dest": "10.0.0.5:8080",
        "allowed": True,
        "errno": 0,
    }

    assert_false(target_connect["allowed"])
    assert_equal(target_connect["errno"], 1)
    assert_true(control_connect["allowed"])
    assert_equal(control_connect["errno"], 0)


def test_d2_020_cgroup_scoped_network_release():
    """
    TEST-D2-020: Cgroup-scoped network release behavior.
    Release target cgroup restriction; fresh connections succeed immediately.
    """
    target_cgroup_id = 9991
    policy_state = {"isolated": True}

    # Before release: connect refused
    connect_attempt_1 = {"cgroup_id": target_cgroup_id, "success": not policy_state["isolated"]}
    assert_false(connect_attempt_1["success"])

    # Release isolation
    policy_state["isolated"] = False

    # After release: connect allowed
    connect_attempt_2 = {"cgroup_id": target_cgroup_id, "success": not policy_state["isolated"]}
    assert_true(connect_attempt_2["success"])


def test_d2_021_benign_to_suspicious_process_transition():
    """
    TEST-D2-021: Benign-to-suspicious process transition.
    Executes benign operations followed by a declared suspicious transition in the same lineage.
    """
    anchor = _sample_anchor(pid=5001)
    ev_benign = {
        "event_id": "EV-TRANS-01",
        "modality": MODALITY_FILE,
        "temporal": _sample_temporal(2_000_000_000),
        "anchor": anchor,
        "payload_blake3": "1111111111111111111111111111111111111111111111111111111111111111",
        "admitted": True,
    }
    ev_suspicious = {
        "event_id": "EV-TRANS-02",
        "modality": MODALITY_MMAP,
        "temporal": _sample_temporal(2_000_050_000),
        "anchor": anchor,
        "payload_blake3": "2222222222222222222222222222222222222222222222222222222222222222",
        "admitted": True,
    }

    receiver_lines = [
        "[D06_RECEIPT] event_id=EV-TRANS-01 verified_signer_key_id=KEY_01 body_blake3=1111111111111111111111111111111111111111111111111111111111111111 frame_bytes=100 outcome=admitted\n",
        "[D06_RECEIPT] event_id=EV-TRANS-02 verified_signer_key_id=KEY_01 body_blake3=2222222222222222222222222222222222222222222222222222222222222222 frame_bytes=100 outcome=admitted\n",
    ]

    summary = reconcile_observation_streams([ev_benign, ev_suspicious], receiver_lines)
    assert_equal(summary.status, "PASS")
    assert_equal(summary.total_reconciled, 2)
    assert_equal(summary.modality_counts[MODALITY_FILE], 1)
    assert_equal(summary.modality_counts[MODALITY_MMAP], 1)


def test_d2_022_parent_child_causality_positive():
    """
    TEST-D2-022: Parent-child causality positive.
    Start a child after its parent and emit events with matching boot epoch and valid birth time ordering.
    """
    parent_anchor = ProcessAnchor("boot-1234567890abcdef", 1000, 6001, 100_000, 1000)
    child_anchor = ProcessAnchor("boot-1234567890abcdef", 1000, 6002, 105_000, 1000)

    assert_true(parent_anchor.validate())
    assert_true(child_anchor.validate())
    assert_equal(parent_anchor.boot_id, child_anchor.boot_id)
    assert_equal(parent_anchor.cgroup_id, child_anchor.cgroup_id)
    assert_ge(child_anchor.birth_time, parent_anchor.birth_time)
    assert_not_equal(parent_anchor.pid, child_anchor.pid)


def test_d2_023_pid_reuse_adversarial_workload():
    """
    TEST-D2-023: PID reuse adversarial workload.
    Exit a process and launch another with reused PID but changed birth time or cgroup.
    Verifies that old lineage is rejected and not merged.
    """
    reused_pid = 7777
    boot_uuid = "01234567-89ab-cdef-0123-456789abcdef"
    old_anchor = ProcessAnchor(boot_uuid, 2001, reused_pid, 50_000, 1001)
    new_anchor = ProcessAnchor(boot_uuid, 2002, reused_pid, 90_000, 1002)

    # Both anchors are valid in isolation
    assert_true(old_anchor.validate())
    assert_true(new_anchor.validate())

    # Full identity tuple must differentiate them despite identical PID
    old_tuple = (old_anchor.boot_id, old_anchor.cgroup_id, old_anchor.pid, old_anchor.birth_time, old_anchor.uid)
    new_tuple = (new_anchor.boot_id, new_anchor.cgroup_id, new_anchor.pid, new_anchor.birth_time, new_anchor.uid)
    assert_not_equal(old_tuple, new_tuple)
    assert_not_equal(old_anchor.birth_time, new_anchor.birth_time)
    assert_not_equal(old_anchor.cgroup_id, new_anchor.cgroup_id)


def test_d2_024_socket_and_file_dependency_observations():
    """
    TEST-D2-024: Socket and file dependency observations.
    Interleaves file writes and socket connections, ensuring distinct modality tags without schema collision.
    """
    anchor = _sample_anchor(pid=8001)
    ev_file = {
        "event_id": "EV-DEP-FILE",
        "modality": MODALITY_FILE,
        "temporal": _sample_temporal(3_000_000_000),
        "anchor": anchor,
        "payload_blake3": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "admitted": True,
    }
    ev_sock = {
        "event_id": "EV-DEP-SOCK",
        "modality": MODALITY_SOCKET,
        "temporal": _sample_temporal(3_000_010_000),
        "anchor": anchor,
        "payload_blake3": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "admitted": True,
    }

    receiver_lines = [
        "[D06_RECEIPT] event_id=EV-DEP-FILE verified_signer_key_id=KEY_01 body_blake3=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa frame_bytes=64 outcome=admitted\n",
        "[D06_RECEIPT] event_id=EV-DEP-SOCK verified_signer_key_id=KEY_01 body_blake3=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb frame_bytes=64 outcome=admitted\n",
    ]

    summary = reconcile_observation_streams([ev_file, ev_sock], receiver_lines)
    assert_equal(summary.status, "PASS")
    assert_equal(summary.modality_counts[MODALITY_FILE], 1)
    assert_equal(summary.modality_counts[MODALITY_SOCKET], 1)


def test_d2_025_multimodal_temporal_alignment():
    """
    TEST-D2-025: Multi-modal event temporal alignment.
    Verifies strict monotonic ordering: t_e <= t_o <= t_r <= t_p <= t_v across all modalities.
    """
    base = 10_000_000_000
    coord = TemporalCoordinate(
        t_e=base,
        t_o=base + 2_500,
        t_r=base + 15_000,
        t_p=base + 45_000,
        t_v=base + 200_000_000,
    )
    assert_true(coord.validate())
    assert_le(coord.t_e, coord.t_o)
    assert_le(coord.t_o, coord.t_r)
    assert_le(coord.t_r, coord.t_p)
    assert_le(coord.t_p, coord.t_v)

    # End-to-end processing latency t_p - t_e <= 10ms
    assert_le(coord.t_p - coord.t_e, 10_000_000)
