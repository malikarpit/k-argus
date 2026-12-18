# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D09/M2.
Comprehensive verification for Pass D09/M2:
- Authenticated cross-kernel origin-clock durable lease (Kernel 1 -> Kernel 2)
- Conservative monotonic receiver deadline derivation and KGMFRC01 checkpointing
- Stale evidence transit expiry refusal with custody-only retention (0 actuation)
- Cross-boot stale retry rejection (FAIL_ORIGIN_BOOT_MISMATCH)
- Monotonic boottime / UTC clock rollback detection (FAIL_CLOCK_ROLLBACK)
- Receiver crash recovery and safe deadline re-anchoring across reboot
- Network partition cut and healed retry with immutable validity expiration
"""

import os
import sys
import tempfile
import shutil
from pathlib import Path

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
    assert_not_equal,
    assert_true,
)

from testbed.phase2.guest.d09_cross_kernel_lease import (
    CrossKernelLeaseManager,
    CrossKernelRelayBus,
    CrossKernelTimingCoord,
    OutboundWorkItem,
    InboundAdmissionResult,
)


def test_d09_m2_authenticated_cross_kernel_lease_admission_and_monotonic_deadline() -> None:
    """Pass D09/M2: Proves authenticated cross-kernel origin lease admission, deadline, and transit expiry refusal."""
    tmp = Path(tempfile.mkdtemp(prefix="kargus-d09m2-e2e-"))
    try:
        sender_boot = b"\x01" * 16
        receiver_boot = b"\x02" * 16

        mgr = CrossKernelLeaseManager(
            sender_node_id="node-01",
            sender_kernel_id="kernel-1",
            sender_boot_id=sender_boot,
            receiver_node_id="node-02",
            receiver_kernel_id="kernel-2",
            receiver_boot_id=receiver_boot,
            work_dir=tmp,
        )
        bus = CrossKernelRelayBus()

        origin_sample_ns = 100_000_000
        origin_utc_ns = 1_700_000_000_000_000_000
        payload = b"CRITICAL_ALERT:EXEC_VIOLATION_CONTAINMENT"

        # 1. Generate outbound work with 100ms validity window and 5ms uncertainty
        work_item = mgr.generate_outbound_work(
            work_id="work-001",
            payload=payload,
            sample_origin_boottime_ns=origin_sample_ns,
            sample_utc_ns=origin_utc_ns,
            validity_window_ns=100_000_000,
            origin_uncertainty_ns=5_000_000,
        )

        # 2. Transmit across relay bus (2ms delay)
        arrival_utc = bus.transmit("kernel-1", "kernel-2", work_item, origin_utc_ns)
        assert_equal(arrival_utc, origin_utc_ns + 2_000_000)

        # 3. Receiver evaluates at arrival
        receiver_boottime = 50_000_000
        res = mgr.admit_inbound_work(
            work_item=work_item,
            receiver_boottime_ns=receiver_boottime,
            receiver_utc_ns=arrival_utc,
            receiver_bound_ns=5_000_000,
        )

        assert_equal(res.status, "PASS_ADMITTED")
        assert_true(res.admitted)
        assert_true(res.actuation_permitted)
        assert_false(res.stale_custody)
        # raw budget = 100ms - 2ms = 98ms; conservative = 98ms - 10ms = 88ms
        assert_equal(res.conservative_budget_ns, 88_000_000)
        assert_equal(res.receiver_deadline_boottime_ns, receiver_boottime + 88_000_000)
        assert_true(res.lease_checkpoint_raw is not None)

        # 4. Stale Transit Delay Refusal: Event arriving past 100ms validity
        stale_work = mgr.generate_outbound_work(
            work_id="work-002",
            payload=b"STALE_ALERT",
            sample_origin_boottime_ns=origin_sample_ns,
            sample_utc_ns=origin_utc_ns,
            validity_window_ns=20_000_000,  # 20ms validity
            origin_uncertainty_ns=5_000_000,
        )
        stale_arrival_utc = origin_utc_ns + 25_000_000  # Arrives after 25ms
        stale_res = mgr.admit_inbound_work(
            work_item=stale_work,
            receiver_boottime_ns=receiver_boottime + 30_000_000,
            receiver_utc_ns=stale_arrival_utc,
            receiver_bound_ns=5_000_000,
        )
        assert_equal(stale_res.status, "FAIL_EXPIRED")
        assert_false(stale_res.admitted)
        assert_false(stale_res.actuation_permitted)
        assert_true(stale_res.stale_custody)

        mgr.cleanup()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_d09_m2_cross_kernel_fault_resilience_boot_mismatch_and_reboot_recovery() -> None:
    """Pass D09/M2: Validates boot session mismatch refusal, rollback detection, and crash recovery."""
    tmp = Path(tempfile.mkdtemp(prefix="kargus-d09m2-fault-"))
    try:
        sender_boot = b"\x01" * 16
        receiver_boot = b"\x02" * 16

        mgr = CrossKernelLeaseManager(
            sender_node_id="node-01",
            sender_kernel_id="kernel-1",
            sender_boot_id=sender_boot,
            receiver_node_id="node-02",
            receiver_kernel_id="kernel-2",
            receiver_boot_id=receiver_boot,
            work_dir=tmp,
        )
        bus = CrossKernelRelayBus()

        origin_utc_ns = 1_700_000_000_000_000_000

        # 1. Boot session mismatch: sender reboots to new session
        old_work = mgr.generate_outbound_work(
            work_id="work-old-boot",
            payload=b"OLD_BOOT_EVENT",
            sample_origin_boottime_ns=100_000_000,
            sample_utc_ns=origin_utc_ns,
            validity_window_ns=100_000_000,
            origin_uncertainty_ns=5_000_000,
        )
        mgr.sender_boot_id = b"\x09" * 16  # Sender reboots

        mismatch_res = mgr.admit_inbound_work(
            work_item=old_work,
            receiver_boottime_ns=50_000_000,
            receiver_utc_ns=origin_utc_ns + 5_000_000,
            receiver_bound_ns=5_000_000,
        )
        assert_equal(mismatch_res.status, "FAIL_ORIGIN_BOOT_MISMATCH")
        assert_false(mismatch_res.actuation_permitted)
        assert_true(mismatch_res.stale_custody)

        # 2. Clock rollback detection on receiver
        mgr.sender_boot_id = sender_boot
        valid_work = mgr.generate_outbound_work(
            work_id="work-fresh-1",
            payload=b"FRESH_EVENT_1",
            sample_origin_boottime_ns=100_000_000,
            sample_utc_ns=origin_utc_ns,
            validity_window_ns=100_000_000,
            origin_uncertainty_ns=5_000_000,
        )
        res1 = mgr.admit_inbound_work(
            work_item=valid_work,
            receiver_boottime_ns=100_000_000,
            receiver_utc_ns=origin_utc_ns + 5_000_000,
            receiver_bound_ns=5_000_000,
        )
        assert_true(res1.admitted)

        # Receiver UTC steps backward
        valid_work2 = mgr.generate_outbound_work(
            work_id="work-fresh-2",
            payload=b"FRESH_EVENT_2",
            sample_origin_boottime_ns=110_000_000,
            sample_utc_ns=origin_utc_ns + 10_000_000,
            validity_window_ns=100_000_000,
            origin_uncertainty_ns=5_000_000,
        )
        rollback_res = mgr.admit_inbound_work(
            work_item=valid_work2,
            receiver_boottime_ns=110_000_000,
            receiver_utc_ns=origin_utc_ns + 1_000_000,  # Stepped back!
            receiver_bound_ns=5_000_000,
        )
        assert_equal(rollback_res.status, "FAIL_CLOCK_ROLLBACK")
        assert_false(rollback_res.admitted)

        # 3. Receiver crash recovery: recovers checkpoint and re-anchors deadline
        new_receiver_boot = b"\x03" * 16
        rec_res = mgr.recover_receiver_after_reboot(
            new_receiver_boot_id=new_receiver_boot,
            evidence_digest=valid_work.evidence_digest,
            current_receiver_boottime_ns=10_000_000,
            current_receiver_utc_ns=origin_utc_ns + 20_000_000,
            current_receiver_bound_ns=5_000_000,
        )
        assert_equal(rec_res.status, "PASS_ADMITTED")
        assert_true(rec_res.admitted)
        assert_equal(rec_res.conservative_budget_ns, 70_000_000)

        # 4. Network partition and retry recovery
        work_partition = mgr.generate_outbound_work(
            work_id="work-part",
            payload=b"PARTITION_MSG",
            sample_origin_boottime_ns=100_000_000,
            sample_utc_ns=origin_utc_ns,
            validity_window_ns=100_000_000,
            origin_uncertainty_ns=5_000_000,
        )
        bus.set_partition("kernel-1", "kernel-2", True)
        assert_true(bus.transmit("kernel-1", "kernel-2", work_partition, origin_utc_ns) is None)

        bus.set_partition("kernel-1", "kernel-2", False)
        retried = mgr.retry_outbound_work("work-part")
        assert_equal(retried.retry_count, 1)
        arrival = bus.transmit("kernel-1", "kernel-2", retried, origin_utc_ns + 10_000_000)
        assert_true(arrival is not None)

        mgr.cleanup()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
