# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D11/M2.
Comprehensive verification for Pass D11/M2:
- Two-node custody, partition, and recovery cut points (Node N01 -> Node N02)
- Exact metric reconciliation (enqueued == delivered + pending + expired_dropped)
- Lost ACK recovery and duplicate idempotence (zero multi-actuation)
- Recipient fairness: offline recipient does not block healthy sibling
- 60-second retention expiration and atomic spool compaction
- Spool quota exhaustion fail-closed refusal without state corruption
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

from testbed.phase2.guest.d11_durable_queue_accounting import (
    DurableQueueManager,
    SpoolRecord,
    CompactionSummary,
    SpoolError,
)


def test_d11_m2_two_node_custody_partition_and_fault_accounting() -> None:
    """Pass D11/M2: Proves durable queue partition survival, lost ACK retry, and exact metric reconciliation."""
    tmp = Path(tempfile.mkdtemp(prefix="kargus-d11m2-e2e-"))
    try:
        mgr = DurableQueueManager(node_id="node-01", spool_dir=tmp)
        t0 = 1_700_000_000_000_000_000

        # 1. Enqueue message under network partition (Cut 1)
        rec1 = mgr.enqueue("node-02", b"PARTITIONED_EVENT_01", enqueued_utc_ns=t0)
        d, _ = mgr.deliver_to_peer("node-02", current_time_ns=t0 + 2_000_000, simulate_peer_offline=True)
        assert_equal(d, 0)
        assert_equal(mgr.metrics.records_pending, 1)

        # 2. Heal partition and deliver
        d2, _ = mgr.deliver_to_peer("node-02", current_time_ns=t0 + 5_000_000)
        assert_equal(d2, 1)
        assert_equal(mgr.metrics.records_pending, 0)
        assert_equal(mgr.metrics.records_delivered, 1)

        # 3. Lost ACK recovery and duplicate idempotence (Cut 4)
        rec2 = mgr.enqueue("node-02", b"LOST_ACK_EVENT_02", enqueued_utc_ns=t0 + 6_000_000)
        # First attempt: delivered to custody, ACK lost
        mgr.deliver_to_peer("node-02", current_time_ns=t0 + 7_000_000, simulate_lost_ack=True)
        assert_equal(rec2.retry_count, 1)
        assert_equal(rec2.state, "PENDING")

        # Second attempt: sender retries, receiver detects duplicate in custody, acks cleanly
        d3, _ = mgr.deliver_to_peer("node-02", current_time_ns=t0 + 8_000_000)
        assert_equal(d3, 1)
        assert_equal(mgr.metrics.records_duplicate_ignored, 1)
        assert_equal(rec2.state, "DELIVERED")

        # 4. Expiration and atomic compaction (Cut 7)
        mgr.enqueue("node-02", b"EXPIRED_EVENT_03", enqueued_utc_ns=t0 + 9_000_000, validity_window_ns=1_000_000_000)
        # Advance time by 5s -> record expires
        t_exp = t0 + 15_000_000_000
        _, exp_count = mgr.deliver_to_peer("node-02", current_time_ns=t_exp)
        assert_equal(exp_count, 1)
        assert_equal(mgr.metrics.records_expired_dropped, 1)

        # Compact spool
        summary = mgr.compact_spool("node-02", current_time_ns=t_exp)
        assert_ge(summary.initial_bytes, summary.compacted_bytes)
        assert_equal(summary.expired_dropped_records, 1)

        # 5. Strict Metric Reconciliation Invariant
        assert_true(mgr.metrics.verify_reconciliation())

        mgr.cleanup()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_d11_m2_recipient_fairness_and_quota_exhaustion_refusal() -> None:
    """Pass D11/M2: Validates per-recipient fairness and spool quota exhaustion fail-closed behavior."""
    tmp = Path(tempfile.mkdtemp(prefix="kargus-d11m2-fair-"))
    try:
        # Initialize with 300 byte small spool quota
        mgr = DurableQueueManager(node_id="node-01", spool_dir=tmp, max_spool_bytes=350)
        t0 = 1_700_000_000_000_000_000

        # 1. Per-Recipient Fairness: Offline node-03 does not block node-02
        mgr.enqueue("node-03", b"BLOCKED_PEER_MSG", enqueued_utc_ns=t0)
        mgr.enqueue("node-02", b"HEALTHY_PEER_MSG", enqueued_utc_ns=t0)

        # Attempt deliver to node-03 (offline)
        d_offline, _ = mgr.deliver_to_peer("node-03", current_time_ns=t0 + 1_000_000, simulate_peer_offline=True)
        assert_equal(d_offline, 0)

        # Attempt deliver to node-02 (online, healthy)
        d_online, _ = mgr.deliver_to_peer("node-02", current_time_ns=t0 + 1_000_000)
        assert_equal(d_online, 1)
        assert_equal(mgr.metrics.records_delivered, 1)
        assert_equal(mgr.metrics.records_pending, 1)

        # 2. Quota exhaustion refusal (Cut 6)
        quota_refused = False
        try:
            mgr.enqueue("node-02", b"OVERSIZED_PAYLOAD_EXCEEDING_QUOTA" * 10, enqueued_utc_ns=t0)
        except SpoolError as e:
            quota_refused = True
            assert_equal(e.code, "ERR_SPOOL_FULL")

        assert_true(quota_refused)
        assert_true(mgr.metrics.verify_reconciliation())

        mgr.cleanup()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
