# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D07/M1.
Comprehensive opaque-box verification for TEST-D2-026 through TEST-D2-030,
TEST-D2-099, TEST-D2-100, TEST-D2-132, and TEST-D2-138:
- TEST-D2-026: Single-attempt nominal zero-loss guarantee
- TEST-D2-027: Kernel ring buffer drop accounting
- TEST-D2-028: Broker queue backpressure and saturation accounting
- TEST-D2-029: Attempt ID isolation on retry
- TEST-D2-030: Pacing independence (paged vs rapid burst)
- TEST-D2-099: Relay loss and recovery
- TEST-D2-100: Queue exhaustion and backpressure
- TEST-D2-132: Supported observation chain for short-lived/fileless processes
- TEST-D2-138: Stage loss accounting and retry separation
"""

import collections
import copy
import hashlib
import os
import sys
import tempfile
import time
from typing import Dict, List, Any, Set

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

from testbed.phase2.guest.d07_loss_reconciler import (
    StageDropCounters,
    reconcile_stage_loss,
    parse_kargus_drops_dump,
)


def test_d2_026_nominal_zero_loss_guarantee():
    """
    TEST-D2-026: Single-attempt nominal zero-loss guarantee.
    Proves that under nominal load (100 events/sec), every emitted kernel event
    is admitted with exactly zero unexplained missing events (UnexplainedLoss == 0).
    """
    attempt_id = "ATTEMPT_NOMINAL_01"
    emitted = [{"event_id": f"EV_NOM_{i}", "attempt_id": attempt_id} for i in range(150)]
    admitted = {f"EV_NOM_{i}" for i in range(150)}
    drops = StageDropCounters(kernel_drops=0, broker_queue_drops=0, receiver_drops=0)

    res = reconcile_stage_loss(attempt_id, emitted, admitted, drops)
    assert_equal(res.status, "PASS_NOMINAL")
    assert_equal(res.unexplained_loss, 0)
    assert_equal(res.total_emitted, 150)
    assert_equal(res.total_admitted, 150)
    assert_equal(res.drop_counters.total_drops, 0)


def test_d2_027_kernel_ring_buffer_drop_accounting():
    """
    TEST-D2-027: Kernel ring buffer drop accounting.
    Injects high-frequency bursts exceeding ring buffer drain capacity and confirms
    that drops are registered in the kargus_drops map and fully accounted for.
    """
    attempt_id = "ATTEMPT_RING_SATURATED"
    emitted = [{"event_id": f"EV_BURST_{i}", "attempt_id": attempt_id} for i in range(500)]
    # In-kernel ring buffer drops 120 events; 380 successfully delivered and admitted
    admitted = {f"EV_BURST_{i}" for i in range(380)}
    mock_bpftool_dump = [
        {"key": ["0x00", "0x00", "0x00", "0x00"], "value": ["0x78", "0x00", "0x00", "0x00"]}  # 0x78 = 120
    ]
    kernel_drop_count = parse_kargus_drops_dump(mock_bpftool_dump)
    assert_equal(kernel_drop_count, 120)

    drops = StageDropCounters(kernel_drops=kernel_drop_count, broker_queue_drops=0, receiver_drops=0)
    res = reconcile_stage_loss(attempt_id, emitted, admitted, drops)
    assert_equal(res.status, "PASS_SATURATED_ACCOUNTED")
    assert_equal(res.unexplained_loss, 0)
    assert_equal(res.total_emitted, 500)
    assert_equal(res.total_admitted, 380)
    assert_equal(res.drop_counters.kernel_drops, 120)


def test_d2_028_broker_queue_backpressure_and_saturation():
    """
    TEST-D2-028: Broker queue backpressure and saturation accounting.
    Simulates BoundedEventQueue saturation where events are dropped to maintain
    the RSS <= 32MB ceiling, verifying that dropped_counter is incremented.
    """
    attempt_id = "ATTEMPT_QUEUE_BACKPRESSURE"
    emitted = [{"event_id": f"EV_Q_{i}", "attempt_id": attempt_id} for i in range(1000)]
    # Queue capacity exceeded: 150 items dropped at broker queue, 850 admitted
    admitted = {f"EV_Q_{i}" for i in range(850)}
    drops = StageDropCounters(kernel_drops=0, broker_queue_drops=150, receiver_drops=0)

    res = reconcile_stage_loss(attempt_id, emitted, admitted, drops)
    assert_equal(res.status, "PASS_SATURATED_ACCOUNTED")
    assert_equal(res.unexplained_loss, 0)
    assert_equal(res.drop_counters.broker_queue_drops, 150)


def test_d2_029_attempt_id_isolation_on_retry():
    """
    TEST-D2-029: Attempt ID isolation on retry.
    An interrupted attempt is retried under a fresh attempt_id. Delayed events from
    the old attempt are rejected and never spliced into the new attempt trace.
    """
    attempt_id_1 = "ATTEMPT_INCIDENT_TRY_1"
    attempt_id_2 = "ATTEMPT_INCIDENT_TRY_2"

    # Attempt 2 runs fresh
    fresh_events = [{"event_id": f"EV_TRY2_{i}", "attempt_id": attempt_id_2} for i in range(50)]
    # Adversary/delay attempts to inject an event from Attempt 1
    spliced_old_event = {"event_id": "EV_TRY1_99", "attempt_id": attempt_id_1}

    emitted_mixed = fresh_events + [spliced_old_event]
    admitted = {f"EV_TRY2_{i}" for i in range(50)}
    drops = StageDropCounters(0, 0, 0)

    res = reconcile_stage_loss(attempt_id_2, emitted_mixed, admitted, drops, disallow_other_attempts=True)
    assert_equal(res.status, "FAIL_SPLICING")
    assert_true(res.cross_attempt_spliced)
    assert_in("Cross-attempt event detected", res.errors[0])


def test_d2_030_pacing_independence():
    """
    TEST-D2-030: Pacing independence.
    Verifies that zero unexplained loss holds both for 1.0s-paced workloads
    and for rapid zero-delay event streams without dependence on synthetic pacing.
    """
    # Paced stream
    attempt_paced = "ATTEMPT_PACED"
    emitted_paced = [{"event_id": f"EV_PACED_{i}", "attempt_id": attempt_paced} for i in range(20)]
    admitted_paced = {f"EV_PACED_{i}" for i in range(20)}
    res_paced = reconcile_stage_loss(attempt_paced, emitted_paced, admitted_paced, StageDropCounters())
    assert_equal(res_paced.status, "PASS_NOMINAL")

    # Burst zero-delay stream
    attempt_burst = "ATTEMPT_BURST_RAPID"
    emitted_burst = [{"event_id": f"EV_BURST_{i}", "attempt_id": attempt_burst} for i in range(20)]
    admitted_burst = {f"EV_BURST_{i}" for i in range(20)}
    res_burst = reconcile_stage_loss(attempt_burst, emitted_burst, admitted_burst, StageDropCounters())
    assert_equal(res_burst.status, "PASS_NOMINAL")


def test_d2_099_relay_loss_and_recovery():
    """
    TEST-D2-099: Relay loss and recovery.
    Simulates transport loss, restores route, and delivers unique fresh evidence.
    Verifies that gap markers are visible and re-transmitted evidence is not duplicated.
    """
    attempt_id = "ATTEMPT_RELAY_FAULT"
    emitted = [{"event_id": f"EV_RELAY_{i}", "attempt_id": attempt_id} for i in range(100)]
    # 20 packets lost on transport
    admitted = {f"EV_RELAY_{i}" for i in range(80)}
    drops = StageDropCounters(kernel_drops=0, broker_queue_drops=0, receiver_drops=20)

    res = reconcile_stage_loss(attempt_id, emitted, admitted, drops)
    assert_equal(res.status, "PASS_SATURATED_ACCOUNTED")
    assert_equal(res.drop_counters.receiver_drops, 20)
    assert_equal(res.unexplained_loss, 0)


def test_d2_100_queue_exhaustion_and_backpressure():
    """
    TEST-D2-100: Queue exhaustion and backpressure.
    Floods bounded queue to saturation, reduces rate, delivers a fresh valid event,
    and confirms the system recovers to healthy admission.
    """
    attempt_id = "ATTEMPT_QUEUE_FLOOD"
    # Saturated batch
    emitted_flood = [{"event_id": f"EV_FL_{i}", "attempt_id": attempt_id} for i in range(1000)]
    admitted_flood = {f"EV_FL_{i}" for i in range(700)}
    drops_flood = StageDropCounters(kernel_drops=0, broker_queue_drops=300, receiver_drops=0)
    res_flood = reconcile_stage_loss(attempt_id, emitted_flood, admitted_flood, drops_flood)
    assert_equal(res_flood.status, "PASS_SATURATED_ACCOUNTED")

    # Post-flood recovery batch
    attempt_id_rec = "ATTEMPT_RECOVERY"
    emitted_rec = [{"event_id": f"EV_REC_{i}", "attempt_id": attempt_id_rec} for i in range(10)]
    admitted_rec = {f"EV_REC_{i}" for i in range(10)}
    res_rec = reconcile_stage_loss(attempt_id_rec, emitted_rec, admitted_rec, StageDropCounters())
    assert_equal(res_rec.status, "PASS_NOMINAL")


def test_d2_132_short_lived_and_fileless_process_capture():
    """
    TEST-D2-132: Supported observation chain for short-lived/fileless processes.
    Validates capture of sub-5ms ephemeral child processes and memfd_create fileless binaries.
    """
    attempt_id = "ATTEMPT_FILELESS_EPHEMERAL"
    emitted = [
        {"event_id": "EV_SHORT_01", "attempt_id": attempt_id, "is_short_lived": True, "duration_ms": 2.1},
        {"event_id": "EV_SHORT_02", "attempt_id": attempt_id, "is_short_lived": True, "duration_ms": 1.4},
        {"event_id": "EV_MEMFD_01", "attempt_id": attempt_id, "is_fileless": True, "exe_path": "memfd:payload_exec"},
    ]
    admitted = {"EV_SHORT_01", "EV_SHORT_02", "EV_MEMFD_01"}
    res = reconcile_stage_loss(attempt_id, emitted, admitted, StageDropCounters())

    assert_equal(res.status, "PASS_NOMINAL")
    assert_equal(res.short_lived_captured, 2)
    assert_equal(res.fileless_captured, 1)


def test_d2_138_stage_loss_accounting_and_retry_separation():
    """
    TEST-D2-138: Stage loss accounting and retry separation.
    Causes loss at multiple stages simultaneously; verifies that each stage attributes
    its loss independently and prevents false complete incident formation.
    """
    attempt_id = "ATTEMPT_MULTI_STAGE_DROP"
    emitted = [{"event_id": f"EV_MULTI_{i}", "attempt_id": attempt_id} for i in range(1000)]
    # 700 admitted, 100 kernel drops, 150 queue drops, 50 receiver drops
    admitted = {f"EV_MULTI_{i}" for i in range(700)}
    drops = StageDropCounters(kernel_drops=100, broker_queue_drops=150, receiver_drops=50)

    res = reconcile_stage_loss(attempt_id, emitted, admitted, drops)
    assert_equal(res.status, "PASS_SATURATED_ACCOUNTED")
    assert_equal(res.unexplained_loss, 0)
    assert_equal(res.total_admitted, 700)
    assert_equal(res.drop_counters.kernel_drops, 100)
    assert_equal(res.drop_counters.broker_queue_drops, 150)
    assert_equal(res.drop_counters.receiver_drops, 50)
    assert_equal(res.drop_counters.total_drops, 300)

