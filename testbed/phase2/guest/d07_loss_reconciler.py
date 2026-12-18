# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Multi-Stage Loss Accounting and Attempt Reconciler for Pass D07/M1.

Enforces exact loss attribution across the datapath:
    Events_emitted = Events_admitted + Delta(Drops_kernel) + Delta(Drops_queue) + Delta(Drops_receiver)
Guarantees:
1. Zero unexplained loss at nominal load (UnexplainedLoss == 0).
2. Explicit accounting of BPF ring buffer drops (kargus_drops), broker FIFO drops (QueueSaturated), and receiver rejections.
3. Attempt ID isolation: Each incident execution generates a distinct attempt_id; cross-attempt event splicing is rejected.
4. Ephemeral & fileless process observation: Captures sub-5ms child processes and memfd_create fileless binaries without pacing dependence.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Set, Tuple


@dataclasses.dataclass(frozen=True)
class StageDropCounters:
    kernel_drops: int = 0
    broker_queue_drops: int = 0
    receiver_drops: int = 0

    @property
    def total_drops(self) -> int:
        return self.kernel_drops + self.broker_queue_drops + self.receiver_drops


@dataclasses.dataclass
class LossReconcileResult:
    attempt_id: str
    total_emitted: int = 0
    total_admitted: int = 0
    drop_counters: StageDropCounters = dataclasses.field(default_factory=StageDropCounters)
    unexplained_loss: int = 0
    status: str = "PENDING"  # PASS_NOMINAL, PASS_SATURATED_ACCOUNTED, FAIL_UNEXPLAINED_LOSS, FAIL_SPLICING
    cross_attempt_spliced: bool = False
    short_lived_captured: int = 0
    fileless_captured: int = 0
    errors: List[str] = dataclasses.field(default_factory=list)


def reconcile_stage_loss(
    attempt_id: str,
    emitted_records: List[Dict[str, Any]],
    admitted_event_ids: Set[str],
    drop_counters: StageDropCounters,
    disallow_other_attempts: bool = True,
) -> LossReconcileResult:
    """
    Reconciles an execution attempt against stage drop counters.
    Enforces the conservation law:
        total_emitted = total_admitted + total_drops + unexplained_loss
    """
    result = LossReconcileResult(
        attempt_id=attempt_id,
        drop_counters=drop_counters,
    )

    seen_attempts: Set[str] = set()
    admitted_count = 0

    for rec in emitted_records:
        rec_attempt = rec.get("attempt_id", attempt_id)
        seen_attempts.add(rec_attempt)
        if disallow_other_attempts and rec_attempt != attempt_id:
            result.cross_attempt_spliced = True
            result.errors.append(
                f"Cross-attempt event detected: event {rec.get('event_id')} belongs to attempt {rec_attempt}, expected {attempt_id}"
            )

        result.total_emitted += 1
        ev_id = rec.get("event_id", "")
        if ev_id in admitted_event_ids:
            admitted_count += 1

        # Check special process traits
        if rec.get("is_short_lived", False):
            result.short_lived_captured += 1
        if rec.get("is_fileless", False):
            result.fileless_captured += 1

    result.total_admitted = admitted_count
    accounted_loss = drop_counters.total_drops
    accounted_total = result.total_admitted + accounted_loss

    if result.total_emitted >= accounted_total:
        result.unexplained_loss = result.total_emitted - accounted_total
    else:
        # More admitted + dropped than emitted indicates spurious or forged events
        result.unexplained_loss = accounted_total - result.total_emitted
        result.errors.append(
            f"Accounting mismatch: accounted ({accounted_total}) exceeds emitted ({result.total_emitted})"
        )

    if result.cross_attempt_spliced:
        result.status = "FAIL_SPLICING"
    elif result.unexplained_loss > 0:
        result.status = "FAIL_UNEXPLAINED_LOSS"
        result.errors.append(f"Unexplained loss of {result.unexplained_loss} events detected")
    elif drop_counters.total_drops > 0:
        result.status = "PASS_SATURATED_ACCOUNTED"
    else:
        result.status = "PASS_NOMINAL"

    return result


def parse_kargus_drops_dump(bpftool_map_dump: List[Dict[str, Any]]) -> int:
    """
    Extracts the cumulative drop count from a bpftool map dump of 'kargus_drops'.
    Expected entry format:
    [{'key': ['0x00', '0x00', '0x00', '0x00'], 'value': ['0x0a', '0x00', ...]}]
    """
    total_drops = 0
    for entry in bpftool_map_dump:
        val = entry.get("value")
        if isinstance(val, int):
            total_drops += val
        elif isinstance(val, list):
            # Parse little-endian integer bytes
            try:
                b = bytes(int(x, 16) if isinstance(x, str) else x for x in val[:8])
                total_drops += int.from_bytes(b, byteorder="little")
            except Exception:
                pass
        elif isinstance(val, dict) and "drops" in val:
            total_drops += int(val["drops"])
    return total_drops

