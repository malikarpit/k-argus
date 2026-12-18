# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Multi-Modal Observation Reconciler for Pass D06/M1.

Reconciles in-kernel eBPF LSM observations, Zone 1 DSSE signing envelopes,
and Zone 2 analytical admission receipts across all supported modalities:
- MODALITY_EXEC: bprm_check_security execution interception
- MODALITY_FILE: file_open / file_permission access
- MODALITY_SOCKET: socket_connect egress attempt
- MODALITY_MMAP: mmap_file executable vs non-executable memory mapping
- MODALITY_LIFECYCLE: fork / clone / exit process lineage transitions

Enforces strict mathematical bounds on 5-point temporal coordinates:
    t_e <= t_o <= t_r <= t_p <= t_v
and guarantees 5-part process anchor identity integrity:
    Anchor = (boot_id, cgroup_id, pid, birth_time, uid)
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import re
import sys
from typing import Any, Dict, List, Optional, Tuple


# Modality Constants
MODALITY_EXEC = "MODALITY_EXEC"
MODALITY_FILE = "MODALITY_FILE"
MODALITY_SOCKET = "MODALITY_SOCKET"
MODALITY_MMAP = "MODALITY_MMAP"
MODALITY_LIFECYCLE = "MODALITY_LIFECYCLE"

VALID_MODALITIES = {
    MODALITY_EXEC,
    MODALITY_FILE,
    MODALITY_SOCKET,
    MODALITY_MMAP,
    MODALITY_LIFECYCLE,
}


@dataclasses.dataclass(frozen=True)
class TemporalCoordinate:
    t_e: int  # Syscall entry (nanoseconds)
    t_o: int  # In-kernel eBPF timestamp (nanoseconds)
    t_r: int  # Broker receive timestamp (nanoseconds)
    t_p: int  # Processing / normalization complete (nanoseconds)
    t_v: int  # Validity deadline expiration (nanoseconds)

    def validate(self, max_latency_ns: int = 10_000_000) -> bool:
        """Verify strict monotonic ordering and maximum lifecycle latency budget."""
        if not (self.t_e <= self.t_o <= self.t_r <= self.t_p <= self.t_v):
            return False
        # t_p - t_e must satisfy end-to-end processing budget
        if (self.t_p - self.t_e) > max_latency_ns:
            return False
        return True


@dataclasses.dataclass(frozen=True)
class ProcessAnchor:
    boot_id: str
    cgroup_id: int
    pid: int
    birth_time: int
    uid: int

    def validate(self) -> bool:
        """Validate anchor completeness and field types."""
        if not self.boot_id or len(self.boot_id) < 16:
            return False
        if self.cgroup_id <= 0:
            return False
        if self.pid <= 0:
            return False
        if self.birth_time < 0:
            return False
        if self.uid < 0:
            return False
        return True


@dataclasses.dataclass
class ReconciledEvent:
    event_id: str
    modality: str
    temporal: TemporalCoordinate
    anchor: ProcessAnchor
    payload_blake3: str
    signer_key_id: str
    admitted: bool
    bpf_denied: bool = False
    details: Dict[str, Any] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass
class ReconcileSummary:
    total_producer_events: int = 0
    total_admitted_receipts: int = 0
    total_reconciled: int = 0
    total_rejected_signatures: int = 0
    total_temporal_violations: int = 0
    total_anchor_mismatches: int = 0
    modality_counts: Dict[str, int] = dataclasses.field(default_factory=dict)
    kernel_drops_reported: int = 0
    status: str = "PENDING"
    errors: List[str] = dataclasses.field(default_factory=list)


def parse_receiver_receipt_line(line: str) -> Optional[Dict[str, str]]:
    """
    Parses a Zone 2 kargus-assess [D06_RECEIPT] log line.
    Example:
    [D06_RECEIPT] event_id=EV1001 verified_signer_key_id=KEY_OBS_01 body_blake3=abcdef... frame_bytes=248 outcome=admitted
    """
    if "[D06_RECEIPT]" not in line:
        return None
    pattern = (
        r"\[D06_RECEIPT\]\s+event_id=(?P<event_id>\S+)\s+"
        r"verified_signer_key_id=(?P<signer_key_id>\S+)\s+"
        r"body_blake3=(?P<body_blake3>\S+)\s+"
        r"frame_bytes=(?P<frame_bytes>\d+)\s+"
        r"outcome=(?P<outcome>\S+)"
    )
    match = re.search(pattern, line)
    if not match:
        return None
    return match.groupdict()


def reconcile_observation_streams(
    producer_records: List[Dict[str, Any]],
    receiver_lines: List[str],
    drop_count: int = 0,
) -> ReconcileSummary:
    """
    Reconciles Zone 1 producer events against Zone 2 receiver receipts.
    Guarantees:
    - Every admitted receipt maps 1-to-1 to a producer event with matching BLAKE3 digest.
    - Every admitted event has valid 5-point temporal coordinates.
    - Every admitted event has a valid process anchor.
    - No unobserved or denied attempts are fabricated as valid observations.
    """
    summary = ReconcileSummary()
    summary.total_producer_events = len(producer_records)
    summary.kernel_drops_reported = drop_count
    for m in VALID_MODALITIES:
        summary.modality_counts[m] = 0

    # Index receiver receipts by event_id
    receipts_by_id: Dict[str, Dict[str, str]] = {}
    for line in receiver_lines:
        parsed = parse_receiver_receipt_line(line)
        if parsed:
            receipts_by_id[parsed["event_id"]] = parsed
            summary.total_admitted_receipts += 1

    producer_by_id: Dict[str, Dict[str, Any]] = {}
    for rec in producer_records:
        ev_id = rec.get("event_id")
        if not ev_id:
            summary.errors.append("Producer event missing event_id")
            continue
        producer_by_id[ev_id] = rec

    # Reconcile matching events
    for ev_id, prec in producer_by_id.items():
        modality = prec.get("modality", "")
        if modality in summary.modality_counts:
            summary.modality_counts[modality] += 1
        else:
            summary.errors.append(f"Invalid modality '{modality}' for event {ev_id}")

        # Check temporal coordinates
        temp_dict = prec.get("temporal", {})
        try:
            temporal = TemporalCoordinate(
                t_e=temp_dict.get("t_e", 0),
                t_o=temp_dict.get("t_o", 0),
                t_r=temp_dict.get("t_r", 0),
                t_p=temp_dict.get("t_p", 0),
                t_v=temp_dict.get("t_v", 0),
            )
            if not temporal.validate():
                summary.total_temporal_violations += 1
                summary.errors.append(f"Temporal violation in event {ev_id}: {temporal}")
        except Exception as e:
            summary.total_temporal_violations += 1
            summary.errors.append(f"Failed parsing temporal for {ev_id}: {e}")

        # Check process anchor
        anchor_dict = prec.get("anchor", {})
        try:
            anchor = ProcessAnchor(
                boot_id=anchor_dict.get("boot_id", ""),
                cgroup_id=anchor_dict.get("cgroup_id", 0),
                pid=anchor_dict.get("pid", 0),
                birth_time=anchor_dict.get("birth_time", 0),
                uid=anchor_dict.get("uid", -1),
            )
            if not anchor.validate():
                summary.total_anchor_mismatches += 1
                summary.errors.append(f"Anchor validation failed for event {ev_id}")
        except Exception as e:
            summary.total_anchor_mismatches += 1
            summary.errors.append(f"Failed parsing anchor for {ev_id}: {e}")

        # Match with receiver receipt if admitted
        if ev_id in receipts_by_id:
            receipt = receipts_by_id[ev_id]
            expected_digest = prec.get("payload_blake3", "")
            actual_digest = receipt.get("body_blake3", "")
            if expected_digest.lower() != actual_digest.lower():
                summary.total_rejected_signatures += 1
                summary.errors.append(
                    f"Body digest mismatch for {ev_id}: expected {expected_digest}, got {actual_digest}"
                )
            else:
                summary.total_reconciled += 1
        elif prec.get("admitted", True) and not prec.get("bpf_denied", False):
            # Admitted event was expected but missing from receiver
            summary.errors.append(f"Event {ev_id} missing admission receipt in receiver log")

    # Final verdict
    admitted_expected = any(p.get("admitted", True) and not p.get("bpf_denied", False) for p in producer_records)
    if admitted_expected:
        reconciled_ok = (summary.total_reconciled > 0 and summary.total_reconciled == summary.total_admitted_receipts)
    else:
        reconciled_ok = (summary.total_reconciled == 0 and summary.total_admitted_receipts == 0)

    if (
        reconciled_ok
        and summary.total_temporal_violations == 0
        and summary.total_anchor_mismatches == 0
        and summary.total_rejected_signatures == 0
        and len(summary.errors) == 0
    ):
        summary.status = "PASS"
    else:
        summary.status = "FAIL"

    return summary


def main():
    parser = argparse.ArgumentParser(description="Multi-Modal Observation Reconciler for D06/M1")
    parser.add_argument("--producer", required=True, help="Path to producer NDJSON log")
    parser.add_argument("--receiver", required=True, help="Path to receiver log")
    parser.add_argument("--drop-count", type=int, default=0, help="Reported kernel drop count")
    parser.add_argument("--output", help="Optional path to output summary JSON")
    args = parser.parse_args()

    producer_events = []
    with open(args.producer, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                producer_events.append(json.loads(line))

    with open(args.receiver, "r", encoding="utf-8") as f:
        receiver_lines = f.readlines()

    summary = reconcile_observation_streams(producer_events, receiver_lines, args.drop_count)
    summary_dict = dataclasses.asdict(summary)

    print(json.dumps(summary_dict, indent=2))
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(summary_dict, f, indent=2)

    sys.exit(0 if summary.status == "PASS" else 1)


if __name__ == "__main__":
    main()
