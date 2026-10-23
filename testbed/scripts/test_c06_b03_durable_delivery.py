#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.

"""
test_c06_b03_durable_delivery.py
Phase C06 Batch C06-B03 Independent Verification Oracle:
"Complete durable peer delivery and replay history".

Audits:
1. Spool Separation & Durable Implementation in kargus-mesh:
   - DurableSpool, InboundAssessorOutbox, OutboundPeerOutbox, DurableSpoolMetrics.
   - 28-byte magic header (KGSP), record versioning, BLAKE3 payload checksum,
     and explicit expiry_timestamp_ns support.
2. Binary Daemon Wiring:
   - Inbound peer evidence awaiting local assessor delivery and outbound local
     evidence awaiting peer transmission reside in physically separated spools.
3. Crash Safety & Persist-Before-ACK Invariants:
   - sync_data invoked before ACK confirmation.
   - Crash recovery on open() detects torn writes / trailing partial appends and
     safely truncates to the last valid record boundary.
4. Authority Expiry While Queued Invariant:
   - Partitioned / backpressured records past expiry_timestamp_ns are dropped
     without delivery upon draining.
5. Persistent Replay History & Zero Forged Authority:
   - Receiver replay state survives crash/restart without admitting replayed dots
     or forging fresh authority.
6. End-to-End Integration Test Suite:
   - Executes `cargo test -p kargus-mesh --test test_durable_delivery_c06_b03`.
"""

import os
import sys
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

def run_step(step_name, fn):
    print(f"\n[AUDIT] === Step: {step_name} ===")
    try:
        fn()
        print(f"[PASS] {step_name}")
    except Exception as e:
        import traceback
        traceback.print_exc()
        print(f"[FAIL] {step_name}: {e}")
        sys.exit(1)

def audit_spool_types_and_invariants():
    outbox_rs = REPO_ROOT / "crates" / "kargus-mesh" / "src" / "outbox.rs"
    lib_rs = REPO_ROOT / "crates" / "kargus-mesh" / "src" / "lib.rs"

    assert outbox_rs.exists(), "outbox.rs must exist in kargus-mesh"
    content = outbox_rs.read_text()

    assert "pub struct DurableSpool" in content
    assert "pub type InboundAssessorOutbox" in content
    assert "pub type OutboundPeerOutbox" in content
    assert "pub struct DurableSpoolMetrics" in content
    assert "pub const SPOOL_MAGIC" in content
    assert "b\"KGSP\"" in content
    assert "sync_data" in content, "Must enforce fsync before ACK"
    assert "truncate" in content, "Must truncate torn writes on recovery"
    assert "records_expired_dropped" in content, "Must account for expired queue drops"
    assert "records_corrupted_truncated" in content, "Must account for corrupted truncations"
    assert "records_delivered" in content

    lib_content = lib_rs.read_text()
    assert "DurableSpool" in lib_content
    assert "InboundAssessorOutbox" in lib_content
    assert "OutboundPeerOutbox" in lib_content

def audit_daemon_spool_separation():
    mesh_bin = REPO_ROOT / "crates" / "kargus-mesh" / "src" / "bin" / "kargus-mesh.rs"
    assert mesh_bin.exists(), "kargus-mesh.rs binary source must exist"
    content = mesh_bin.read_text()

    assert "inbound_assessor.spool" in content, "Inbound assessor retry spool must be distinct"
    assert "outbound_peer.spool" in content, "Outbound peer delivery spool must be distinct"
    assert "InboundAssessorOutbox::open" in content
    assert "OutboundPeerOutbox::open" in content

def audit_drain_and_expiry_logic():
    outbox_rs = (REPO_ROOT / "crates" / "kargus-mesh" / "src" / "outbox.rs").read_text()
    assert "drain_to_socket_with_time" in outbox_rs
    assert "current_time_ns > expiry_ns" in outbox_rs
    assert "records_expired_dropped" in outbox_rs

def audit_replay_tracker_persistence():
    equivocation_rs = (REPO_ROOT / "crates" / "kargus-mesh" / "src" / "equivocation.rs").read_text()
    assert "pub fn open_persistent" in equivocation_rs
    assert "PersistentEquivocationStore::open" in equivocation_rs
    assert "mesh-replay.wal" in equivocation_rs
    assert "mesh-replay.lock" in equivocation_rs

def audit_rust_test_suite():
    env = os.environ.copy()
    env["PATH"] = f"{Path.home()}/.cargo/bin:" + env.get("PATH", "")

    cmd = ["cargo", "test", "-p", "kargus-mesh", "--test", "test_durable_delivery_c06_b03"]
    res = subprocess.run(cmd, cwd=REPO_ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if res.returncode != 0:
        print(res.stdout)
        raise RuntimeError("test_durable_delivery_c06_b03 failed")
    
    assert "test test_c06_b03_separate_outbox_vs_retry_spool_isolation ... ok" in res.stdout
    assert "test test_c06_b03_persist_before_ack_and_crash_safety ... ok" in res.stdout
    assert "test test_c06_b03_queue_expiry_dropped_while_queued ... ok" in res.stdout
    assert "test test_c06_b03_crash_restart_idempotent_admission_history ... ok" in res.stdout
    print(res.stdout)

def main():
    print("=====================================================================")
    print("K-ARGUS Phase C06 Batch C06-B03 Verification Oracle: Durable Peer Delivery")
    print("=====================================================================")

    run_step("Durable Spool Types & Structural Invariants", audit_spool_types_and_invariants)
    run_step("Daemon Inbound vs Outbound Spool Physical Separation", audit_daemon_spool_separation)
    run_step("Drain Logic & Authority Expiry While Queued", audit_drain_and_expiry_logic)
    run_step("Replay Tracker WAL & Crash-Consistent Persistence", audit_replay_tracker_persistence)
    run_step("Cargo Test Suite (test_durable_delivery_c06_b03)", audit_rust_test_suite)

    print("\n[SUCCESS] Phase C06 Batch C06-B03 100% Verified.")

if __name__ == "__main__":
    main()
