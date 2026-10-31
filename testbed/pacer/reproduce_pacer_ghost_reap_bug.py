#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.

"""
Empirical Bug Reproduction Harness for calibrated_pacer.c
Author: challenger_rem_m4_3

Demonstrates two severe defects in calibrated_pacer.c on Linux:
1. GHOST EXIT CONTAMINATION:
   When posix_spawn fails (e.g. unexecutable file, missing binary), glibc
   creates an internal clone that exits with 127. The concurrent reaper_thread
   calling waitpid(-1) intercepts and reaps this internal clone, recording it
   in g_exits and incrementing g_exited_count despite g_spawned_count being 0.
   This produces invalid states like `spawned: 0, exited: 7, failed: 50`.

2. PREMATURE REAPER TERMINATION & PROCESS ORPHANING:
   Because failed spawns can increment BOTH g_failed_spawn_count and g_exited_count,
   the termination condition (g_exited_count + g_failed_spawn_count < total) double-counts.
   In a mixed workload where earlier tasks succeed and take non-zero time (e.g. sleep)
   while subsequent tasks fail, the loop terminates prematurely, causing calibrated_pacer
   to exit before legitimately spawned child processes finish, abandoning them as orphans.
"""

import json
import os
import platform
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
PACER_BIN = REPO_ROOT / "testbed" / "pacer" / ("calibrated_pacer_linux" if platform.system() == "Linux" else "calibrated_pacer")


def parse_ledger(ledger_path: Path):
    starts = []
    exits = []
    if not ledger_path.exists():
        return starts, exits
    with open(ledger_path, "r", encoding="utf-8") as f:
        for line in f:
            parts = line.strip().split(",")
            if not parts or not parts[0]:
                continue
            if parts[0] == "S":
                # S,index,pid,scheduled_ns,actual_ns,returned_ns,error
                starts.append([int(x) for x in parts[1:]])
            elif parts[0] == "E":
                # E,pid,code,reaped_ns
                exits.append([int(x) for x in parts[1:]])
    return starts, exits


def test_ghost_exit_contamination(tmpdir: Path):
    print("\n" + "=" * 70)
    print("REPRODUCTION 1: Ghost Exit Contamination under Failed Spawns")
    print("=" * 70)

    unexec_file = tmpdir / "unexec.bin"
    unexec_file.write_text("#!/bin/sh\nexit 0\n")
    unexec_file.chmod(0)

    count = 50
    rate = 1000
    ledger = tmpdir / "repro_ghost.csv"
    cmd = [str(PACER_BIN), str(unexec_file), str(rate), str(count), str(ledger)]

    res = subprocess.run(cmd, capture_output=True, text=True)
    payload = json.loads(res.stdout.strip())
    sp = payload["spawned"]
    ex = payload["exited"]
    fa = payload["failed"]

    print(f"Pacer JSON Output: requested={count}, spawned={sp}, exited={ex}, failed={fa}")
    starts, exits = parse_ledger(ledger)
    print(f"Ledger Records: Starts={len(starts)}, Exits={len(exits)}")

    has_ghosts = ex > 0 and sp == 0
    print(f"Defect Present (Ghost Exits Reaped): {has_ghosts}")
    if has_ghosts:
        print(f"  ❌ FLAW DETECTED: {ex} ghost child processes reaped into g_exits despite 0 spawns!")
        for e in exits[:5]:
            print(f"     Ghost Exit Record: PID={e[0]}, Code={e[1]}, ReapedTime={e[2]}")
    return has_ghosts, payload


def test_premature_reaper_termination(tmpdir: Path):
    print("\n" + "=" * 70)
    print("REPRODUCTION 2: Premature Reaper Termination & Child Abandonment")
    print("=" * 70)

    script = tmpdir / "slow_child.sh"
    script.write_text("#!/bin/sh\n/bin/sleep 1.0\nexit 0\n")
    script.chmod(0o755)

    count = 50
    rate = 100
    ledger = tmpdir / "repro_abandon.csv"
    cmd = [str(PACER_BIN), str(script), str(rate), str(count), str(ledger)]

    t0 = time.time()
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    # Allow ~5 tasks to spawn (pacer starts at 200ms, dispatching every 10ms)
    time.sleep(0.25)
    script.unlink()

    stdout, stderr = p.communicate(timeout=5.0)
    elapsed = time.time() - t0
    payload = json.loads(stdout.strip())
    sp = payload["spawned"]
    ex = payload["exited"]
    fa = payload["failed"]

    print(f"Pacer JSON Output: requested={count}, spawned={sp}, exited={ex}, failed={fa}")
    print(f"Elapsed Time: {elapsed:.2f}s")

    starts, exits = parse_ledger(ledger)
    spawned_pids = set(s[1] for s in starts if s[5] == 0)
    reaped_pids = set(e[0] for e in exits)

    unreaped_pids = spawned_pids - reaped_pids
    ghost_pids = reaped_pids - spawned_pids

    print(f"Legitimately Spawned PIDs count: {len(spawned_pids)}")
    print(f"Total Reaped PIDs count: {len(reaped_pids)}")
    print(f"Unreaped Legit Children: {unreaped_pids}")
    print(f"Spurious Ghost PIDs: {ghost_pids}")

    has_abandonment = len(unreaped_pids) > 0
    print(f"Defect Present (Legit Children Abandoned): {has_abandonment}")
    if has_abandonment:
        print(f"  ❌ FLAW DETECTED: {len(unreaped_pids)} legitimately spawned child processes were NOT reaped before pacer exit!")
    return has_abandonment, {
        "spawned": sp,
        "exited": ex,
        "failed": fa,
        "unreaped": list(unreaped_pids),
        "ghosts": list(ghost_pids),
    }


def main():
    if platform.system() != "Linux":
        print("Note: This reproduction harness specifically targets glibc posix_spawn on Linux.")
        print("Executing in Linux Lima VM is required to observe glibc child clone race condition.")

    with tempfile.TemporaryDirectory() as tmpdir_str:
        tmpdir = Path(tmpdir_str)
        g_bug, g_payload = test_ghost_exit_contamination(tmpdir)
        a_bug, a_payload = test_premature_reaper_termination(tmpdir)

        print("\n" + "=" * 70)
        print("EMPIRICAL ADVERSARIAL FINDINGS SUMMARY:")
        print(f"  Defect 1 (Ghost Exit Contamination): {'CONFIRMED' if g_bug else 'NOT REPRODUCED'}")
        print(f"  Defect 2 (Premature Reaper Termination & Abandonment): {'CONFIRMED' if a_bug else 'NOT REPRODUCED'}")
        print("=" * 70)

        return 1 if (g_bug or a_bug) else 0


if __name__ == "__main__":
    sys.exit(main())
