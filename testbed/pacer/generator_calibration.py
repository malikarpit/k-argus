#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.

"""
K-ARGUS D08: Workload Generator Pacing Calibration Runner.
Executes calibrated_pacer with 3,000 tasks at 1,000 exec/s.
Evaluates exact accounting (3,000 starts, 3,000 exits, PID bijection, monotonic index order)
and asserts P99 launch lateness <= 1.0 ms.
"""

import json
import math
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def find_true_bin():
    candidates = [
        shutil.which("true"),
        "/bin/true",
        "/usr/bin/true",
    ]
    for c in candidates:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    raise RuntimeError("Could not find executable 'true' binary")


def run_calibration(rate=1000, count=3000, runs=3):
    pacer_dir = REPO_ROOT / "testbed" / "pacer"
    pacer_bin = pacer_dir / ("calibrated_pacer_linux" if platform.system() == "Linux" else "calibrated_pacer")

    # Build pacer
    print(f"[1/3] Building {pacer_bin}...")
    res = subprocess.run(["make", "-C", str(pacer_dir)], capture_output=True, text=True)
    if res.returncode != 0:
        print("Failed to build calibrated_pacer:")
        print(res.stderr)
        return False

    true_bin = find_true_bin()
    print(f"[2/3] Using child binary: {true_bin}")

    all_passed = True
    receipts = []

    with tempfile.TemporaryDirectory() as tmpdir:
        # Pre-warm child binary in page cache to eliminate cold-launch jitter
        print("[*] Pre-warming page cache with 50 test tasks...")
        subprocess.run(
            [str(pacer_bin), true_bin, "1000", "50", str(Path(tmpdir) / "warmup.csv")],
            capture_output=True,
            text=True,
            cwd=tmpdir,
        )
        time.sleep(0.5)

        for r in range(1, runs + 1):
            run_name = f"G{r:02d}"
            ledger_path = Path(tmpdir) / f"{run_name}-ledger.csv"
            print(f"\n--- Running Trial {r}/{runs} ({run_name}): {count} tasks at {rate} exec/s ---")
            time.sleep(1.0)

            cmd = [str(pacer_bin), true_bin, str(rate), str(count), str(ledger_path)]
            p = subprocess.run(cmd, capture_output=True, text=True, cwd=tmpdir)
            if p.returncode != 0:
                print(f"Error executing pacer (exit {p.returncode}): {p.stderr}")
                all_passed = False
                continue

            # Parse stdout JSON
            try:
                summary = json.loads(p.stdout.strip())
                print(f"Pacer output: {summary}")
            except Exception as e:
                print(f"Failed to parse pacer stdout JSON: {e}")
                summary = {}

            # Parse ledger CSV
            starts = []
            exits = []
            if ledger_path.exists():
                for line in ledger_path.read_text().splitlines():
                    parts = line.strip().split(",")
                    if not parts or not parts[0]:
                        continue
                    if parts[0] == "S":
                        starts.append([int(x) for x in parts[1:]])
                    elif parts[0] == "E":
                        exits.append([int(x) for x in parts[1:]])

            # Evaluate exact accounting
            accounting = (
                len(starts) == count and
                len(exits) == count and
                [x[0] for x in starts] == list(range(count)) and
                len({x[1] for x in starts}) == count and
                all(x[-1] == 0 for x in starts) and
                all(x[1] == 0 for x in exits) and
                {x[1] for x in starts} == {x[0] for x in exits}
            )

            # Evaluate timing (lateness = actual - scheduled)
            late = sorted(max(0, x[3] - x[2]) for x in starts)
            p99 = late[math.ceil(len(late) * 0.99) - 1] if late else None
            p50 = late[math.ceil(len(late) * 0.50) - 1] if late else None
            p90 = late[math.ceil(len(late) * 0.90) - 1] if late else None
            max_late = max(late) if late else None

            timing_pass = bool(late) and p99 <= 1_000_000

            print(f"Results for {run_name}:")
            print(f"  Exact Accounting: {accounting} (Starts: {len(starts)}, Exits: {len(exits)})")
            print(f"  P50 Lateness:     {p50 / 1e3:,.1f} us ({p50 / 1e6:.3f} ms)")
            print(f"  P90 Lateness:     {p90 / 1e3:,.1f} us ({p90 / 1e6:.3f} ms)")
            print(f"  P99 Lateness:     {p99 / 1e3:,.1f} us ({p99 / 1e6:.3f} ms) -> {'PASS' if timing_pass else 'FAIL'}")
            print(f"  Max Lateness:     {max_late / 1e3:,.1f} us ({max_late / 1e6:.3f} ms)")

            trial_pass = accounting and timing_pass
            receipts.append({
                "trial": run_name,
                "requested": count,
                "rate": rate,
                "starts": len(starts),
                "exits": len(exits),
                "exact_accounting": accounting,
                "p50_lateness_ns": p50,
                "p90_lateness_ns": p90,
                "p99_lateness_ns": p99,
                "max_lateness_ns": max_late,
                "p99_lateness_ms": p99 / 1e6 if p99 is not None else None,
                "timing_pass": timing_pass,
                "status": "PASS" if trial_pass else "FAIL",
            })

            if not trial_pass:
                all_passed = False

    receipt_file = REPO_ROOT / "artifacts" / "pacer-calibration-receipt-d08.json"
    receipt_file.parent.mkdir(parents=True, exist_ok=True)
    with open(receipt_file, "w") as f:
        json.dump(receipts, f, indent=2)
    print(f"\n[3/3] Calibration receipt saved to: {receipt_file}")

    if all_passed:
        print("\n✔ ALL PACER CALIBRATION TRIALS PASSED (P99 <= 1.0 ms, 3,000/3,000 exact accounting)")
        return True
    else:
        print("\n❌ PACER CALIBRATION FAILED ACCEPTANCE CRITERIA")
        return False


if __name__ == "__main__":
    success = run_calibration()
    sys.exit(0 if success else 1)
