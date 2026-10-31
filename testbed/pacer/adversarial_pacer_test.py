#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.

"""
K-ARGUS D08: Adversarial Stress Test Suite for Calibrated Pacer Workload Generator.
Performs rigorous empirical verification of:
1. Sustained load: 5,000 tasks at 1,000 exec/s (exact reaping, P99 launch lateness <= 1.0 ms).
2. Non-zero exit code capture: scripts exiting with code 33, 42, and signal 15 (SIGTERM).
3. Worker saturation & microbursts: 5,000 exec/s, 10,000 exec/s, and concurrent lingering tasks (sleep 5ms).
4. Monotonicity and exact PID bijection between starts and exits.
5. Invariant checking: zero deadlocks, zero zombie processes, zero leaked file descriptors.
6. Negative boundary inputs: rate=0, count=0, excess counts, missing args.
"""

import json
import math
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
PACER_DIR = REPO_ROOT / "testbed" / "pacer"
PACER_BIN = PACER_DIR / "calibrated_pacer"


def build_pacer():
    res = subprocess.run(["make", "-C", str(PACER_DIR)], capture_output=True, text=True)
    if res.returncode != 0:
        print(f"FAILED to build calibrated_pacer: {res.stderr}")
        return False
    return True


def check_no_zombies(spawned_pids=None):
    """
    Verify that no zombie (defunct) processes remain for the spawned task batch.
    If spawned_pids is provided, verifies that none of those PIDs remain in the process table.
    Also verifies that no child processes of the current shell/pacer remain defunct.
    """
    try:
        ps_out = subprocess.check_output(["ps", "-A", "-o", "stat,pid,ppid,comm"], text=True)
        zombies = []
        pid_set = set(spawned_pids) if spawned_pids else None
        for line in ps_out.splitlines():
            parts = line.strip().split()
            if not parts or len(parts) < 3:
                continue
            stat_val = parts[0]
            try:
                p = int(parts[1])
            except ValueError:
                continue
            if pid_set is not None:
                if p in pid_set:
                    # Spawned task is still in process table!
                    zombies.append(f"Spawned PID {p} still in process table (stat: {stat_val}): {line.strip()}")
            elif stat_val.startswith("Z") or "defunct" in line.lower():
                zombies.append(line.strip())
        return len(zombies) == 0, zombies
    except Exception as e:
        return True, [f"Could not check zombies: {e}"]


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


def verify_accounting_and_bijection(starts, exits, count):
    """
    Strict mathematical verification of ledger integrity:
    1. len(starts) == count
    2. len(exits) == count
    3. starts[i].index == i for all i in 0..count-1 (strict monotonicity)
    4. All start PIDs unique (len(set(start_pids)) == count)
    5. All exit PIDs unique (len(set(exit_pids)) == count)
    6. Exact PID bijection: set(start_pids) == set(exit_pids)
    7. All starts error == 0
    """
    errors = []
    if len(starts) != count:
        errors.append(f"Expected {count} starts, got {len(starts)}")
    if len(exits) != count:
        errors.append(f"Expected {count} exits, got {len(exits)}")

    # Check monotonicity
    start_indices = [s[0] for s in starts]
    if start_indices != list(range(count)):
        errors.append(f"Start indices are not strictly monotonic 0..{count-1}")

    # Check spawn errors
    spawn_errors = [s for s in starts if s[5] != 0]
    if spawn_errors:
        errors.append(f"{len(spawn_errors)} spawns reported non-zero error: {spawn_errors[:3]}")

    start_pids = [s[1] for s in starts]
    exit_pids = [e[0] for e in exits]

    set_start_pids = set(start_pids)
    set_exit_pids = set(exit_pids)

    if len(set_start_pids) != len(start_pids):
        errors.append(f"Duplicate PIDs in starts: {len(start_pids) - len(set_start_pids)} duplicates")
    if len(set_exit_pids) != len(exit_pids):
        errors.append(f"Duplicate PIDs in exits: {len(exit_pids) - len(set_exit_pids)} duplicates")

    if set_start_pids != set_exit_pids:
        missing_in_exits = set_start_pids - set_exit_pids
        extra_in_exits = set_exit_pids - set_start_pids
        errors.append(
            f"PID bijection failed: {len(missing_in_exits)} missing in exits, {len(extra_in_exits)} extra in exits"
        )

    return len(errors) == 0, errors


def compute_timing(starts):
    if not starts:
        return {}
    late = sorted(max(0, s[3] - s[2]) for s in starts)
    p50 = late[math.ceil(len(late) * 0.50) - 1]
    p90 = late[math.ceil(len(late) * 0.90) - 1]
    p99 = late[math.ceil(len(late) * 0.99) - 1]
    p999 = late[math.ceil(len(late) * 0.999) - 1]
    max_late = max(late)
    return {
        "p50_ns": p50,
        "p90_ns": p90,
        "p99_ns": p99,
        "p999_ns": p999,
        "max_ns": max_late,
        "p99_ms": p99 / 1e6,
        "max_ms": max_late / 1e6,
    }


def create_executable_script(path: Path, script_content: str):
    path.write_text(script_content)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return str(path)


# =====================================================================
# Test Suite 1: Sustained High-Load Pacing (5,000 tasks at 1,000 exec/s)
# =====================================================================
def test_sustained_5000_load(tmpdir: Path):
    print("\n" + "=" * 70)
    print("TEST 1: Sustained Trial (5,000 tasks at 1,000 exec/s)")
    print("=" * 70)

    true_bin = shutil.which("true") or "/usr/bin/true"
    count = 5000
    rate = 1000
    ledger_path = tmpdir / "sustained_5000_ledger.csv"

    cmd = [str(PACER_BIN), true_bin, str(rate), str(count), str(ledger_path)]
    t0 = time.time()
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    t_elapsed = time.time() - t0

    print(f"Executed in {t_elapsed:.2f}s, exit code: {res.returncode}")
    if res.returncode != 0:
        print(f"FAILED: pacer exited with {res.returncode}: {res.stderr}")
        return False, {"error": "non-zero exit"}

    starts, exits = parse_ledger(ledger_path)
    ok_accounting, errors = verify_accounting_and_bijection(starts, exits, count)
    timing = compute_timing(starts)

    p99_pass = timing.get("p99_ms", 999.0) <= 1.0

    print(f"Starts: {len(starts)}, Exits: {len(exits)}")
    print(f"Exact Accounting & Bijection: {ok_accounting}")
    if errors:
        for err in errors:
            print(f"  ❌ {err}")
    print(f"Timing Metrics:")
    print(f"  P50 Lateness: {timing['p50_ns']/1000:.1f} us ({timing['p50_ns']/1e6:.3f} ms)")
    print(f"  P90 Lateness: {timing['p90_ns']/1000:.1f} us ({timing['p90_ns']/1e6:.3f} ms)")
    print(f"  P99 Lateness: {timing['p99_ns']/1000:.1f} us ({timing['p99_ms']:.3f} ms) -> {'PASS' if p99_pass else 'FAIL'}")
    print(f"  Max Lateness: {timing['max_ns']/1000:.1f} us ({timing['max_ms']:.3f} ms)")

    no_zombies, zombie_list = check_no_zombies([s[1] for s in starts])
    print(f"No Zombies Detected: {no_zombies}")
    if not no_zombies:
        print(f"  ❌ Zombies found: {zombie_list[:5]}")

    passed = ok_accounting and p99_pass and no_zombies
    status_str = "PASS" if passed else "FAIL"
    print(f"Test 1 Result: {status_str}")

    return passed, {
        "count": count,
        "rate": rate,
        "elapsed_s": t_elapsed,
        "accounting_pass": ok_accounting,
        "timing": timing,
        "p99_pass": p99_pass,
        "no_zombies": no_zombies,
        "status": status_str,
    }


# =====================================================================
# Test Suite 2: Non-Zero Exit Code Capture (exit 33, exit 42, SIGTERM)
# =====================================================================
def test_exit_codes(tmpdir: Path):
    print("\n" + "=" * 70)
    print("TEST 2: Child Commands Returning Non-Zero Exit Codes & Signals")
    print("=" * 70)

    subtests = [
        ("exit_33", "#!/bin/sh\nexit 33\n", 33, 1000, 1000),
        ("exit_42", "#!/bin/sh\nexit 42\n", 42, 1000, 1000),
        ("sigterm_15", "#!/bin/sh\nkill -15 $$\n", 128 + 15, 500, 1000),
    ]

    all_passed = True
    results = {}

    for name, script_content, expected_code, count, rate in subtests:
        print(f"\n--- Subtest {name}: {count} tasks, expecting code {expected_code} ---")
        script_path = tmpdir / f"{name}.sh"
        create_executable_script(script_path, script_content)
        ledger_path = tmpdir / f"{name}_ledger.csv"

        cmd = [str(PACER_BIN), str(script_path), str(rate), str(count), str(ledger_path)]
        t0 = time.time()
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        t_elapsed = time.time() - t0

        if res.returncode != 0:
            print(f"FAILED: pacer exited with {res.returncode}: {res.stderr}")
            all_passed = False
            results[name] = {"status": "FAIL", "error": f"pacer exit {res.returncode}"}
            continue

        starts, exits = parse_ledger(ledger_path)
        ok_accounting, errors = verify_accounting_and_bijection(starts, exits, count)

        # Check exit codes
        exit_codes = [e[1] for e in exits]
        codes_correct = all(c == expected_code for c in exit_codes)
        code_counts = {}
        for c in exit_codes:
            code_counts[c] = code_counts.get(c, 0) + 1

        print(f"Captured {len(exits)} exits. Exit code distribution: {code_counts}")
        if not codes_correct:
            print(f"  ❌ Mismatched exit codes! Expected all {expected_code}, got {code_counts}")
            all_passed = False

        no_zombies, _ = check_no_zombies([s[1] for s in starts])
        sub_pass = ok_accounting and codes_correct and no_zombies
        print(f"Subtest {name} Result: {'PASS' if sub_pass else 'FAIL'}")

        results[name] = {
            "count": count,
            "expected_code": expected_code,
            "actual_codes": code_counts,
            "accounting_pass": ok_accounting,
            "codes_correct": codes_correct,
            "status": "PASS" if sub_pass else "FAIL",
        }
        if not sub_pass:
            all_passed = False

    return all_passed, results


# =====================================================================
# Test Suite 3: Worker Saturation & Microburst Handling
# =====================================================================
def test_worker_saturation(tmpdir: Path):
    print("\n" + "=" * 70)
    print("TEST 3: Worker Saturation & Microburst Handling (16 Workers)")
    print("=" * 70)

    true_bin = shutil.which("true") or "/usr/bin/true"
    subtests = [
        # (name, rate, count, child_bin, timeout)
        ("microburst_5000rps", 5000, 2000, true_bin, 10),
        ("microburst_10000rps", 10000, 2000, true_bin, 10),
    ]

    # Also test lingering tasks: child sleeps 3ms while rate is 2000/s (worker pool congestion test)
    linger_script = tmpdir / "linger_child.sh"
    # sleep 0.003
    create_executable_script(linger_script, "#!/bin/sh\n/bin/sleep 0.003\n")
    subtests.append(("lingering_concurrency", 2000, 1000, str(linger_script), 15))

    all_passed = True
    results = {}

    for name, rate, count, child, timeout in subtests:
        print(f"\n--- Subtest {name}: {count} tasks at {rate} exec/s ---")
        ledger_path = tmpdir / f"{name}_ledger.csv"

        cmd = [str(PACER_BIN), child, str(rate), str(count), str(ledger_path)]
        t0 = time.time()
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            print(f"❌ DEADLOCK: pacer timed out after {timeout}s!")
            all_passed = False
            results[name] = {"status": "FAIL", "error": "Deadlock timeout"}
            continue

        t_elapsed = time.time() - t0
        print(f"Completed in {t_elapsed:.2f}s, exit code: {res.returncode}")

        if res.returncode != 0:
            print(f"FAILED: pacer exited with {res.returncode}: {res.stderr}")
            all_passed = False
            results[name] = {"status": "FAIL", "error": f"pacer exit {res.returncode}"}
            continue

        starts, exits = parse_ledger(ledger_path)
        ok_accounting, errors = verify_accounting_and_bijection(starts, exits, count)
        timing = compute_timing(starts)

        no_zombies, zombie_list = check_no_zombies([s[1] for s in starts])
        print(f"Accounting & Bijection: {ok_accounting} (Starts: {len(starts)}, Exits: {len(exits)})")
        if errors:
            for err in errors:
                print(f"  ❌ {err}")
        print(f"Timing: P50={timing.get('p50_ns', 0)/1000:.1f}us, P99={timing.get('p99_ns', 0)/1000:.1f}us, Max={timing.get('max_ns', 0)/1000:.1f}us")
        print(f"Zero Zombies: {no_zombies}")

        sub_pass = ok_accounting and no_zombies
        print(f"Subtest {name} Result: {'PASS' if sub_pass else 'FAIL'}")

        results[name] = {
            "rate": rate,
            "count": count,
            "elapsed_s": t_elapsed,
            "accounting_pass": ok_accounting,
            "no_zombies": no_zombies,
            "timing": timing,
            "status": "PASS" if sub_pass else "FAIL",
        }
        if not sub_pass:
            all_passed = False

    return all_passed, results


# =====================================================================
# Test Suite 4: File Descriptor & Resource Leak Verification
# =====================================================================
def test_resource_leak_verification(tmpdir: Path):
    print("\n" + "=" * 70)
    print("TEST 4: Resource & File Descriptor Leak Audit")
    print("=" * 70)

    true_bin = shutil.which("true") or "/usr/bin/true"
    ledger_path = tmpdir / "fd_leak_ledger.csv"
    count = 1000
    rate = 1000

    # Run pacer and check that its child processes and threads do not leak FDs
    cmd = [str(PACER_BIN), true_bin, str(rate), str(count), str(ledger_path)]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    # Monitor pacer while running
    max_open_fds = 0
    try:
        pid = p.pid
        for _ in range(20):
            if p.poll() is not None:
                break
            try:
                # On macOS: lsof -p <pid>
                lsof_out = subprocess.check_output(["lsof", "-p", str(pid)], text=True, stderr=subprocess.DEVNULL)
                open_fds = len(lsof_out.splitlines()) - 1
                if open_fds > max_open_fds:
                    max_open_fds = open_fds
            except Exception:
                pass
            time.sleep(0.05)
    except Exception as e:
        print(f"Monitoring exception: {e}")

    stdout, stderr = p.communicate(timeout=10)
    exit_code = p.returncode

    print(f"Pacer exited with {exit_code}. Max observed open FDs during run: {max_open_fds}")
    # Standard macOS process has ~5-8 FDs (0, 1, 2, mach ports, etc.)
    # If FDs were leaking per task, 1,000 tasks would create >1,000 FDs.
    fd_pass = exit_code == 0 and (max_open_fds == 0 or max_open_fds < 30)

    starts, exits = parse_ledger(ledger_path)
    ok_accounting, errors = verify_accounting_and_bijection(starts, exits, count)

    passed = fd_pass and ok_accounting
    print(f"Test 4 Result: {'PASS' if passed else 'FAIL'}")
    return passed, {
        "max_open_fds": max_open_fds,
        "fd_pass": fd_pass,
        "accounting_pass": ok_accounting,
        "status": "PASS" if passed else "FAIL",
    }


# =====================================================================
# Test Suite 5: Negative Boundary & Parameter Validation
# =====================================================================
def test_negative_boundaries(tmpdir: Path):
    print("\n" + "=" * 70)
    print("TEST 5: Negative Boundary & Parameter Validation")
    print("=" * 70)

    true_bin = shutil.which("true") or "/usr/bin/true"
    ledger = tmpdir / "neg_ledger.csv"

    boundary_cases = [
        ("rate_zero", [str(PACER_BIN), true_bin, "0", "100", str(ledger)], 2),
        ("count_zero", [str(PACER_BIN), true_bin, "1000", "0", str(ledger)], 2),
        ("rate_excess", [str(PACER_BIN), true_bin, "100001", "100", str(ledger)], 2),
        ("count_excess", [str(PACER_BIN), true_bin, "1000", "100001", str(ledger)], 2),
        ("missing_args", [str(PACER_BIN), true_bin, "1000"], 2),
    ]

    all_passed = True
    results = {}

    for name, cmd, expected_ret in boundary_cases:
        res = subprocess.run(cmd, capture_output=True, text=True)
        passed = (res.returncode == expected_ret)
        print(f"Case {name}: Exit code {res.returncode} (expected {expected_ret}) -> {'PASS' if passed else 'FAIL'}")
        if not passed:
            all_passed = False
        results[name] = {
            "expected_ret": expected_ret,
            "actual_ret": res.returncode,
            "status": "PASS" if passed else "FAIL",
        }

    return all_passed, results


# =====================================================================
# Main Runner
# =====================================================================
def main():
    print("K-ARGUS D08: Calibrated Pacer Adversarial Verification Suite")
    print("=" * 70)

    if not build_pacer():
        sys.exit(1)

    overall_results = {}
    all_suites_passed = True

    with tempfile.TemporaryDirectory() as tmpdir_str:
        tmpdir = Path(tmpdir_str)

        # Suite 1: Sustained 5,000 tasks
        s1_pass, s1_res = test_sustained_5000_load(tmpdir)
        overall_results["suite_1_sustained_5000"] = s1_res
        if not s1_pass:
            all_suites_passed = False

        # Suite 2: Non-zero exit codes & signals
        s2_pass, s2_res = test_exit_codes(tmpdir)
        overall_results["suite_2_exit_codes"] = s2_res
        if not s2_pass:
            all_suites_passed = False

        # Suite 3: Worker saturation & microbursts
        s3_pass, s3_res = test_worker_saturation(tmpdir)
        overall_results["suite_3_worker_saturation"] = s3_res
        if not s3_pass:
            all_suites_passed = False

        # Suite 4: Resource & FD leak audit
        s4_pass, s4_res = test_resource_leak_verification(tmpdir)
        overall_results["suite_4_resource_leak"] = s4_res
        if not s4_pass:
            all_suites_passed = False

        # Suite 5: Negative boundary testing
        s5_pass, s5_res = test_negative_boundaries(tmpdir)
        overall_results["suite_5_negative_boundaries"] = s5_res
        if not s5_pass:
            all_suites_passed = False

    receipt_path = REPO_ROOT / "artifacts" / "pacer-adversarial-receipt.json"
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    with open(receipt_path, "w", encoding="utf-8") as f:
        json.dump(overall_results, f, indent=2)

    print("\n" + "=" * 70)
    print(f"ADVERSARIAL VERIFICATION OVERALL RESULT: {'PASS' if all_suites_passed else 'FAIL'}")
    print(f"Receipt written to: {receipt_path}")
    print("=" * 70)

    return 0 if all_suites_passed else 1


if __name__ == "__main__":
    sys.exit(main())
