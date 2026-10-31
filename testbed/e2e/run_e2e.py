#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
K-ARGUS Master End-to-End (E2E) Test Runner.
Executes the comprehensive 4-tier E2E test suite across F01–F20.

Usage:
    python3 testbed/e2e/run_e2e.py                  # Run all tiers
    python3 testbed/e2e/run_e2e.py --tier 1         # Run only Tier 1
    python3 testbed/e2e/run_e2e.py --tier 2         # Run only Tier 2
    python3 testbed/e2e/run_e2e.py --feature F01    # Run F01 tests
    python3 testbed/e2e/run_e2e.py --verbose        # Detailed test logs
"""

import argparse
import glob
import importlib
import json
import os
import sys
import time
from typing import Dict, List, Any

# Ensure testbed directory is on PYTHONPATH
E2E_DIR = os.path.dirname(os.path.abspath(__file__))
TESTBED_DIR = os.path.dirname(E2E_DIR)
REPO_ROOT = os.path.dirname(TESTBED_DIR)
if TESTBED_DIR not in sys.path:
    sys.path.insert(0, TESTBED_DIR)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)


def discover_and_run_module(file_path: str, verbose: bool = False) -> Dict[str, Any]:
    """Runs a single test module, invoking all test_* functions."""
    rel_path = os.path.relpath(file_path, TESTBED_DIR)
    if rel_path.endswith(".py"):
        rel_base = rel_path[:-3]
    else:
        rel_base = rel_path
    module_name = rel_base.replace(os.sep, ".")

    start_time = time.perf_counter()
    passed = 0
    failed = 0
    failures = []

    try:
        if module_name in sys.modules:
            del sys.modules[module_name]
        mod = importlib.import_module(module_name)
    except Exception as e:
        return {
            "file": rel_path,
            "status": "LOAD_ERROR",
            "passed": 0,
            "failed": 1,
            "total": 1,
            "duration_ms": (time.perf_counter() - start_time) * 1000,
            "failures": [f"Failed to import {module_name}: {e}"],
        }

    # Discover test functions
    test_funcs = [
        getattr(mod, name)
        for name in dir(mod)
        if name.startswith("test_") and callable(getattr(mod, name))
    ]

    for func in test_funcs:
        t0 = time.perf_counter()
        try:
            func()
            passed += 1
            if verbose:
                print(f"    [PASS] {func.__name__} ({(time.perf_counter() - t0)*1000:.1f}ms)")
        except Exception as e:
            failed += 1
            err_msg = f"{func.__name__}: {type(e).__name__}: {e}"
            failures.append(err_msg)
            if verbose:
                print(f"    [FAIL] {func.__name__} -> {err_msg}")

    duration_ms = (time.perf_counter() - start_time) * 1000
    status = "PASS" if failed == 0 else "FAIL"

    return {
        "file": rel_path,
        "status": status,
        "passed": passed,
        "failed": failed,
        "total": passed + failed,
        "duration_ms": duration_ms,
        "failures": failures,
    }


def main():
    parser = argparse.ArgumentParser(description="K-ARGUS Master E2E Test Runner")
    parser.add_argument("--tier", choices=["1", "2", "3", "4", "all"], default="all", help="Target test tier")
    parser.add_argument("--feature", type=str, default="", help="Target feature ID (e.g. F01, F02, ...)")
    parser.add_argument("--test", type=str, default="", help="Filter test files by name substring")
    parser.add_argument("--verbose", "-v", action="store_true", help="Print verbose execution output")
    parser.add_argument("--json", action="store_true", default=True, help="Emit JSON results file")
    args = parser.parse_args()

    print("=" * 80)
    print("       K-ARGUS COMPREHENSIVE 4-TIER END-TO-END (E2E) TEST RUNNER       ")
    print("=" * 80)
    print(f"Target Tier:    {args.tier}")
    if args.feature:
        print(f"Target Feature: {args.feature}")
    print(f"Directory:      {E2E_DIR}")
    print("-" * 80)

    # Gather test modules
    tier_dirs = {
        "1": "tier1_feature",
        "2": "tier2_boundary",
        "3": "tier3_cross_feature",
        "4": "tier4_realworld",
    }

    selected_tiers = [args.tier] if args.tier != "all" else ["1", "2", "3", "4"]
    all_files: List[str] = []

    for t in selected_tiers:
        tdir = os.path.join(E2E_DIR, tier_dirs[t])
        files = sorted(glob.glob(os.path.join(tdir, "test_*.py")))
        if args.feature:
            feat_lower = args.feature.lower()
            files = [f for f in files if feat_lower in os.path.basename(f).lower()]
        if args.test:
            files = [f for f in files if args.test.lower() in os.path.basename(f).lower()]
        all_files.extend(files)

    if not all_files:
        print("[WARN] No matching test files found for specified filter.")
        return 0

    suite_results: List[Dict[str, Any]] = []
    total_passed = 0
    total_failed = 0
    t_start = time.perf_counter()

    for f in all_files:
        rel = os.path.relpath(f, REPO_ROOT)
        print(f"  RUNNING: {rel} ...", end=" ", flush=True)
        res = discover_and_run_module(f, verbose=args.verbose)
        suite_results.append(res)
        total_passed += res["passed"]
        total_failed += res["failed"]

        if res["status"] == "PASS":
            print(f"[\033[32mPASS\033[0m] ({res['passed']} tests, {res['duration_ms']:.1f}ms)")
        else:
            print(f"[\033[31mFAIL\033[0m] ({res['failed']} failures, {res['duration_ms']:.1f}ms)")
            for fail_line in res["failures"]:
                print(f"    \033[31m-> {fail_line}\033[0m")

    total_duration_sec = time.perf_counter() - t_start
    total_tests = total_passed + total_failed

    print("-" * 80)
    print("                     E2E TEST EXECUTION SUMMARY                        ")
    print("-" * 80)
    print(f"Total Suites Executed: {len(all_files)}")
    print(f"Total Individual Tests: {total_tests}")
    print(f"Passed:                \033[32m{total_passed}\033[0m")
    print(f"Failed:                \033[31m{total_failed}\033[0m")
    print(f"Duration:              {total_duration_sec:.2f}s")
    print("=" * 80)

    # Save JSON report
    report_data = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "total_suites": len(all_files),
        "total_tests": total_tests,
        "passed": total_passed,
        "failed": total_failed,
        "duration_sec": total_duration_sec,
        "suites": suite_results,
    }
    report_file = os.path.join(E2E_DIR, "e2e_results.json")
    with open(report_file, "w") as rf:
        json.dump(report_data, rf, indent=2)
    print(f"Summary JSON written to: {report_file}")

    if total_failed == 0:
        print("\n\033[32m✔ ALL E2E TESTS PASSED SUCCESSFULLY!\033[0m\n")
        return 0
    else:
        print(f"\n\033[31m✘ {total_failed} E2E TESTS FAILED.\033[0m\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
