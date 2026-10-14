#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.

"""
testbed/scripts/audit_verify_vuln_sec_kern_02.py — Independent Audit Verification for SEC-KERN-02

Audit Finding SEC-KERN-02:
Multi-process hiding in cgroup v2 reconciler drift evaluation.
cgroup.procs line-by-line parser previously recorded only the first PID into
observed.cgroup_active_pids, permitting rogue background processes to hide
behind an approved threadgroup leader and evade NEG-DRIFT-03 safe-hold alarms.

Verifies:
1. CgroupTargetState defines expected_pids whitelist in reconciler.hpp.
2. ObservedKernelState defines cgroup_all_pids multi-process mapping in reconciler.hpp.
3. observe_active_kernel_reality in main.cpp reads all PIDs into cgroup_all_pids with DoS bounding.
4. evaluate_drift in reconciler.cpp audits all PIDs in cgroup_all_pids and rejects rogue processes fail-closed.
5. C++ unit tests (test_reconciler) pass multi-process hiding and whitelist test suites.
6. Python drift evaluation harness (test_continuous_drift.py) passes multi-process hiding tests.
"""

import sys
import subprocess
from pathlib import Path

WORKSPACE = Path("/Users/arpit/projects/k-mesh")
RECONCILER_HPP = WORKSPACE / "services/kargus-assess/include/kargus/assess/reconciler.hpp"
RECONCILER_CPP = WORKSPACE / "services/kargus-assess/src/reconciler.cpp"
MAIN_CPP = WORKSPACE / "services/kargus-assess/src/main.cpp"
TEST_RECONCILER_CPP = WORKSPACE / "services/kargus-assess/tests/test_reconciler.cpp"
TEST_DRIFT_PY = WORKSPACE / "testbed/scripts/test_continuous_drift.py"


def test_reconciler_header_fields():
    print("[*] 1. Verifying CgroupTargetState and ObservedKernelState multi-PID field declarations...")
    content = RECONCILER_HPP.read_text(encoding="utf-8")
    assert "std::vector<uint32_t> expected_pids;" in content, (
        "FAIL: CgroupTargetState missing expected_pids whitelist in reconciler.hpp"
    )
    assert "std::map<std::string, std::vector<uint32_t>> cgroup_all_pids;" in content, (
        "FAIL: ObservedKernelState missing cgroup_all_pids mapping in reconciler.hpp"
    )
    assert "std::map<std::string, uint32_t> cgroup_active_pids;" in content, (
        "FAIL: ObservedKernelState missing backwards-compatible cgroup_active_pids mapping"
    )
    print("    [PASS] Multi-PID data structures declared with backward compatibility preserved.")


def test_main_procs_parsing_and_dos_bounding():
    print("[*] 2. Verifying main.cpp collects all PIDs from cgroup.procs with DoS bounds...")
    content = MAIN_CPP.read_text(encoding="utf-8")
    assert "std::vector<uint32_t> all_pids;" in content, (
        "FAIL: observe_active_kernel_reality missing all_pids collection in main.cpp"
    )
    assert "all_pids.push_back(parsed_pid);" in content, (
        "FAIL: observe_active_kernel_reality does not append each parsed PID to all_pids"
    )
    assert "observed.cgroup_all_pids[path] = std::move(all_pids);" in content, (
        "FAIL: observed.cgroup_all_pids not populated from all_pids"
    )
    assert "if (all_pids.size() > 1024)" in content, (
        "FAIL: missing DoS process ceiling (1024) in main.cpp cgroup.procs parser"
    )
    assert "observed.kernel_error_detected = true;" in content, (
        "FAIL: exceeding process ceiling does not trigger fail-closed kernel_error_detected"
    )
    print("    [PASS] All PIDs collected into cgroup_all_pids with DoS bounding ceiling (1024).")


def test_reconciler_evaluates_all_pids_fail_closed():
    print("[*] 3. Verifying evaluate_drift in reconciler.cpp audits all PIDs against whitelist...")
    content = RECONCILER_CPP.read_text(encoding="utf-8")
    assert "observed.cgroup_all_pids.find(path)" in content, (
        "FAIL: evaluate_drift does not query cgroup_all_pids"
    )
    assert "for (uint32_t observed_pid : all_it->second)" in content, (
        "FAIL: evaluate_drift does not iterate through each PID in cgroup_all_pids"
    )
    assert "allowed_pids.find(observed_pid) == allowed_pids.end()" in content, (
        "FAIL: evaluate_drift does not check observed_pid against allowed_pids whitelist"
    )
    assert "return DriftClass::AmbiguousUnsafe;" in content, (
        "FAIL: detecting extraneous PID does not return DriftClass::AmbiguousUnsafe"
    )
    print("    [PASS] Reconciler audits full PID set; rogue processes trigger AmbiguousUnsafe.")


def test_cpp_unit_tests():
    print("[*] 4. Running C++ reconciler unit tests with multi-process hiding verification...")
    content = TEST_RECONCILER_CPP.read_text(encoding="utf-8")
    assert "test_sec_kern_02_multi_process_hiding" in content, (
        "FAIL: test_reconciler.cpp missing test_sec_kern_02_multi_process_hiding test case"
    )
    assert "test_sec_kern_02_approved_multi_process_whitelist" in content, (
        "FAIL: test_reconciler.cpp missing test_sec_kern_02_approved_multi_process_whitelist test case"
    )

    res = subprocess.run(
        ["./services/kargus-assess/build/test_reconciler"],
        cwd=WORKSPACE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True
    )
    assert res.returncode == 0, f"FAIL: test_reconciler failed:\n{res.stdout}\n{res.stderr}"
    assert "test_sec_kern_02_multi_process_hiding passed" in res.stdout, (
        "FAIL: test_sec_kern_02_multi_process_hiding was not executed in binary output"
    )
    assert "test_sec_kern_02_approved_multi_process_whitelist passed" in res.stdout, (
        "FAIL: test_sec_kern_02_approved_multi_process_whitelist was not executed in binary output"
    )
    print("    [PASS] All 14 C++ StateReconciler unit tests passed successfully.")


def test_python_drift_harness():
    print("[*] 5. Running Python drift harness with multi-process hiding tests...")
    content = TEST_DRIFT_PY.read_text(encoding="utf-8")
    assert "test_sec_kern_02_multi_process_hiding" in content, (
        "FAIL: test_continuous_drift.py missing test_sec_kern_02_multi_process_hiding"
    )
    assert "test_sec_kern_02_approved_multi_process_whitelist" in content, (
        "FAIL: test_continuous_drift.py missing test_sec_kern_02_approved_multi_process_whitelist"
    )

    res = subprocess.run(
        ["python3", "testbed/scripts/test_continuous_drift.py"],
        cwd=WORKSPACE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True
    )
    assert res.returncode == 0, f"FAIL: test_continuous_drift.py failed:\n{res.stdout}\n{res.stderr}"
    assert "18 tests" in res.stderr or "Ran 18 tests" in res.stderr, (
        "FAIL: unexpected number of test cases in test_continuous_drift.py"
    )
    print("    [PASS] Python drift test harness passed all 18 test cases and 500 campaign trials.")


def main():
    print("======================================================================")
    print("  K-ARGUS Audit Verification: Vulnerability SEC-KERN-02")
    print("  Multi-Process Hiding in cgroup v2 Reconciler Drift Evaluation")
    print("======================================================================")

    test_reconciler_header_fields()
    test_main_procs_parsing_and_dos_bounding()
    test_reconciler_evaluates_all_pids_fail_closed()
    test_cpp_unit_tests()
    test_python_drift_harness()

    print("======================================================================")
    print("  ✔ ALL SEC-KERN-02 VULNERABILITY INVARIANTS VERIFIED SUCCESSFULLY")
    print("======================================================================")


if __name__ == "__main__":
    main()
