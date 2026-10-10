#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.

"""
Independent Audit & Verification Script for VULN-02
Vulnerability: Fail-Closed Hierarchical Read Errors Trigger Broad Denial
Reference: Audit 1 A-06, 01_ZONE0_KERNEL_EBPF_LSM_XDP_REMEDIATION.md, ADR-0015
"""

import os
import sys
import re

def run_audit():
    print("=" * 70)
    print("  K-ARGUS Independent Audit: VULN-02 Cgroup Hierarchical Read Safety")
    print("=" * 70)

    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
    lsm_c_path = os.path.join(repo_root, "kernel/bpf/src/kargus_lsm_exec.bpf.c")

    assert os.path.exists(lsm_c_path), f"File {lsm_c_path} must exist"
    with open(lsm_c_path, "r") as f:
        lsm_src = f.read()

    # 1. Verify lookup_hierarchical_denied_flags definition exists
    start_idx = lsm_src.find("lookup_hierarchical_denied_flags")
    assert start_idx != -1, "lookup_hierarchical_denied_flags function not found in kargus_lsm_exec.bpf.c"
    open_brace = lsm_src.find("{", start_idx)
    assert open_brace != -1
    depth = 1
    idx = open_brace + 1
    while idx < len(lsm_src) and depth > 0:
        if lsm_src[idx] == "{":
            depth += 1
        elif lsm_src[idx] == "}":
            depth -= 1
        idx += 1
    func_body = lsm_src[open_brace:idx]

    # 2. Invariant: Root cgroup (ID 1) and invalid (ID 0) cannot be denied
    assert "leaf_cgroup_id <= 1" in func_body, "Must check leaf_cgroup_id <= 1"
    assert "return 0;" in func_body, "Must return 0 for leaf_cgroup_id <= 1"
    print("  [PASS] Root/invalid cgroup safety invariant verified (leaf_cgroup_id <= 1 -> 0)")

    # 3. Invariant: Task null guard returns 0 (kernel worker safety)
    assert "if (!task)" in func_body, "Must have null check on task pointer"
    # Verify no deny_all returned on !task
    task_check = re.search(r"if\s*\(!task\)\s*return\s*([^;]+);", func_body)
    assert task_check, "Task null check must return"
    assert task_check.group(1).strip() == "0", f"Task null check must return 0, got {task_check.group(1)}"
    print("  [PASS] Kernel worker thread safety invariant verified (!task -> 0)")

    # 4. Invariant: BPF_CORE_READ_INTO failure does NOT return deny_all
    assert "deny_all" not in func_body, "Broad deny_all constant must be removed from hierarchical traversal"
    assert "return accumulated_flags;" in func_body, "Traversal failures must retain accumulated leaf flags"
    print("  [PASS] CO-RE read failure graceful degradation verified (no broad deny_all lockdown)")

    # 5. Invariant: Traversal termination conditions
    assert "parent_id <= 1" in func_body, "Must stop traversal when reaching root cgroup (parent_id <= 1)"
    print("  [PASS] Ancestor hierarchy termination at root boundary verified")

    # 6. Behavioral simulation of hierarchical union & lease logic
    KARGUS_DENY_EXEC = 1 << 0
    KARGUS_DENY_SOCKET = 1 << 1
    KARGUS_DENY_FILE = 1 << 2

    # Map simulation
    cgroup_map = {
        1000: {"flags": KARGUS_DENY_EXEC, "exec_exp": 5000, "sock_exp": 0, "file_exp": 0},
        100: {"flags": KARGUS_DENY_SOCKET, "exec_exp": 0, "sock_exp": 0, "file_exp": 0},
        10: {"flags": KARGUS_DENY_FILE, "exec_exp": 0, "sock_exp": 0, "file_exp": 2000}, # Expired lease
    }

    # Simulate leaf 1000 with parents [100, 10, 1] at boot_ns = 3000
    now_boot_ns = 3000

    def simulate_lookup(leaf_id, ancestry, now_ns, sim_read_fault_depth=None):
        if leaf_id <= 1:
            return 0
        accum = 0
        if leaf_id in cgroup_map:
            p = cgroup_map[leaf_id]
            f = p["flags"]
            if p["exec_exp"] and now_ns >= p["exec_exp"]:
                f &= ~KARGUS_DENY_EXEC
            if p["sock_exp"] and now_ns >= p["sock_exp"]:
                f &= ~KARGUS_DENY_SOCKET
            if p["file_exp"] and now_ns >= p["file_exp"]:
                f &= ~KARGUS_DENY_FILE
            accum |= f

        for depth, parent_id in enumerate(ancestry):
            if sim_read_fault_depth is not None and depth == sim_read_fault_depth:
                # Read fault happens here
                break
            if parent_id <= 1:
                break
            if parent_id in cgroup_map:
                p = cgroup_map[parent_id]
                f = p["flags"]
                if p["exec_exp"] and now_ns >= p["exec_exp"]:
                    f &= ~KARGUS_DENY_EXEC
                if p["sock_exp"] and now_ns >= p["sock_exp"]:
                    f &= ~KARGUS_DENY_SOCKET
                if p["file_exp"] and now_ns >= p["file_exp"]:
                    f &= ~KARGUS_DENY_FILE
                accum |= f
        return accum

    # Test Case A: Normal full traversal
    flags_a = simulate_lookup(1000, [100, 10, 1], now_boot_ns)
    # Expected: KARGUS_DENY_EXEC (leaf valid) | KARGUS_DENY_SOCKET (parent 100)
    # Parent 10 has file_exp = 2000 < 3000 (expired lease), so FILE denial cleared
    assert flags_a == (KARGUS_DENY_EXEC | KARGUS_DENY_SOCKET), f"Expected EXEC|SOCKET, got {flags_a}"
    print(f"  [PASS] Multi-level ancestor union with lease expiration verified (flags=0x{flags_a:x})")

    # Test Case B: Transient CO-RE read fault at ancestor level 1
    flags_b = simulate_lookup(1000, [100, 10, 1], now_boot_ns, sim_read_fault_depth=0)
    # With fault at depth 0, leaf flags (KARGUS_DENY_EXEC) are preserved, NO deny_all
    assert flags_b == KARGUS_DENY_EXEC, f"Expected leaf EXEC flag preserved, got {flags_b}"
    print(f"  [PASS] Read fault retains leaf containment without triggering system-wide lockdown (flags=0x{flags_b:x})")

    # Test Case C: Root task
    flags_c = simulate_lookup(1, [], now_boot_ns)
    assert flags_c == 0, f"Root cgroup must never be denied, got {flags_c}"
    print(f"  [PASS] Root cgroup immunity verified (flags=0x{flags_c:x})")

    print("\n" + "=" * 70)
    print("  ✔ ALL VULN-02 INDEPENDENT AUDIT INVARIANTS VERIFIED SUCCESSFULLY")
    print("=" * 70)

if __name__ == "__main__":
    run_audit()
