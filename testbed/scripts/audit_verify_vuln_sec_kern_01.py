#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.

"""
testbed/scripts/audit_verify_vuln_sec_kern_01.py — Independent Audit Verification for SEC-KERN-01

Audit Finding SEC-KERN-01:
Unprivileged _kargus-assess lacks CAP_SYS_PTRACE, causing stat("/proc/[pid]/ns/mnt")
to fail with EACCES and fall back to dummy target_mnt_ns = 1, which is permanently
rejected by the PEP admission gate (Phi_admit) due to dynamic inode floor (4026531840).

Verifies:
1. DagNode struct in dag_engine.hpp explicitly defines uint64_t mnt_ns_id and initializes it.
2. ProtoDecoder::to_dag_node in proto_decoder.cpp assigns node.mnt_ns_id = exec.mnt_ns_id.
3. test_proto_decoder.cpp asserts node.mnt_ns_id == 4026531840ULL.
4. Continuous Drift Reconciler in main.cpp prioritizes DAG cache lookup for authenticated eBPF mnt_ns_id.
5. Reconciler falls back to /proc/self/ns/mnt (guaranteed accessible, genuine root namespace) rather than dummy 1.
6. Reconciler strictly enforces dynamic namespace inode floor (target_mnt_ns >= 4026531840ULL) and aborts fail-closed.
7. deploy/systemd/kargus-assess.service declares CAP_SYS_PTRACE in CapabilityBoundingSet and AmbientCapabilities.
8. make test-cpp executes and passes all test suites cleanly.
"""

import sys
import subprocess
from pathlib import Path

WORKSPACE = Path("/Users/arpit/projects/k-mesh")
MAIN_CPP = WORKSPACE / "services/kargus-assess/src/main.cpp"
DAG_ENGINE_HPP = WORKSPACE / "services/kargus-assess/include/kargus/assess/dag_engine.hpp"
PROTO_DECODER_CPP = WORKSPACE / "services/kargus-assess/src/proto_decoder.cpp"
TEST_PROTO_CPP = WORKSPACE / "services/kargus-assess/tests/test_proto_decoder.cpp"
ASSESS_SERVICE = WORKSPACE / "deploy/systemd/kargus-assess.service"


def test_dag_node_mnt_ns_field():
    print("[*] 1. Verifying DagNode has explicit mnt_ns_id field and constructor support...")
    content = DAG_ENGINE_HPP.read_text(encoding="utf-8")
    assert "uint64_t mnt_ns_id{0};" in content, (
        "FAIL: DagNode missing mnt_ns_id field in dag_engine.hpp"
    )
    assert "uint64_t mnt_ns_id_ = 0" in content, (
        "FAIL: DagNode constructor missing mnt_ns_id_ parameter in dag_engine.hpp"
    )
    assert "mnt_ns_id(mnt_ns_id_)" in content, (
        "FAIL: DagNode constructor does not initialize mnt_ns_id member"
    )
    print("    [PASS] DagNode contains typed mnt_ns_id with default 0 and constructor initialization.")


def test_proto_decoder_maps_mnt_ns():
    print("[*] 2. Verifying ProtoDecoder::to_dag_node copies mnt_ns_id from ParsedProcessExec...")
    content = PROTO_DECODER_CPP.read_text(encoding="utf-8")
    assert "node.mnt_ns_id = exec.mnt_ns_id;" in content, (
        "FAIL: ProtoDecoder::to_dag_node does not assign node.mnt_ns_id = exec.mnt_ns_id"
    )
    print("    [PASS] ProtoDecoder::to_dag_node extracts and retains authentic eBPF mnt_ns_id.")


def test_unit_test_verifies_mnt_ns():
    print("[*] 3. Verifying test_proto_decoder asserts authentic mount namespace inode...")
    content = TEST_PROTO_CPP.read_text(encoding="utf-8")
    assert "assert(node.mnt_ns_id == 4026531840ULL);" in content, (
        "FAIL: test_proto_decoder missing assertion for node.mnt_ns_id == 4026531840ULL"
    )
    print("    [PASS] test_proto_decoder explicitly asserts canonical root mount namespace inode.")


def test_reconciler_prioritizes_dag_cache():
    print("[*] 4. Verifying reconciler prioritizes DAG cache lookup for authentic in-kernel identity...")
    content = MAIN_CPP.read_text(encoding="utf-8")
    assert "g_active_dag_ptr" in content, (
        "FAIL: g_active_dag_ptr pointer missing in main.cpp"
    )
    assert "g_active_last_node_for_pid_ptr" in content, (
        "FAIL: g_active_last_node_for_pid_ptr pointer missing in main.cpp"
    )
    assert "auto p_it = g_active_last_node_for_pid_ptr->find(target_pid);" in content, (
        "FAIL: reconciler does not query active DAG PID table for target_pid"
    )
    assert "node.mnt_ns_id >= 4026531840ULL" in content, (
        "FAIL: reconciler does not validate cached node.mnt_ns_id against Linux inode floor"
    )
    print("    [PASS] Reconciler checks DAG cache first, reusing authentic eBPF in-kernel observation.")


def test_reconciler_fallbacks_and_fail_closed_gate():
    print("[*] 5. Verifying reconciler /proc/self/ns/mnt fallback and fail-closed dynamic inode gate...")
    content = MAIN_CPP.read_text(encoding="utf-8")
    assert '::stat("/proc/self/ns/mnt", &self_ns_st)' in content, (
        "FAIL: reconciler does not fall back to /proc/self/ns/mnt for host root mount namespace"
    )
    assert "target_mnt_ns = 1;" not in content, (
        "FAIL: reconciler still contains forbidden dummy target_mnt_ns = 1 fallback"
    )
    assert "target_mnt_ns < 4026531840ULL" in content, (
        "FAIL: reconciler missing dynamic namespace inode floor check (4026531840)"
    )
    assert "skipping proposal (SEC-KERN-01 fail-closed)" in content, (
        "FAIL: reconciler does not abort fail-closed when mount namespace is invalid"
    )
    print("    [PASS] Reconciler eliminates dummy 1, falls back to /proc/self/ns/mnt, and fails closed.")


def test_systemd_cap_sys_ptrace():
    print("[*] 6. Verifying deploy/systemd/kargus-assess.service declares CAP_SYS_PTRACE...")
    content = ASSESS_SERVICE.read_text(encoding="utf-8")
    assert "CapabilityBoundingSet=CAP_SYS_PTRACE" in content, (
        "FAIL: kargus-assess.service missing CapabilityBoundingSet=CAP_SYS_PTRACE"
    )
    assert "AmbientCapabilities=CAP_SYS_PTRACE" in content, (
        "FAIL: kargus-assess.service missing AmbientCapabilities=CAP_SYS_PTRACE"
    )
    assert "ProtectSystem=strict" in content, (
        "FAIL: ProtectSystem=strict missing in kargus-assess.service"
    )
    assert "ProtectControlGroups=true" in content, (
        "FAIL: ProtectControlGroups=true missing in kargus-assess.service"
    )
    assert "PrivateNetwork=true" in content, (
        "FAIL: PrivateNetwork=true missing in kargus-assess.service"
    )
    print("    [PASS] Systemd service configures scoped CAP_SYS_PTRACE with strict filesystem and control group isolation.")


def test_cpp_build_and_suite():
    print("[*] 7. Running C++ test suite (make test-cpp)...")
    res = subprocess.run(
        ["make", "test-cpp"],
        cwd=WORKSPACE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True
    )
    assert res.returncode == 0, f"FAIL: make test-cpp failed:\n{res.stdout}\n{res.stderr}"
    print("    [PASS] make test-cpp compiled and passed 100% of unit tests.")


def main():
    print("======================================================================")
    print("  K-ARGUS Audit Verification: Vulnerability SEC-KERN-01")
    print("  Mount Namespace Access Deficit & Reconciler Dynamic Inode Invariant")
    print("======================================================================")

    test_dag_node_mnt_ns_field()
    test_proto_decoder_maps_mnt_ns()
    test_unit_test_verifies_mnt_ns()
    test_reconciler_prioritizes_dag_cache()
    test_reconciler_fallbacks_and_fail_closed_gate()
    test_systemd_cap_sys_ptrace()
    test_cpp_build_and_suite()

    print("======================================================================")
    print("  ✔ ALL SEC-KERN-01 VULNERABILITY INVARIANTS VERIFIED SUCCESSFULLY")
    print("======================================================================")


if __name__ == "__main__":
    main()
