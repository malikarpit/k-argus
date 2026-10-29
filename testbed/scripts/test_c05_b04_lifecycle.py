#!/usr/bin/env python3
"""
testbed/scripts/test_c05_b04_lifecycle.py
Independent Verification Oracle for Phase C05 Batch C05-B04:
Complete lifecycle and transition coverage (Gate C05 Final Batch).

Validates:
  1. In-kernel eBPF LSM task_alloc and task_free probes, denial preceding
     telemetry reservation (KARGUS_DENY_LIFECYCLE), drop accounting, parent-child
     anchor binding, and flags=0 ringbuf submit.
  2. BPF syntax-check and ABI memory layout tests exit 0 with zero warnings.
  3. Rust normalizer and validator (kargus-obs) correctly process FORK and EXIT
     lifecycle events and child anchor attributes.
  4. C++ ProtoDecoder and CausalDagEngine (services/kargus-assess) correctly
     decode lifecycle events, enforce strict oneof exclusivity, create child
     process nodes, add Lineage edges (G_lin view, parent -> child) on FORK,
     update exit_time_ns on EXIT, and provide query_lifecycles.
  5. Modality catalog test vectors (MOD-12 and MOD-13) coverage and alignment.
"""

import json
import os
import subprocess
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
BPF_SRC = os.path.join(REPO_ROOT, "kernel/bpf/src/kargus_lsm_exec.bpf.c")
BPF_HDR = os.path.join(REPO_ROOT, "kernel/bpf/include/kargus_bpf_common.h")
FIXTURE_PATH = os.path.join(REPO_ROOT, "contracts/fixtures/modality_compatibility_catalog.json")

def log(msg: str):
    print(f"[*] {msg}")

def fail(msg: str):
    print(f"[FAIL] {msg}", file=sys.stderr)
    sys.exit(1)

def test_bpf_lsm_invariants():
    log("Step 1: Auditing eBPF LSM task_alloc and task_free hook implementation and invariants...")

    if not os.path.exists(BPF_SRC):
        fail(f"BPF source missing at {BPF_SRC}")
    if not os.path.exists(BPF_HDR):
        fail(f"BPF header missing at {BPF_HDR}")

    with open(BPF_SRC, "r") as f:
        src = f.read()
    with open(BPF_HDR, "r") as f:
        hdr = f.read()

    # 1. Lifecycle constants
    assert "KARGUS_LIFECYCLE_FORK" in hdr, "Missing KARGUS_LIFECYCLE_FORK"
    assert "KARGUS_LIFECYCLE_EXIT" in hdr, "Missing KARGUS_LIFECYCLE_EXIT"
    assert "KARGUS_DENY_LIFECYCLE" in hdr, "Missing KARGUS_DENY_LIFECYCLE"

    # 2. Hook signatures
    assert "SEC(\"lsm/task_alloc\")" in src, "Missing SEC(lsm/task_alloc)"
    assert "int BPF_PROG(kargus_task_alloc" in src, "Missing kargus_task_alloc function"
    assert "SEC(\"lsm/task_free\")" in src, "Missing SEC(lsm/task_free)"
    assert "int BPF_PROG(kargus_task_free" in src, "Missing kargus_task_free function"

    # 3. Invariant: Denial / policy check MUST precede telemetry reservation in task_alloc
    task_alloc_pos = src.find("kargus_task_alloc")
    assert task_alloc_pos != -1, "Missing kargus_task_alloc"
    deny_pos = src.find("KARGUS_DENY_LIFECYCLE", task_alloc_pos)
    reserve_pos = src.find("bpf_ringbuf_reserve(&kargus_events", task_alloc_pos)
    assert deny_pos != -1, "Missing KARGUS_DENY_LIFECYCLE policy check in task_alloc"
    assert reserve_pos != -1, "Missing bpf_ringbuf_reserve call in task_alloc"
    assert deny_pos < reserve_pos, "SECURITY INVARIANT VIOLATION: Policy denial must precede telemetry reservation in task_alloc!"

    # 4. Invariant: Drop accounting on ringbuf full
    assert "record_telemetry_drop(now_boot_ns)" in src[task_alloc_pos:], "Missing drop accounting in task_alloc"
    task_free_pos = src.find("kargus_task_free")
    assert "record_telemetry_drop(now_boot_ns)" in src[task_free_pos:], "Missing drop accounting in task_free"

    # 5. Invariant: Subtype assignments
    assert "KARGUS_LIFECYCLE_FORK" in src[task_alloc_pos:], "Missing FORK assignment in task_alloc"
    assert "KARGUS_LIFECYCLE_EXIT" in src[task_free_pos:], "Missing EXIT assignment in task_free"

    # 6. Invariant: flags = 0 submit
    assert "bpf_ringbuf_submit(record, 0)" in src[task_alloc_pos:], "Missing bpf_ringbuf_submit(record, 0) in task_alloc"
    assert "bpf_ringbuf_submit(record, 0)" in src[task_free_pos:], "Missing bpf_ringbuf_submit(record, 0) in task_free"

    log("  ✔ Step 1 Passed: In-kernel eBPF LSM task_alloc and task_free invariants verified.")

def test_bpf_syntax_and_layout():
    log("Step 2: Compiling BPF syntax-check and running ABI memory layout verification...")
    cmd = ["make", "-C", "kernel/bpf", "syntax-check", "test-layout"]
    res = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True)
    if res.returncode != 0:
        fail(f"BPF syntax or layout check failed:\n{res.stdout}\n{res.stderr}")

    out = res.stdout
    assert "Local BPF syntax check passed with zero warnings" in out, "BPF syntax check did not pass cleanly"
    assert "kargus_lifecycle_payload_raw: 512 bytes" in out, "Lifecycle raw payload size mismatch"
    assert "sizeof(struct kargus_event_record) = 640" in out, "Event record size mismatch"
    assert "ALL IN-KERNEL MEMORY LAYOUT & CACHE ALIGNMENT TESTS PASSED" in out, "Layout tests failed"

    log("  ✔ Step 2 Passed: BPF syntax check and memory layout verified (0 warnings, 0 errors).")

def test_rust_normalization_and_validation():
    log("Step 3: Running Rust kargus-obs test suite (Lifecycle normalization and validation)...")
    env = os.environ.copy()
    env["PATH"] = f"{os.path.expanduser('~/.cargo/bin')}:{env.get('PATH', '')}"
    cmd = ["cargo", "test", "-p", "kargus-obs", "--test", "test_normalization_integrity"]
    res = subprocess.run(cmd, cwd=REPO_ROOT, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        fail(f"Cargo test kargus-obs failed:\n{res.stdout}\n{res.stderr}")

    assert "test test_lifecycle_modality_normalization_and_validation ... ok" in res.stdout, \
        "test_lifecycle_modality_normalization_and_validation did not pass!"

    log("  ✔ Step 3 Passed: Rust kargus-obs lifecycle normalization and validation verified.")

def test_cpp_proto_decoder_and_dag():
    log("Step 4: Running C++ test_proto_decoder (ProcessLifecycleEvent decoding, lineage DAG edge, exit time update)...")
    cpp_dir = "build-assess" if sys.platform == "darwin" and os.path.exists(os.path.join(REPO_ROOT, "build-assess")) else "services/kargus-assess/build"
    cmd = ["make", "test-cpp", f"CPP_BUILD_DIR={cpp_dir}"]
    res = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True)
    if res.returncode != 0:
        fail(f"CTest execution failed:\n{res.stdout}\n{res.stderr}")

    assert "test_proto_decoder" in res.stdout, "test_proto_decoder was not executed"
    assert "100% tests passed" in res.stdout, "Not all C++ tests passed"

    # Direct binary execution check
    bin_path = os.path.join(REPO_ROOT, cpp_dir, "test_proto_decoder")
    if os.path.exists(bin_path):
        res_bin = subprocess.run([bin_path], cwd=REPO_ROOT, capture_output=True, text=True)
        if res_bin.returncode != 0:
            fail(f"Direct test_proto_decoder run failed:\n{res_bin.stdout}\n{res_bin.stderr}")
        assert "✔ PASS: test_parse_lifecycle_payload passed." in res_bin.stdout, \
            "test_parse_lifecycle_payload did not pass"

    log("  ✔ Step 4 Passed: C++ ProtoDecoder and DAG lifecycle integration verified.")

def test_catalog_vector_alignment():
    log("Step 5: Validating Modality Compatibility Catalog alignment (MOD-12 and MOD-13)...")
    if not os.path.exists(FIXTURE_PATH):
        fail(f"Missing fixture catalog at {FIXTURE_PATH}")

    with open(FIXTURE_PATH, "r") as f:
        data = json.load(f)

    fixtures = {fix["id"]: fix for fix in data.get("fixtures", [])}
    required_fixtures = ["MOD-12", "MOD-13"]

    for fix_id in required_fixtures:
        assert fix_id in fixtures, f"Missing required lifecycle test fixture {fix_id} in catalog"
        fix = fixtures[fix_id]
        assert fix.get("modality") == "LIFECYCLE", f"Fixture {fix_id} modality mismatch"
        assert fix.get("event_type") == 4, f"Fixture {fix_id} event_type mismatch"
        assert "expected" in fix, f"Fixture {fix_id} missing expected object"

    # Verify vector definitions
    f12 = fixtures["MOD-12"] # Fork
    assert f12["expected"]["subtype"] == "FORK"
    assert f12["input"]["subtype"] == 1
    assert f12["input"]["child_pid"] == 2001

    f13 = fixtures["MOD-13"] # Exit
    assert f13["expected"]["subtype"] == "EXIT"
    assert f13["input"]["subtype"] == 2
    assert f13["input"]["child_pid"] == 2001
    assert f13["expected"]["exit_code"] == 0

    log("  ✔ Step 5 Passed: Modality compatibility catalog (MOD-12 and MOD-13) verified.")

def main():
    print("======================================================================")
    print("  K-ARGUS C05-B04 Verification Oracle: Lifecycle & Transition Coverage")
    print("======================================================================")
    test_bpf_lsm_invariants()
    test_bpf_syntax_and_layout()
    test_rust_normalization_and_validation()
    test_cpp_proto_decoder_and_dag()
    test_catalog_vector_alignment()
    print("======================================================================")
    print("  ✔ ALL C05-B04 VERIFICATION ORACLE AUDITS PASSED (100%)              ")
    print("======================================================================")

if __name__ == "__main__":
    main()
