#!/usr/bin/env python3
"""
testbed/scripts/test_c05_b03_file_access.py
Independent Verification Oracle for Phase C05 Batch C05-B03:
Deliver file-access evidence end to end.

Validates:
  1. In-kernel eBPF LSM file_open probe implementation, ordering invariants
     (denial precedes telemetry), drop accounting, write-intent detection,
     deleted file marker detection, path resolution via bpf_d_path, boundary
     null-termination, and flags=0 ringbuf submit.
  2. BPF syntax-check and ABI memory layout tests exit 0 with zero warnings.
  3. Rust normalizer and validator (kargus-obs) correctly processes read-only,
     write-intent, and deleted file open events.
  4. C++ ProtoDecoder and CausalDagEngine (services/kargus-assess) correctly
     decode file open payloads, enforce strict oneof exclusivity (reject mixed
     payloads), create file resource nodes (file:v1:<dev>:<inode>), and provide
     query_file_opens filtering by path and write-intent.
  5. Modality catalog test vectors (MOD-07 through MOD-11) coverage and alignment.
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
    log("Step 1: Auditing eBPF LSM file_open hook implementation and invariants...")

    if not os.path.exists(BPF_SRC):
        fail(f"BPF source missing at {BPF_SRC}")
    if not os.path.exists(BPF_HDR):
        fail(f"BPF header missing at {BPF_HDR}")

    with open(BPF_SRC, "r") as f:
        src = f.read()
    with open(BPF_HDR, "r") as f:
        hdr = f.read()

    # 1. File flag constants
    assert "KARGUS_FILE_FLAG_PATH_TRUNCATED" in hdr, "Missing KARGUS_FILE_FLAG_PATH_TRUNCATED"
    assert "KARGUS_FILE_FLAG_DELETED" in hdr, "Missing KARGUS_FILE_FLAG_DELETED"
    assert "KARGUS_FILE_FLAG_ANONYMOUS" in hdr, "Missing KARGUS_FILE_FLAG_ANONYMOUS"
    assert "KARGUS_FILE_FLAG_DIRECTORY" in hdr, "Missing KARGUS_FILE_FLAG_DIRECTORY"
    assert "KARGUS_FILE_FLAG_WRITE_INTENT" in hdr, "Missing KARGUS_FILE_FLAG_WRITE_INTENT"

    # 2. Hook signature
    assert "SEC(\"lsm/file_open\")" in src, "Missing SEC(lsm/file_open)"
    assert "int BPF_PROG(kargus_file_open" in src, "Missing kargus_file_open function"

    # 3. Invariant: Denial / policy check MUST precede telemetry reservation
    deny_pos = src.find("KARGUS_DENY_FILE")
    # Finding ringbuf reserve after kargus_file_open
    file_open_pos = src.find("kargus_file_open")
    assert file_open_pos != -1, "Missing kargus_file_open"
    file_deny_pos = src.find("KARGUS_DENY_FILE", file_open_pos)
    reserve_pos = src.find("bpf_ringbuf_reserve(&kargus_events", file_open_pos)
    assert file_deny_pos != -1, "Missing KARGUS_DENY_FILE policy check in file_open"
    assert reserve_pos != -1, "Missing bpf_ringbuf_reserve call in file_open"
    assert file_deny_pos < reserve_pos, "SECURITY INVARIANT VIOLATION: Policy denial must precede telemetry reservation!"

    # 4. Invariant: Telemetry drop accounting on ringbuf saturation
    assert "record_telemetry_drop(now_boot_ns)" in src[file_open_pos:], "Missing drop accounting on ringbuf full in file_open"

    # 5. Invariant: Write-intent detection
    assert "KARGUS_FILE_FLAG_WRITE_INTENT" in src[file_open_pos:], "Missing write-intent flag assignment"

    # 6. Invariant: Deleted file marker detection
    assert "KARGUS_FILE_FLAG_DELETED" in src[file_open_pos:], "Missing deleted file flag assignment"

    # 7. Invariant: bpf_d_path resolution and boundary null-termination
    assert "bpf_d_path" in src[file_open_pos:], "Missing bpf_d_path in file_open"
    assert "record->file_payload.path[sizeof(record->file_payload.path) - 1] = '\\0';" in src[file_open_pos:], \
        "Missing boundary null-termination in file_open"

    # 8. Invariant: flags = 0 submit
    assert "bpf_ringbuf_submit(record, 0)" in src[file_open_pos:], "Missing bpf_ringbuf_submit(record, 0) flags=0 invariant"

    log("  ✔ Step 1 Passed: In-kernel eBPF LSM file_open invariants verified.")

def test_bpf_syntax_and_layout():
    log("Step 2: Compiling BPF syntax-check and running ABI memory layout verification...")
    cmd = ["make", "-C", "kernel/bpf", "syntax-check", "test-layout"]
    res = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True)
    if res.returncode != 0:
        fail(f"BPF syntax or layout check failed:\n{res.stdout}\n{res.stderr}")

    out = res.stdout
    assert "Local BPF syntax check passed with zero warnings" in out, "BPF syntax check did not pass cleanly"
    assert "kargus_file_payload_raw: 512 bytes" in out, "File raw payload size mismatch"
    assert "sizeof(struct kargus_event_record) = 640" in out, "Event record size mismatch"
    assert "ALL IN-KERNEL MEMORY LAYOUT & CACHE ALIGNMENT TESTS PASSED" in out, "Layout tests failed"

    log("  ✔ Step 2 Passed: BPF syntax check and memory layout verified (0 warnings, 0 errors).")

def test_rust_normalization_and_validation():
    log("Step 3: Running Rust kargus-obs test suite (FileOpen normalization and validation)...")
    env = os.environ.copy()
    env["PATH"] = f"{os.path.expanduser('~/.cargo/bin')}:{env.get('PATH', '')}"
    cmd = ["cargo", "test", "-p", "kargus-obs", "--test", "test_normalization_integrity"]
    res = subprocess.run(cmd, cwd=REPO_ROOT, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        fail(f"Cargo test kargus-obs failed:\n{res.stdout}\n{res.stderr}")

    assert "test test_file_open_modality_normalization_and_validation ... ok" in res.stdout, \
        "test_file_open_modality_normalization_and_validation did not pass!"

    log("  ✔ Step 3 Passed: Rust kargus-obs file normalization and validation verified.")

def test_cpp_proto_decoder_and_dag():
    log("Step 4: Running C++ test_proto_decoder (FileOpenEvent decoding, oneof exclusivity, DAG queries)...")
    cpp_dir = "build-assess" if sys.platform == "darwin" and os.path.exists(os.path.join(REPO_ROOT, "build-assess")) else "services/kargus-assess/build"
    cmd = ["make", "test-cpp", f"CPP_BUILD_DIR={cpp_dir}"]
    res = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True)
    if res.returncode != 0:
        fail(f"CTest execution failed:\n{res.stdout}\n{res.stderr}")

    assert "test_proto_decoder" in res.stdout, "test_proto_decoder was not executed"
    assert "100% tests passed" in res.stdout, "Not all C++ tests passed"

    # Also run the test_proto_decoder binary directly to see explicit assertion passes
    bin_path = os.path.join(REPO_ROOT, cpp_dir, "test_proto_decoder")
    if os.path.exists(bin_path):
        res_bin = subprocess.run([bin_path], cwd=REPO_ROOT, capture_output=True, text=True)
        if res_bin.returncode != 0:
            fail(f"Direct test_proto_decoder run failed:\n{res_bin.stdout}\n{res_bin.stderr}")
        assert "✔ PASS: test_parse_file_open_payload passed." in res_bin.stdout, \
            "test_parse_file_open_payload did not pass"

    log("  ✔ Step 4 Passed: C++ ProtoDecoder and DAG file_open integration verified.")

def test_catalog_vector_alignment():
    log("Step 5: Validating Modality Compatibility Catalog alignment (MOD-07 through MOD-11)...")
    if not os.path.exists(FIXTURE_PATH):
        fail(f"Missing fixture catalog at {FIXTURE_PATH}")

    with open(FIXTURE_PATH, "r") as f:
        data = json.load(f)

    fixtures = {fix["id"]: fix for fix in data.get("fixtures", [])}
    required_fixtures = ["MOD-07", "MOD-08", "MOD-09", "MOD-10", "MOD-11"]

    for fix_id in required_fixtures:
        assert fix_id in fixtures, f"Missing required file test fixture {fix_id} in catalog"
        fix = fixtures[fix_id]
        assert fix.get("modality") == "FILE", f"Fixture {fix_id} modality mismatch"
        assert fix.get("event_type") == 3, f"Fixture {fix_id} event_type mismatch"
        assert "expected" in fix, f"Fixture {fix_id} missing expected object"

    # Verify vector definitions
    f07 = fixtures["MOD-07"] # Read-only open
    assert f07["expected"]["is_write_intent"] is False
    assert f07["input"]["file_flags"] == 0

    f08 = fixtures["MOD-08"] # Write-intent open
    assert f08["expected"]["is_write_intent"] is True
    assert (f08["input"]["file_flags"] & 16) != 0 # WRITE_INTENT bit

    f09 = fixtures["MOD-09"] # Truncated path
    assert f09["expected"]["is_truncated"] is True
    assert (f09["input"]["file_flags"] & 1) != 0 # TRUNCATED bit

    f10 = fixtures["MOD-10"] # Deleted file open
    assert f10["expected"]["is_deleted"] is True
    assert (f10["input"]["file_flags"] & 2) != 0 # DELETED bit

    f11 = fixtures["MOD-11"] # Blind spot non-compensatory accounting
    assert "documented_blind_spot" in f11["expected"]
    assert "unobserved by file_open" in f11["expected"]["documented_blind_spot"]

    log("  ✔ Step 5 Passed: Modality compatibility catalog (MOD-07 through MOD-11) verified.")

def main():
    print("======================================================================")
    print("  K-ARGUS C05-B03 Verification Oracle: Deliver file-access evidence  ")
    print("======================================================================")
    test_bpf_lsm_invariants()
    test_bpf_syntax_and_layout()
    test_rust_normalization_and_validation()
    test_cpp_proto_decoder_and_dag()
    test_catalog_vector_alignment()
    print("======================================================================")
    print("  ✔ ALL C05-B03 VERIFICATION ORACLE AUDITS PASSED (100%)              ")
    print("======================================================================")

if __name__ == "__main__":
    main()
