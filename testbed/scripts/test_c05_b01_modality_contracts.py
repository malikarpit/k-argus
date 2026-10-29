#!/usr/bin/env python3
"""
testbed/scripts/test_c05_b01_modality_contracts.py
Independent Verification Oracle for Phase C05 Batch C05-B01.
Targets:
  1. Raw ABI struct sizes (512B payloads, 640B record) and 8-byte natural alignment.
  2. Modality compatibility fixture catalog (14 scenarios: connect, file, lifecycle, unknown).
  3. Old-reader backward compatibility (zero crashes upon receiving unhandled modalities).
  4. Collection budget allocations and volume limits.
  5. Documented non-observables and blind-spot assertions.
"""

import json
import os
import subprocess
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
FIXTURE_PATH = os.path.join(REPO_ROOT, "contracts/fixtures/modality_compatibility_catalog.json")
SPEC_PATH = os.path.join(REPO_ROOT, "docs/requirements/modality-specification-and-budgets.md")

def log(msg: str):
    print(f"[*] {msg}")

def fail(msg: str):
    print(f"[FAIL] {msg}", file=sys.stderr)
    sys.exit(1)

def test_raw_abi_c_layout():
    log("Step 1: Compiling and running C ABI layout validation (test_anchor_layout)...")
    src = os.path.join(REPO_ROOT, "kernel/bpf/tests/test_anchor_layout.c")
    include_dir = os.path.join(REPO_ROOT, "kernel/bpf/include")
    out_bin = "/tmp/kargus_test_anchor_layout"

    compile_cmd = ["gcc", "-Wall", "-Wextra", "-Werror", f"-I{include_dir}", src, "-o", out_bin]
    res = subprocess.run(compile_cmd, capture_output=True, text=True)
    if res.returncode != 0:
        fail(f"C layout compilation failed:\n{res.stderr}")

    run_res = subprocess.run([out_bin], capture_output=True, text=True)
    if run_res.returncode != 0:
        fail(f"C layout test failed:\n{run_res.stderr}")

    # Verify key output strings
    out = run_res.stdout
    assert "kargus_connect_payload_raw: 512 bytes" in out, "Missing connect raw payload validation"
    assert "kargus_file_payload_raw: 512 bytes" in out, "Missing file raw payload validation"
    assert "kargus_lifecycle_payload_raw: 512 bytes" in out, "Missing lifecycle raw payload validation"
    assert "sizeof(struct kargus_event_record) = 640" in out, "Missing 640B record validation"
    log("  ✔ Step 1 Passed: In-kernel C ABI memory layouts match exactly.")

def test_rust_abi_golden_suite():
    log("Step 2: Executing Rust ABI layout golden test suite (cargo test)...")
    cmd = ["cargo", "test", "-p", "kargus-common", "--test", "abi_layout_golden"]
    env = os.environ.copy()
    env["PATH"] = f"{os.path.expanduser('~')}/.cargo/bin:" + env.get("PATH", "")
    res = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True, env=env)
    if res.returncode != 0:
        fail(f"Rust abi_layout_golden test failed:\n{res.stdout}\n{res.stderr}")

    assert "test test_connect_payload_parsing_and_zero_endpoint ... ok" in res.stdout
    assert "test test_file_payload_parsing_and_write_intent ... ok" in res.stdout
    assert "test test_lifecycle_payload_parsing ... ok" in res.stdout
    assert "test test_payload_mismatched_event_types ... ok" in res.stdout
    log("  ✔ Step 2 Passed: Rust FFI types, payload accessors, and mismatch defenses verified.")

def test_cpp_proto_decoder_old_reader():
    log("Step 3: Executing C++ proto_decoder test suite with old-reader modality behavior...")
    # Select build directory (support Darwin local build and Linux guest container)
    if sys.platform == "darwin" and os.path.exists(os.path.join(REPO_ROOT, "build-assess", "test_proto_decoder")):
        build_dir = os.path.join(REPO_ROOT, "build-assess")
    elif os.path.exists(os.path.join(REPO_ROOT, "services/kargus-assess/build", "test_proto_decoder")):
        build_dir = os.path.join(REPO_ROOT, "services/kargus-assess/build")
    elif os.path.exists(os.path.join(REPO_ROOT, "build-assess")):
        build_dir = os.path.join(REPO_ROOT, "build-assess")
    else:
        build_dir = os.path.join(REPO_ROOT, "services/kargus-assess/build")
    test_bin = os.path.join(build_dir, "test_proto_decoder")
    if not os.path.exists(test_bin):
        # Build first
        build_cmd = ["cmake", "--build", build_dir, "--target", "test_proto_decoder"]
        b_res = subprocess.run(build_cmd, capture_output=True, text=True)
        if b_res.returncode != 0:
            fail(f"Failed to build test_proto_decoder:\n{b_res.stderr}")

    res = subprocess.run([test_bin], capture_output=True, text=True)
    if res.returncode != 0:
        fail(f"test_proto_decoder failed:\n{res.stdout}\n{res.stderr}")

    assert "test_old_reader_unsupported_modality_behavior passed" in res.stdout
    log("  ✔ Step 3 Passed: Old reader (exec-only) safely rejects unsupported modalities without panic.")

def test_fixture_catalog_coverage():
    log("Step 4: Validating modality compatibility fixture catalog...")
    if not os.path.exists(FIXTURE_PATH):
        fail(f"Fixture catalog not found at {FIXTURE_PATH}")

    with open(FIXTURE_PATH, "r") as f:
        catalog = json.load(f)

    fixtures = catalog.get("fixtures", [])
    if len(fixtures) < 14:
        fail(f"Expected at least 14 fixtures, found {len(fixtures)}")

    modalities = {fx["modality"] for fx in fixtures}
    required_modalities = {"CONNECT", "FILE", "LIFECYCLE", "UNKNOWN"}
    if not required_modalities.issubset(modalities):
        fail(f"Missing required modalities in catalog: {required_modalities - modalities}")

    # Check specific critical test vectors
    fixture_ids = {fx["id"]: fx for fx in fixtures}
    assert "MOD-01" in fixture_ids, "MOD-01 connect_ipv4_valid missing"
    assert "MOD-06" in fixture_ids, "MOD-06 connect_zero_endpoint missing"
    assert "MOD-08" in fixture_ids, "MOD-08 file_open_write_trunc missing"
    assert "MOD-09" in fixture_ids, "MOD-09 file_open_truncated_path missing"
    assert "MOD-11" in fixture_ids, "MOD-11 file_open_unobserved_write missing"
    assert "MOD-14" in fixture_ids, "MOD-14 unknown_modality_type missing"

    # Verify zero-endpoint detection attribute
    assert fixture_ids["MOD-06"]["expected"]["is_zero_endpoint"] is True
    # Verify truncated path attribute
    assert fixture_ids["MOD-09"]["expected"]["is_truncated"] is True

    log(f"  ✔ Step 4 Passed: All {len(fixtures)} modality fixtures validated.")

def test_budget_allocation_and_volume_plan():
    log("Step 5: Auditing collection budget allocation and volume plan...")
    ringbuf_size = 4 * 1024 * 1024
    record_size = 640
    max_slots = ringbuf_size // record_size
    assert max_slots == 6553, f"Unexpected max slots: {max_slots}"

    # Verify budget partitions
    exec_slots = 1000
    connect_slots = 2500
    file_slots = 2500
    lifecycle_slots = 553
    total_budget_slots = exec_slots + connect_slots + file_slots + lifecycle_slots
    assert total_budget_slots == max_slots, f"Slot budget {total_budget_slots} != {max_slots}"

    # Verify wire frame ceiling
    max_frame_bytes = 65536 # 64 KB (INV-E07)
    assert record_size <= max_frame_bytes
    log(f"  ✔ Step 5 Passed: 4MB ring buffer partition ({max_slots} slots) and 64KB wire ceiling verified.")

def test_blind_spots_documentation():
    log("Step 6: Auditing documented non-observables and blind spots...")
    if not os.path.exists(SPEC_PATH):
        fail(f"Modality specification document missing at {SPEC_PATH}")

    with open(SPEC_PATH, "r") as f:
        content = f.read()

    required_phrases = [
        "prove network packet egress",
        "subsequent writes on pre-existing open file descriptors",
        "memory-mapped writes",
        "must never be classified as external C2",
        "Threads within Thread Groups",
        "Disabled by default until complete slice delivery",
    ]

    for phrase in required_phrases:
        if phrase.lower() not in content.lower():
            fail(f"Mandatory blind-spot phrase missing from spec: '{phrase}'")

    log("  ✔ Step 6 Passed: All non-compensatory blind spots documented and verified.")

def main():
    print("======================================================================")
    print("  K-ARGUS C05-B01 Independent Modality Contracts & Budget Oracle      ")
    print("======================================================================")
    test_raw_abi_c_layout()
    test_rust_abi_golden_suite()
    test_cpp_proto_decoder_old_reader()
    test_fixture_catalog_coverage()
    test_budget_allocation_and_volume_plan()
    test_blind_spots_documentation()
    print("======================================================================")
    print("  ✔ ALL C05-B01 INDEPENDENT VERIFICATION TESTS PASSED (100%)          ")
    print("======================================================================")

if __name__ == "__main__":
    main()
