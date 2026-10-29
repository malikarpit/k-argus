#!/usr/bin/env python3
"""
testbed/scripts/test_c05_b02_socket_connect.py
Independent Verification Oracle for Phase C05 Batch C05-B02:
Deliver socket-connect evidence end to end.

Validates:
  1. In-kernel eBPF LSM socket_connect probe implementation, ordering invariants
     (denial precedes telemetry), drop accounting, endian conversion (bpf_ntohs),
     zero-endpoint detection, and flags=0 ringbuf submit.
  2. BPF syntax-check and ABI memory layout tests exit 0 with zero warnings.
  3. Rust normalizer and validator (kargus-obs) correctly processes IPv4, IPv6,
     and AF_UNIX connect events, ensuring remote_ip is only set for IP families.
  4. C++ ProtoDecoder and CausalDagEngine (services/kargus-assess) correctly
     decode socket connect payloads, enforce strict oneof exclusivity (reject mixed
     payloads), prevent zero-endpoint node invention in DAG, and provide
     query_socket_connects filtering.
  5. Modality catalog test vectors (MOD-01 through MOD-06) coverage and alignment.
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
    log("Step 1: Auditing eBPF LSM socket_connect hook implementation and invariants...")

    if not os.path.exists(BPF_SRC):
        fail(f"BPF source missing at {BPF_SRC}")
    if not os.path.exists(BPF_HDR):
        fail(f"BPF header missing at {BPF_HDR}")

    with open(BPF_SRC, "r") as f:
        src = f.read()
    with open(BPF_HDR, "r") as f:
        hdr = f.read()

    # 1. Endian macros
    assert "bpf_ntohs" in hdr, "Missing bpf_ntohs macro in kargus_bpf_common.h"
    assert "bpf_htons" in hdr, "Missing bpf_htons macro in kargus_bpf_common.h"

    # 2. Hook signature
    assert "SEC(\"lsm/socket_connect\")" in src, "Missing SEC(lsm/socket_connect)"
    assert "int BPF_PROG(kargus_socket_connect" in src, "Missing kargus_socket_connect function"

    # 3. Invariant: Denial / policy check MUST precede telemetry reservation
    deny_pos = src.find("KARGUS_DENY_SOCKET")
    reserve_pos = src.find("bpf_ringbuf_reserve(&kargus_events")
    assert deny_pos != -1, "Missing KARGUS_DENY_SOCKET policy check"
    assert reserve_pos != -1, "Missing bpf_ringbuf_reserve call"
    assert deny_pos < reserve_pos, "SECURITY INVARIANT VIOLATION: Policy denial must precede telemetry reservation!"

    # 4. Invariant: Telemetry drop accounting on ringbuf saturation (fail-open for telemetry)
    assert "record_telemetry_drop(now_boot_ns)" in src, "Missing drop accounting on ringbuf full"

    # 5. Invariant: Endian conversion for destination port
    assert "bpf_ntohs(sin.sin_port)" in src, "Missing bpf_ntohs on IPv4 port"
    assert "bpf_ntohs(sin6.sin6_port)" in src, "Missing bpf_ntohs on IPv6 port"

    # 6. Invariant: Socket protocol extraction
    assert "BPF_CORE_READ(sk, sk_protocol)" in src, "Missing sk_protocol extraction"

    # 7. Invariant: Zero endpoint detection
    assert "KARGUS_CONNECT_FLAG_ZERO_ENDPOINT" in src, "Missing zero endpoint detection logic"

    # 8. Invariant: flags = 0 submit
    assert "bpf_ringbuf_submit(record, 0)" in src, "Missing bpf_ringbuf_submit(record, 0) flags=0 invariant"

    log("  ✔ Step 1 Passed: In-kernel eBPF LSM invariants verified.")

def test_bpf_syntax_and_layout():
    log("Step 2: Compiling BPF syntax-check and running ABI memory layout verification...")
    cmd = ["make", "-C", "kernel/bpf", "syntax-check", "test-layout"]
    res = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True)
    if res.returncode != 0:
        fail(f"BPF syntax or layout check failed:\n{res.stdout}\n{res.stderr}")

    out = res.stdout
    assert "Local BPF syntax check passed with zero warnings" in out, "BPF syntax check did not pass cleanly"
    assert "kargus_connect_payload_raw: 512 bytes" in out, "Connect raw payload size mismatch"
    assert "sizeof(struct kargus_event_record) = 640" in out, "Event record size mismatch"
    assert "ALL IN-KERNEL MEMORY LAYOUT & CACHE ALIGNMENT TESTS PASSED" in out, "Layout tests failed"

    log("  ✔ Step 2 Passed: BPF syntax check and memory layout verified (0 warnings, 0 errors).")

def test_rust_normalization_and_validation():
    log("Step 3: Running Rust kargus-obs test suite (IPv4, IPv6, AF_UNIX normalization)...")
    env = os.environ.copy()
    env["PATH"] = f"{os.path.expanduser('~')}/.cargo/bin:" + env.get("PATH", "")

    cmd = ["cargo", "test", "-p", "kargus-obs", "--test", "test_normalization_integrity"]
    res = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True, env=env)
    if res.returncode != 0:
        fail(f"Rust normalization test failed:\n{res.stdout}\n{res.stderr}")

    assert "test test_socket_connect_modality_normalization_and_validation ... ok" in res.stdout, \
        "Socket connect normalization unit test not found or failed"
    assert "test test_remote_ip_validation ... ok" in res.stdout, \
        "Remote IP validation unit test failed"

    log("  ✔ Step 3 Passed: Rust normalization and validation verified.")

def test_cpp_proto_decoder_and_dag():
    log("Step 4: Executing C++ proto_decoder unit test suite (connect decoding, oneof exclusivity, DAG)...")
    if sys.platform == "darwin" and os.path.exists(os.path.join(REPO_ROOT, "build-assess", "test_proto_decoder")):
        build_dir = os.path.join(REPO_ROOT, "build-assess")
    elif os.path.exists(os.path.join(REPO_ROOT, "services/kargus-assess/build", "test_proto_decoder")):
        build_dir = os.path.join(REPO_ROOT, "services/kargus-assess/build")
    elif os.path.exists(os.path.join(REPO_ROOT, "build-assess")):
        build_dir = os.path.join(REPO_ROOT, "build-assess")
    else:
        build_dir = os.path.join(REPO_ROOT, "services/kargus-assess/build")
    build_cmd = ["cmake", "--build", build_dir, "--target", "test_proto_decoder"]
    b_res = subprocess.run(build_cmd, capture_output=True, text=True)
    if b_res.returncode != 0:
        fail(f"Failed to build C++ test_proto_decoder:\n{b_res.stderr}")

    test_bin = os.path.join(build_dir, "test_proto_decoder")
    t_res = subprocess.run([test_bin], capture_output=True, text=True)
    if t_res.returncode != 0:
        fail(f"C++ test_proto_decoder failed:\n{t_res.stdout}\n{t_res.stderr}")

    out = t_res.stdout
    assert "test_parse_socket_connect_payload passed" in out, "Socket connect payload test not passed"
    assert "All ProtoDecoder tests passed successfully" in out, "ProtoDecoder test suite not completed"

    log("  ✔ Step 4 Passed: C++ proto decoder, DAG recording, and oneof exclusivity verified.")

def test_modality_catalog_vectors():
    log("Step 5: Auditing modality compatibility fixture catalog connect vectors (MOD-01 .. MOD-06)...")
    if not os.path.exists(FIXTURE_PATH):
        fail(f"Fixture catalog not found at {FIXTURE_PATH}")

    with open(FIXTURE_PATH, "r") as f:
        catalog = json.load(f)

    fixtures = {fx["id"]: fx for fx in catalog.get("fixtures", [])}

    required_connect_vectors = ["MOD-01", "MOD-02", "MOD-03", "MOD-04", "MOD-05", "MOD-06"]
    for vec_id in required_connect_vectors:
        assert vec_id in fixtures, f"Missing required connect vector {vec_id}"
        fx = fixtures[vec_id]
        assert fx["modality"] == "CONNECT", f"Vector {vec_id} modality is not CONNECT"

    # Specific vector attribute checks
    # MOD-01: Standard IPv4 TCP
    mod01 = fixtures["MOD-01"]
    assert mod01["input"]["family"] == 2
    assert mod01["expected"]["remote_port"] == 8080
    assert mod01["expected"]["is_zero_endpoint"] is False

    # MOD-03: AF_UNIX local socket
    mod03 = fixtures["MOD-03"]
    assert mod03["input"]["family"] == 1
    assert mod03["expected"]["is_non_ip"] is True
    assert mod03["expected"]["is_zero_endpoint"] is False

    # MOD-04: Truncated sockaddr
    mod04 = fixtures["MOD-04"]
    assert mod04["expected"]["is_truncated"] is True

    # MOD-06: Zero endpoint (0.0.0.0:0)
    mod06 = fixtures["MOD-06"]
    assert mod06["expected"]["is_zero_endpoint"] is True

    log("  ✔ Step 5 Passed: Modality fixture catalog connect vectors verified.")

def main():
    print("================================================================================")
    print("  K-ARGUS C05-B02 Independent Verification Oracle: Socket-Connect End-to-End    ")
    print("================================================================================")

    test_bpf_lsm_invariants()
    test_bpf_syntax_and_layout()
    test_rust_normalization_and_validation()
    test_cpp_proto_decoder_and_dag()
    test_modality_catalog_vectors()

    print("================================================================================")
    print("  ALL C05-B02 SOCKET-CONNECT VERIFICATIONS PASSED (100%)                       ")
    print("================================================================================")

if __name__ == "__main__":
    main()
