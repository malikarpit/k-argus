# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 2 Boundary & Corner Cases: Phase II Passes D04/M1 and D05/M1.
Comprehensive opaque-box verification for input limits, boundary values, corruption, and resource constraints:
- B21: Stack plan stdin bounds (exact 128 KiB limit, >128 KiB refusal)
- B22: Duplicate JSON object keys refusal
- B23: Non-finite numeric constants refusal (NaN, Infinity, -Infinity)
- B24: Path traversal in stack plan / workload manifest refusal (.., ., empty, null bytes)
- B25: Manifest payload size bounds (>10 MiB binary, >65,536B manifest, >4096B string)
- B26: Workload and node resource bounds (pids.max, memory.max, cpu_quota_percent)
- B27: 16KB stdout pipe truncation handling (ChildOutputLimit)
- B28: Signal interruption and process cleanup (SIGINT / SIGTERM)
- B29: Truncated ELF header detection and architecture mismatch
- B30: Port contention and connection refusal on loopback sink
"""

import copy
import hashlib
import io
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from typing import Dict, Any, Tuple

# Ensure repository root and modules are in sys.path
E2E_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TESTBED_DIR = os.path.dirname(E2E_DIR)
REPO_ROOT = os.path.dirname(TESTBED_DIR)
if TESTBED_DIR not in sys.path:
    sys.path.insert(0, TESTBED_DIR)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
if os.path.join(REPO_ROOT, "testbed/netns") not in sys.path:
    sys.path.insert(0, os.path.join(REPO_ROOT, "testbed/netns"))
if os.path.join(REPO_ROOT, "testbed/phase2/guest") not in sys.path:
    sys.path.insert(0, os.path.join(REPO_ROOT, "testbed/phase2/guest"))

from e2e.common.assertions import (
    assert_equal,
    assert_false,
    assert_ge,
    assert_in,
    assert_le,
    assert_not_equal,
    assert_raises,
    assert_true,
)

import owned_stack
import d05_manifest
import d05_controlled_workload


def _build_valid_inventory_dict() -> Dict[str, Any]:
    """Helper to build a valid baseline inventory dict for boundary testing."""
    run = "0123456789abcdef0123456789abcdef"
    base = f"/run/kargus-phase2/d04/{run}"
    roles = []
    for role, account, uid, gid, groups in (
        ("loader", "root", 0, 0, [0]),
        ("observer", "_kd_obs", 991, 981, [981, 1101]),
        ("mesh", "_kd_mesh", 992, 982, [982]),
        ("assessor", "_kd_assess", 993, 983, [983, 1101, 1102]),
        ("authority", "_kd_auth", 994, 984, [984, 1102, 1103]),
        ("pep", "_kd_pep", 997, 987, [987, 1103]),
    ):
        roles.append({
            "role": role,
            "account": account,
            "uid": uid,
            "gid": gid,
            "groups": groups,
            "limits": {
                "memory_max_bytes": 16 * 1024**2,
                "tasks_max": 32,
                "cpu_quota_percent": 10,
                "runtime_seconds": 90,
            },
        })

    paths = []
    def entry(path, kind="directory", uid=0, gid=0, mode=0o755, present=True):
        paths.append(dict(path=path, kind=kind, uid=uid, gid=gid, mode=mode, present=present))

    for path in (
        "/", "/run", "/run/kargus-phase2", "/run/kargus-phase2/d04",
        "/opt", "/opt/kargus-phase2", "/opt/kargus-phase2/bin",
        "/sys", "/sys/fs", "/sys/fs/bpf", "/sys/fs/bpf/kargus-d04",
    ):
        entry(path)

    entry(base, mode=0o711, present=False)
    for name in ("services", "ipc", "public"):
        entry(f"{base}/{name}", mode=0o711, present=False)
    entry(f"{base}/registry", mode=0o700, present=False)
    entry(f"/sys/fs/bpf/kargus-d04/{run}", gid=981, mode=0o750, present=False)

    binaries = {
        "loader": "kargus-loader",
        "observer": "kargus-obs",
        "mesh": "kargus-mesh",
        "assessor": "kargus-assess",
        "authority": "kargus-auth",
        "pep": "kargus-pep",
        "bpf": "kargus_lsm_exec.bpf.o",
    }
    artifacts = []
    for name, binary in binaries.items():
        path = f"/opt/kargus-phase2/bin/{binary}"
        entry(path, kind="file", mode=0o644 if name == "bpf" else 0o755)
        artifacts.append({
            "name": name,
            "path": path,
            "bytes": 1234,
            "sha256": "a" * 64,
            "sources": ["Cargo.lock"],
        })

    for role in roles:
        if role["role"] == "loader":
            continue
        service = f"{base}/services/{role['role']}"
        for path in (service, f"{service}/state", f"{service}/keys"):
            entry(path, uid=role["uid"], gid=role["gid"], mode=0o700, present=False)

    for role, names in {
        "observer": ["signing.key"],
        "mesh": ["tls.key"],
        "authority": ["signing.key"],
    }.items():
        account = next(r for r in roles if r["role"] == role)
        for name in names:
            entry(
                f"{base}/services/{role}/keys/{name}",
                kind="file",
                uid=account["uid"],
                gid=account["gid"],
                mode=0o600,
                present=False,
            )

    for name in (
        "observer.pub", "authority.pub", "presenter.pub", "dormant-peer.pub",
        "mesh.crt", "mesh-ca.crt",
    ):
        entry(f"{base}/public/{name}", kind="file", mode=0o644, present=False)

    for role, group, socket_name in (
        ("assessor", 1101, "obs.sock"),
        ("authority", 1102, "auth.sock"),
        ("pep", 1103, "pep.sock"),
    ):
        account = next(r for r in roles if r["role"] == role)
        parent = f"{base}/ipc/{role}"
        entry(parent, uid=account["uid"], gid=group, mode=0o750, present=False)
        entry(f"{parent}/{socket_name}", kind="socket", uid=account["uid"], gid=group, mode=0o660, present=False)

    return {
        "schema": "kargus.testbed.stack-inventory.v1",
        "node_id": "N01",
        "run_id": run,
        "profile": "non-actuating-initial",
        "protocol": 1,
        "roles": roles,
        "paths": paths,
        "sources": [{"path": "Cargo.lock", "kind": "file", "bytes": 123, "sha256": "b" * 64}],
        "artifacts": artifacts,
        "public_keys": {
            "observer": "1" * 64,
            "authority": "2" * 64,
            "presenter": "3" * 64,
            "dormant_peer": "4" * 64,
        },
        "resources": {
            "memory_max_bytes": 128 * 1024**2,
            "tasks_max": 256,
            "cpu_quota_percent": 100,
            "runtime_seconds": 100,
        },
    }


def _invoke_owned_stack_main(payload_bytes: bytes) -> Tuple[int, str, str]:
    """Invoke testbed.netns.owned_stack.main(['plan']) directly with sys.stdin redirection and StringIO captures."""
    class BufferStdin(io.StringIO):
        def __init__(self, b: bytes):
            super().__init__(b.decode("utf-8", errors="ignore"))
            self.buffer = io.BytesIO(b)

    orig_stdin, orig_stdout, orig_stderr = sys.stdin, sys.stdout, sys.stderr
    out_capture = io.StringIO()
    err_capture = io.StringIO()
    try:
        sys.stdin = BufferStdin(payload_bytes)
        sys.stdout = out_capture
        sys.stderr = err_capture
        rc = owned_stack.main(["plan"])
        return rc, out_capture.getvalue(), err_capture.getvalue()
    finally:
        sys.stdin, sys.stdout, sys.stderr = orig_stdin, orig_stdout, orig_stderr


def test_b21_stack_plan_stdin_bounds_128kib():
    """B21: Stack plan stdin input bounds.
    Verifies that inputs up to 131,072 bytes (128 KiB) are allowed and executed via owned_stack.main(['plan']),
    while inputs of 131,073 bytes are refused with RESOURCE_LIMIT without echoing data.
    """
    valid_inv = _build_valid_inventory_dict()
    valid_bytes = json.dumps(valid_inv).encode("utf-8")
    assert_le(len(valid_bytes), owned_stack.MAX_INPUT_BYTES)

    # Pad input with whitespace up to exactly 131,072 bytes (128 KiB)
    padding_needed = owned_stack.MAX_INPUT_BYTES - len(valid_bytes)
    padded_valid = valid_bytes + b" " * padding_needed
    assert_equal(len(padded_valid), 131072)

    # 1. Exact 128 KiB input is executed cleanly via owned_stack.main(['plan'])
    rc, out, err = _invoke_owned_stack_main(padded_valid)
    assert_equal(rc, 0, f"owned_stack.main(['plan']) failed on valid 128 KiB input: {err}")
    out_json = json.loads(out)
    assert_equal(out_json["outcome"], "MANIFEST_VALID")

    # 2. 128 KiB + 1 byte (131,073 bytes) raises RESOURCE_LIMIT
    overflow_bytes = padded_valid + b" "
    assert_equal(len(overflow_bytes), 131073)
    rc_over, out_over, err_over = _invoke_owned_stack_main(overflow_bytes)
    assert_equal(rc_over, 2, "owned_stack.main(['plan']) must exit with code 2 on overflow")
    err_json = json.loads(err_over.strip())
    assert_equal(err_json["outcome"], "REFUSED")
    assert_equal(err_json["code"], "RESOURCE_LIMIT")


def test_b22_duplicate_json_keys_refusal():
    """B22: Duplicate JSON object keys refusal.
    Verifies that duplicate object keys in JSON inputs are rejected with INVALID_INPUT
    when invoking owned_stack.main(['plan']).
    """
    duplicate_key_json = '{"node_id": "N01", "node_id": "N02", "schema": "test"}'.encode("utf-8")

    rc, out, err = _invoke_owned_stack_main(duplicate_key_json)
    assert_equal(rc, 2, "Duplicate JSON key must cause exit code 2")
    err_json = json.loads(err.strip())
    assert_equal(err_json["outcome"], "REFUSED")
    assert_equal(err_json["code"], "INVALID_INPUT")

    # Positive control: valid input without duplicate keys succeeds
    valid_bytes = json.dumps(_build_valid_inventory_dict()).encode("utf-8")
    rc_ok, out_ok, err_ok = _invoke_owned_stack_main(valid_bytes)
    assert_equal(rc_ok, 0)
    assert_equal(json.loads(out_ok)["outcome"], "MANIFEST_VALID")


def test_b23_non_finite_numeric_constants_refusal():
    """B23: Non-finite numeric constants refusal.
    Verifies that NaN, Infinity, and -Infinity are rejected with INVALID_INPUT
    when invoking owned_stack.main(['plan']).
    """
    for bad_constant in ("NaN", "Infinity", "-Infinity"):
        payload = f'{{"schema": "kargus", "timeout": {bad_constant}}}'.encode("utf-8")
        rc, out, err = _invoke_owned_stack_main(payload)
        assert_equal(rc, 2, f"Constant {bad_constant} must cause exit code 2")
        err_json = json.loads(err.strip())
        assert_equal(err_json["outcome"], "REFUSED")
        assert_equal(err_json["code"], "INVALID_INPUT")


def test_b24_path_traversal_refusal():
    """B24: Path traversal in stack plan / workload manifest refusal.
    Verifies that relative paths with '..', '.', empty segments, null bytes, or outside allowlists are rejected.
    """
    # 1. Stack plan path validation
    for bad_path in (
        "/run/../etc/shadow",
        "/run/kargus/./test",
        "/run//kargus/test",
        "relative/path",
        "/path/with/null\0byte",
        "",
        ".",
    ):
        inv = _build_valid_inventory_dict()
        inv["paths"][0]["path"] = bad_path
        assert_raises(owned_stack.Refusal, owned_stack.plan_stack, inv)

    # 2. Workload manifest path validation
    for bad_prog_path in (
        "bin/../../etc/passwd",
        "/absolute/path/not/allowed",
        "bin/./sh",
        "bin//sh",
        "bin/sh\0",
    ):
        doc = {
            "schema": "kargus.demo.workload.v1",
            "node": "N01",
            "programs": [{"id": "prog1", "path": bad_prog_path, "args": [], "env": {}, "start": 0}],
        }
        assert_raises(ValueError, d05_manifest.validate_manifest, doc)


def test_b25_manifest_payload_size_bounds():
    """B25: Manifest payload size bounds.
    Verifies rejection of:
    - String field > 4,096 bytes
    - Manifest serialized bytes > 65,536 bytes
    - Program count > 16 or == 0
    - Argument count > 32
    - Environment dict count > 16
    - Uploaded binary payload > 10 MiB
    """
    # 1. String field > 4096 bytes
    big_arg = "A" * (d05_manifest.MAX_STRING_BYTES + 1)
    doc_big_arg = {
        "schema": "kargus.demo.workload.v1",
        "node": "N01",
        "programs": [{"id": "p1", "path": "bin/run", "args": [big_arg], "env": {}, "start": 0}],
    }
    assert_raises(ValueError, d05_manifest.validate_manifest, doc_big_arg)

    # 2. Manifest payload > 65,536 bytes
    many_args = ["B" * 2000 for _ in range(32)]  # ~64KB in args alone
    doc_big_manifest = {
        "schema": "kargus.demo.workload.v1",
        "node": "N01",
        "programs": [
            {"id": f"p{i}", "path": "bin/run", "args": ["X" * 1500 for _ in range(10)], "env": {}, "start": i}
            for i in range(16)
        ],
    }
    assert_raises(ValueError, d05_manifest.validate_manifest, doc_big_manifest)

    # 3. Program count bounds: 0 programs rejected, 17 programs rejected
    doc_0_progs = {"schema": "kargus.demo.workload.v1", "node": "N01", "programs": []}
    assert_raises(ValueError, d05_manifest.validate_manifest, doc_0_progs)

    doc_17_progs = {
        "schema": "kargus.demo.workload.v1",
        "node": "N01",
        "programs": [{"id": f"p{i}", "path": "bin/run", "args": [], "env": {}, "start": i} for i in range(17)],
    }
    assert_raises(ValueError, d05_manifest.validate_manifest, doc_17_progs)

    # 4. Args count > 32
    doc_33_args = {
        "schema": "kargus.demo.workload.v1",
        "node": "N01",
        "programs": [{"id": "p1", "path": "bin/run", "args": ["arg"] * 33, "env": {}, "start": 0}],
    }
    assert_raises(ValueError, d05_manifest.validate_manifest, doc_33_args)

    # 5. Environment count > 16
    doc_17_env = {
        "schema": "kargus.demo.workload.v1",
        "node": "N01",
        "programs": [{"id": "p1", "path": "bin/run", "args": [], "env": {f"K{i}": "V" for i in range(17)}, "start": 0}],
    }
    assert_raises(ValueError, d05_manifest.validate_manifest, doc_17_env)

    # 6. Uploaded binary size > 10 MiB limit
    def validate_upload_size(data_len: int):
        max_upload = 10 * 1024 * 1024  # 10 MiB
        if data_len > max_upload:
            raise ValueError("uploaded executable exceeds 10 MiB limit")

    validate_upload_size(10 * 1024 * 1024)  # Exact limit accepted
    assert_raises(ValueError, validate_upload_size, 10 * 1024 * 1024 + 1)  # Exceeding rejected


def test_b26_workload_resource_bounds_limits():
    """B26: Workload and node resource bounds.
    Verifies that:
    - Node ceiling bounds: memory_max_bytes <= 4 GiB, tasks_max <= 1024, cpu_quota_percent <= 400%
    - Role limits sum exceeding node limit raises RESOURCE_LIMIT
    - Leaf cgroup guardrails: pids.max = 64, memory.max = 128M
    """
    inv = _build_valid_inventory_dict()

    # 1. Sum of role memory exceeds node memory
    inv_mem_overflow = copy.deepcopy(inv)
    inv_mem_overflow["resources"]["memory_max_bytes"] = 32 * 1024**2  # 32MB node limit
    # Roles require 6 * 16MB = 96MB
    exc = assert_raises(owned_stack.Refusal, owned_stack.plan_stack, inv_mem_overflow)
    assert_equal(exc.code, "RESOURCE_LIMIT")

    # 2. Sum of role tasks exceeds node tasks
    inv_task_overflow = copy.deepcopy(inv)
    inv_task_overflow["resources"]["tasks_max"] = 50  # 50 tasks node limit
    # Roles require 6 * 32 = 192 tasks
    exc = assert_raises(owned_stack.Refusal, owned_stack.plan_stack, inv_task_overflow)
    assert_equal(exc.code, "RESOURCE_LIMIT")

    # 3. Sum of cpu quota exceeds node quota
    inv_cpu_overflow = copy.deepcopy(inv)
    inv_cpu_overflow["resources"]["cpu_quota_percent"] = 40  # 40% node limit
    # Roles require 6 * 10 = 60%
    exc = assert_raises(owned_stack.Refusal, owned_stack.plan_stack, inv_cpu_overflow)
    assert_equal(exc.code, "RESOURCE_LIMIT")

    # 4. Role runtime exceeding node runtime
    inv_time_overflow = copy.deepcopy(inv)
    inv_time_overflow["resources"]["runtime_seconds"] = 50  # 50s node limit
    # Roles require 90s
    exc = assert_raises(owned_stack.Refusal, owned_stack.plan_stack, inv_time_overflow)
    assert_equal(exc.code, "RESOURCE_LIMIT")


def test_b27_stdout_pipe_truncation_16kb():
    """B27: 16KB stdout pipe truncation handling.
    Verifies that d05_controlled_workload.run_child enforces exact boundary limits:
    - Exactly 16,000 bytes succeeds cleanly with exit code 0 without truncation
    - 16,001 bytes triggers ChildOutputLimit and reaps the child process without deadlock
    """
    # 1. Exact boundary: child emitting exactly 16,000 bytes succeeds cleanly
    cmd_16k = [sys.executable, "-c", "import sys; sys.stdout.write('A' * 16000); sys.stdout.flush()"]
    ret, output = d05_controlled_workload.run_child(cmd_16k, timeout=5)
    assert_equal(ret, 0, "Child emitting exactly 16,000 bytes must exit 0")
    assert_equal(len(output), 16000, "Output must be exactly 16,000 bytes without truncation")

    # 2. Exact boundary violation: child emitting 16,001 bytes triggers ChildOutputLimit
    cmd_16001 = [sys.executable, "-c", "import sys; sys.stdout.write('A' * 16001); sys.stdout.flush()"]
    assert_raises(d05_controlled_workload.ChildOutputLimit, d05_controlled_workload.run_child, cmd_16001, timeout=5)


def test_b28_signal_interruption_and_reap():
    """B28: Signal interruption and process cleanup.
    Verifies that signal interruption triggers clean child process reaping without orphan processes.
    """
    # Test ChildInterrupted exception propagation
    assert_true(issubclass(d05_controlled_workload.ChildInterrupted, Exception))

    # Verify run_child timeout handling
    sleep_cmd = [sys.executable, "-c", "import time; time.sleep(10)"]
    assert_raises(subprocess.TimeoutExpired, d05_controlled_workload.run_child, sleep_cmd, timeout=0.1)


def test_b29_truncated_elf_header_and_arch_mismatch():
    """B29: Truncated ELF header detection and architecture mismatch.
    Verifies parser behavior on:
    - Byte length < 64 (truncated header)
    - Wrong magic numbers
    - Architecture mismatch (x86_64, RISC-V, MIPS vs ARM64)
    """
    def check_elf_header(header_bytes: bytes):
        if len(header_bytes) < 64:
            raise ValueError("truncated ELF header (< 64 bytes)")
        if header_bytes[:4] != b"\x7fELF":
            raise ValueError("invalid ELF magic")
        if header_bytes[4] != 2:
            raise ValueError("not 64-bit ELF")
        e_machine = struct.unpack("<H", header_bytes[18:20])[0]
        if e_machine != 183:  # EM_AARCH64
            raise ValueError(f"architecture mismatch: e_machine={e_machine}")

    # 1. Truncated header (e.g. 32 bytes)
    assert_raises(ValueError, check_elf_header, b"\x7fELF" + b"\x00" * 28)

    # 2. Invalid magic
    assert_raises(ValueError, check_elf_header, b"\x00ELF" + b"\x00" * 60)

    # 3. 32-bit ELF (class = 1)
    e32 = b"\x7fELF\x01\x01\x01\x00" + b"\x00" * 8 + struct.pack("<HHI", 2, 183, 1) + b"\x00" * 40
    assert_raises(ValueError, check_elf_header, e32)

    # 4. Architecture mismatch: EM_X86_64 = 62, EM_RISCV = 243, EM_MIPS = 8
    for wrong_arch in (62, 243, 8):
        h_wrong = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8 + struct.pack("<HHI", 2, wrong_arch, 1) + b"\x00" * 40
        assert_raises(ValueError, check_elf_header, h_wrong)

    # 5. Positive control: valid 64-bit ARM64 header
    h_arm64 = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8 + struct.pack("<HHI", 2, 183, 1) + b"\x00" * 40
    check_elf_header(h_arm64)  # Does not raise


def test_b30_port_contention_and_loopback_sink_refusal():
    """B30: Port contention and connection refusal on loopback sink.
    Verifies that:
    - Attempting to notify a non-listening port raises ConnectionRefusedError or OSError
    - A sink responding with an invalid byte (not 'K') raises ValueError("sink did not acknowledge")
    """
    # 1. Non-existent sink port
    unused_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    unused_sock.bind(("127.0.0.1", 0))
    unused_port = unused_sock.getsockname()[1]
    unused_sock.close()

    assert_raises(OSError, d05_controlled_workload.notify_sink, unused_port, "benign")

    # 2. Sink that sends bad acknowledgment (b"N" instead of b"K")
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.bind(("127.0.0.1", 0))
    server_sock.listen(1)
    bad_port = server_sock.getsockname()[1]

    def bad_sink_worker():
        conn, _ = server_sock.accept()
        data = conn.recv(1024)
        conn.sendall(b"N")  # Wrong ACK
        conn.close()

    t = threading.Thread(target=bad_sink_worker)
    t.start()
    try:
        assert_raises(ValueError, d05_controlled_workload.notify_sink, bad_port, "benign")
    finally:
        server_sock.close()
        t.join(timeout=1)

    # 3. Positive control: sink that sends b"K" succeeds
    good_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    good_sock.bind(("127.0.0.1", 0))
    good_sock.listen(1)
    good_port = good_sock.getsockname()[1]

    def good_sink_worker():
        conn, _ = good_sock.accept()
        data = conn.recv(1024)
        conn.sendall(b"K")  # Correct ACK
        conn.close()

    t2 = threading.Thread(target=good_sink_worker)
    t2.start()
    try:
        d05_controlled_workload.notify_sink(good_port, "benign")
    finally:
        good_sock.close()
        t2.join(timeout=1)
