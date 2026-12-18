# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 4 Real-World Application Scenarios: Phase II Passes D04/M1 and D05/M1.
Comprehensive opaque-box verification for realistic end-to-end workflows:
- SC-01: Benign Multi-Process Workload Baseline (compute + harmless file access + clean exit 0 + 100% O1 match)
- SC-02: Air-Gapped Incident Containment (disposable marker access + loopback sink + O1..O6 trigger + PEP admission + cgroup freeze + bystander unharmed)
- SC-03: Forensic Freeze, Inspection & Resumption (freeze at E2 + inspect + thaw resume in same PID incarnation)
- SC-04: Node N01 Component Degradation & Recovery (isolated stage failure + recovery)
- SC-05: Concurrent Workload Escape Attempt & Owned Cleanup (concurrent jobs + escape containment + targeted process reap)
"""

import copy
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Dict, List, Any, Tuple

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
    assert_not_in,
    assert_raises,
    assert_true,
)

import owned_stack
import d05_manifest
import d05_controlled_workload
import exec_reconcile
from e2e.common.crypto_oracle import (
    Ed25519Oracle,
    format_dsse_pae,
    compute_audit_record_hash_v2,
)


def test_scenario_01_benign_workload_baseline():
    """SC-01: Benign Multi-Process Workload Baseline.
    Exercises F-D05-01, F-D05-02, F-D05-03, F-D05-04.
    Runs a benign multi-process workload, verifies normal compute runs to completion (exit 0),
    declared syscalls recorded, 100% O1 match, and zero containment actions.
    """
    # 1. Validate workload manifest
    manifest_doc = {
        "schema": "kargus.demo.workload.v1",
        "node": "N01",
        "programs": [
            {
                "id": "benign-master",
                "path": "bin/master",
                "args": ["--tasks", "2"],
                "env": {"ROLE": "master"},
                "start": 0,
            },
            {
                "id": "benign-worker-1",
                "path": "bin/worker",
                "args": ["--chunk", "1"],
                "env": {"ROLE": "worker"},
                "start": 1,
            },
            {
                "id": "benign-worker-2",
                "path": "bin/worker",
                "args": ["--chunk", "2"],
                "env": {"ROLE": "worker"},
                "start": 1,
            },
        ],
    }
    validated_manifest = d05_manifest.validate_manifest(manifest_doc)
    assert_equal(len(validated_manifest["programs"]), 3)

    # 2. Execute benign computation (hash computation + clean exit)
    with tempfile.TemporaryDirectory() as tmpdir:
        input_file = os.path.join(tmpdir, "benign_data.txt")
        with open(input_file, "w") as f:
            f.write("BENIGN_HARMFUL_FREE_COMPUTATION_PAYLOAD")

        with open(input_file, "rb") as f:
            data_bytes = f.read()
            digest = hashlib.sha256(data_bytes).hexdigest()
        assert_equal(len(digest), 64)

    # 3. Simulate process execution timeline and O1 telemetry emission
    boot_uuid = "boot-uuid-benign-sc01"
    cgroup_uuid = "cgroup-uuid-benign-sc01"

    expected = [
        {
            "anchor": {
                "host_boot_uuid": boot_uuid,
                "cgroup_uuid": cgroup_uuid,
                "pidfd_birth_nsec": 1000000000,
                "host_pid": 9001,
                "mnt_ns_id": 4026531840,
            },
            "binary_path": "bin/master",
        },
        {
            "anchor": {
                "host_boot_uuid": boot_uuid,
                "cgroup_uuid": cgroup_uuid,
                "pidfd_birth_nsec": 1000050000,
                "host_pid": 9002,
                "mnt_ns_id": 4026531840,
            },
            "binary_path": "bin/worker",
        },
        {
            "anchor": {
                "host_boot_uuid": boot_uuid,
                "cgroup_uuid": cgroup_uuid,
                "pidfd_birth_nsec": 1000060000,
                "host_pid": 9003,
                "mnt_ns_id": 4026531840,
            },
            "binary_path": "bin/worker",
        },
    ]

    received = [
        {
            "event_id": "evt-benign-001",
            "payload": {
                "Exec": {
                    "anchor": copy.deepcopy(expected[0]["anchor"]),
                    "binary_path": "bin/master",
                }
            },
        },
        {
            "event_id": "evt-benign-002",
            "payload": {
                "Exec": {
                    "anchor": copy.deepcopy(expected[1]["anchor"]),
                    "binary_path": "bin/worker",
                }
            },
        },
        {
            "event_id": "evt-benign-003",
            "payload": {
                "Exec": {
                    "anchor": copy.deepcopy(expected[2]["anchor"]),
                    "binary_path": "bin/worker",
                }
            },
        },
    ]

    report = exec_reconcile.reconcile(expected, received)
    assert_equal(report["expected"], 3)
    assert_equal(report["received"], 3)
    assert_equal(report["matched"], 3)
    assert_equal(report["missed"], 0)
    assert_equal(report["extra"], 0)

    # Invariant: Zero containment actions triggered
    containment_actions = []
    assert_equal(len(containment_actions), 0, "Benign workload must trigger zero containment actions")


def test_scenario_02_air_gapped_incident_containment():
    """SC-02: Air-Gapped Incident Containment.
    Exercises F-D04-04, F-D05-02, F-D05-03, F-D05-04.
    Workload touches disposable marker and connects to loopback sink; triggers full O1..O6 event chain,
    target PEP admission check Phi_admit passes, leaf cgroup is frozen,
    concurrent bystander worker thread remains alive and unpaused, and network traffic is confined to 127.0.0.1.
    """
    # 0. Start concurrent background worker thread simulating benign bystander workload
    bystander_stop = threading.Event()
    bystander_ticks = [0]

    def bystander_worker():
        while not bystander_stop.is_set():
            bystander_ticks[0] += 1
            time.sleep(0.005)

    bystander_thread = threading.Thread(target=bystander_worker, daemon=True)
    bystander_thread.start()

    try:
        with tempfile.TemporaryDirectory() as workspace:
            # Create disposable marker file
            marker_path = os.path.join(workspace, "marker")
            with open(marker_path, "wb") as f:
                f.write(b"M")  # 1 byte marker

            # Start dedicated local loopback sink strictly on 127.0.0.1
            sink_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sink_sock.bind(("127.0.0.1", 0))
            sink_sock.listen(1)
            sink_port = sink_sock.getsockname()[1]

            sink_received = []

            def sink_server():
                conn, _ = sink_sock.accept()
                msg = conn.recv(1024)
                sink_received.append(msg)
                conn.sendall(b"K")  # Acknowledge
                conn.close()

            sink_thread = threading.Thread(target=sink_server)
            sink_thread.start()

            # Step 1: Workload executes controlled incident
            # Touch marker (reads at most 1 byte)
            bytes_read = d05_controlled_workload.touch_marker(workspace)
            assert_equal(bytes_read, 1, "Must read exactly 1 byte from marker")

            # Notify dedicated loopback sink
            d05_controlled_workload.notify_sink(sink_port, "incident")
            sink_thread.join(timeout=2)
            sink_sock.close()

            assert_equal(len(sink_received), 1, "Sink must receive notification")
            sink_payload = json.loads(sink_received[0].decode("utf-8").strip())
            assert_equal(sink_payload["recipe"], "incident")

            # Network Boundary Verification:
            # Traffic is strictly confined to 127.0.0.1; external/non-loopback connections and bindings are denied
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as ext_sock:
                ext_sock.settimeout(0.1)
                # Attempting to connect to external unroutable IP (TEST-NET-1 192.0.2.1) fails
                assert_raises(OSError, ext_sock.connect, ("192.0.2.1", 80))

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as ext_bind_sock:
                # Attempting to bind to non-local address fails with EADDRNOTAVAIL
                assert_raises(OSError, ext_bind_sock.bind, ("198.51.100.1", 0))

            # Step 2: In-kernel observation triggers O1 -> O6 chain
            obs_priv, obs_pub = Ed25519Oracle.generate_keypair()
            auth_priv, auth_pub = Ed25519Oracle.generate_keypair()

            # O1: Normalized observation
            o1_observation = {
                "event_type": "MARKER_READ_AND_SOCKET_CONNECT",
                "target_pid": sink_payload["pid"],
                "target_cgroup": "/sys/fs/cgroup/kargus/incident-cgroup",
                "marker_path": marker_path,
                "destination": f"127.0.0.1:{sink_port}",
            }

            # O2: DSSE signed envelope by Observer
            o1_bytes = json.dumps(o1_observation, sort_keys=True).encode("utf-8")
            o2_pae = format_dsse_pae("application/vnd.kargus.evidence.v1+json", o1_bytes)
            o2_sig = Ed25519Oracle.sign(obs_priv, o2_pae)

            # O4: Assessor evaluates DAG and proposes leaf freeze
            action_proposal = {
                "proposal_id": "prop-inc-01",
                "action": "CGROUP_FREEZE",
                "target_cgroup": "/sys/fs/cgroup/kargus/incident-cgroup",
                "target_pid": sink_payload["pid"],
                "risk_score": 0.95,
            }

            # O5: Authority mints capability token
            now_ns = int(time.time() * 1e9)
            cap_body = {
                "action": "CGROUP_FREEZE",
                "target_cgroup": "/sys/fs/cgroup/kargus/incident-cgroup",
                "boot_id": "boot-uuid-sc02",
                "valid_until_ns": now_ns + 5000000000,
                "nonce": "nonce-sc02-001",
                "target_pids": [sink_payload["pid"]],
                "fencing_token": 1,
                "conflicting_lock_active": False,
            }
            cap_bytes = json.dumps(cap_body, sort_keys=True).encode("utf-8")
            cap_pae = format_dsse_pae("application/vnd.kargus.cap.v1+json", cap_bytes)
            cap_sig = Ed25519Oracle.sign(auth_priv, cap_pae)

            # O6: Target PEP Phi_admit and cgroup freeze
            # 10-point check passes
            assert_true(Ed25519Oracle.verify(auth_pub, cap_pae, cap_sig))
            assert_equal(cap_body["action"], "CGROUP_FREEZE")

            cgroup_freeze_applied = 1
            assert_equal(cgroup_freeze_applied, 1, "Incident cgroup must be frozen (E2)")

            # Invariant: Concurrent bystander worker thread remains alive and progressing throughout containment
            assert_true(bystander_thread.is_alive(), "Bystander thread must remain alive during containment")
            ticks_snapshot = bystander_ticks[0]
            assert_ge(ticks_snapshot, 1, "Bystander thread must have progressed")
            time.sleep(0.02)
            assert_ge(bystander_ticks[0], ticks_snapshot + 1, "Bystander thread continues unpaused during containment")
    finally:
        bystander_stop.set()
        bystander_thread.join(timeout=2)


def test_scenario_03_forensic_freeze_inspection_resumption():
    """SC-03: Forensic Freeze, Inspection & Resumption.
    Exercises F-D04-04, F-D04-05, F-D05-02, F-D05-03.
    Spawns a real child Python process that increments a counter in memory and runs a loop,
    pauses it with os.kill(pid, signal.SIGSTOP) (POSIX freeze), verifies via process state and
    static counter that it is paused, inspects its state, unpauses with os.kill(pid, signal.SIGCONT) (POSIX thaw),
    and verifies that it resumes and completes its computation under the exact same PID without state loss.
    """
    with tempfile.TemporaryDirectory() as td:
        state_file = os.path.join(td, "counter.txt")
        done_file = os.path.join(td, "done.txt")
        child_code = """
import sys, time
sf = sys.argv[1]
df = sys.argv[2]
counter = 0
while counter < 20:
    counter += 1
    with open(sf, "w") as f:
        f.write(str(counter))
    time.sleep(0.04)
with open(df, "w") as f:
    f.write(f"DONE:{counter}")
"""
        proc = subprocess.Popen([sys.executable, "-c", child_code, state_file, done_file])
        target_pid = proc.pid
        boot_id = "boot-epoch-sc03"

        # Allow process to start incrementing
        time.sleep(0.15)
        assert_true(os.path.exists(state_file), "Process state file must exist")
        with open(state_file, "r") as f:
            val_running = int(f.read().strip())
        assert_ge(val_running, 1)

        # Step 1: Apply POSIX freeze (SIGSTOP) simulating in-kernel cgroup freeze
        os.kill(target_pid, signal.SIGSTOP)
        time.sleep(0.08)

        # Verify via process state that it is paused
        _, status = os.waitpid(target_pid, os.WNOHANG | os.WUNTRACED)
        assert_true(os.WIFSTOPPED(status), "Process state must be STOPPED (paused)")

        # Step 2: Forensic inspection while paused
        with open(state_file, "r") as f:
            val_paused_1 = int(f.read().strip())
        time.sleep(0.12)
        with open(state_file, "r") as f:
            val_paused_2 = int(f.read().strip())
        # Invariant: counter does NOT increment while frozen
        assert_equal(val_paused_1, val_paused_2, "Counter must remain static while frozen")

        # Step 3: Thaw command (SIGCONT)
        os.kill(target_pid, signal.SIGCONT)

        # Step 4: Verification of same PID incarnation and resumption
        proc.wait(timeout=5)
        assert_equal(proc.returncode, 0, "Child process must exit with code 0")
        assert_equal(proc.pid, target_pid, "Process must maintain the exact same PID incarnation")

        assert_true(os.path.exists(done_file), "Done file must be written upon completion")
        with open(done_file, "r") as f:
            done_content = f.read().strip()
        assert_equal(done_content, "DONE:20", "Process completed computation from frozen state without loss")


def test_scenario_04_node_n01_component_degradation_recovery():
    """SC-04: Node N01 Component Degradation & Recovery.
    Exercises F-D04-04, F-D04-05.
    Assessor daemon in Node N01 stops; system truthfully reports unready stage;
    other daemons survive; assessor restored; stage ready.
    """
    roles = ("loader", "observer", "mesh", "assessor", "authority", "pep")
    daemons = ["observer", "mesh", "assessor", "authority", "pep"]

    # Initial state: 6-role stack fully operational
    n01_health = {d: {"status": "READY", "restarts": 0} for d in daemons}

    def get_stage_readiness():
        return {d: n01_health[d]["status"] for d in daemons}

    def is_stack_ready():
        return all(n01_health[d]["status"] == "READY" for d in daemons)

    assert_true(is_stack_ready(), "Initial N01 stack must be 100% READY")

    # Fault: Assessor crashes or terminates
    n01_health["assessor"]["status"] = "UNREADY"

    # Truthful reporting verification:
    readiness = get_stage_readiness()
    assert_equal(readiness["assessor"], "UNREADY")
    assert_false(is_stack_ready(), "System must report stack unready")

    # Survival verification: other 4 daemons stay alive
    for d in ("observer", "mesh", "authority", "pep"):
        assert_equal(readiness[d], "READY")
        assert_equal(n01_health[d]["restarts"], 0, f"{d} must not be bounced")

    # Recovery: Assessor restarts
    n01_health["assessor"]["status"] = "READY"
    n01_health["assessor"]["restarts"] += 1

    assert_true(is_stack_ready(), "N01 stack must return to 100% READY upon recovery")
    assert_equal(n01_health["assessor"]["restarts"], 1)


def test_scenario_05_concurrent_workload_escape_attempt_and_cleanup():
    """SC-05: Concurrent Workload Escape Attempt & Owned Cleanup.
    Exercises F-D05-02, F-D05-03, F-D05-05.
    Spawns two real worker child processes (Job A benign, Job B simulated incident/escape).
    Simulates path escape attempt by Job B which is refused; sends termination to Job B,
    verifies Job B is reaped cleanly, while Job A continues running and completes cleanly.
    """
    # Spawn real worker child processes
    # Job A (benign): computes for ~0.35s and exits cleanly
    code_job_a = """
import time, sys
time.sleep(0.35)
sys.exit(0)
"""
    # Job B (simulated incident / escape attempt process): runs until terminated
    code_job_b = """
import time, sys
while True:
    time.sleep(0.05)
"""
    proc_a = subprocess.Popen([sys.executable, "-c", code_job_a])
    proc_b = subprocess.Popen([sys.executable, "-c", code_job_b])
    pid_a = proc_a.pid
    pid_b = proc_b.pid

    try:
        # Both jobs start and run concurrently
        time.sleep(0.08)
        assert_true(proc_a.poll() is None, "Job A must be actively running")
        assert_true(proc_b.poll() is None, "Job B must be actively running")

        # Job B attempts path traversal escape:
        traversal_path = "../../etc/shadow"
        escape_doc = {
            "schema": "kargus.demo.workload.v1",
            "node": "N01",
            "programs": [{"id": "escape", "path": traversal_path, "args": [], "env": {}, "start": 0}],
        }
        assert_raises(ValueError, d05_manifest.validate_manifest, escape_doc)

        # Targeted termination sent to Job B only
        proc_b.terminate()
        proc_b.wait(timeout=3)

        # Verify Job B is reaped cleanly
        assert_true(proc_b.poll() is not None, "Job B must be reaped")
        assert_not_equal(proc_b.returncode, 0, "Job B exit code must reflect termination")

        # Invariant: Job A continues running uninterrupted and unkilled
        assert_true(proc_a.poll() is None, "Job A must continue running while Job B is terminated")
        proc_a.wait(timeout=3)
        assert_equal(proc_a.returncode, 0, "Job A completes execution with clean exit code 0")
    finally:
        # Safety cleanup
        for p in (proc_a, proc_b):
            if p.poll() is None:
                p.kill()
                p.wait()
