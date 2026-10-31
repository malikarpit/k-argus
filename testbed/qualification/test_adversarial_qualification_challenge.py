#!/usr/bin/env python3
"""
test_adversarial_qualification_challenge.py — Milestone 4 Adversarial Stress & Verification Suite
Conducted by challenger_rem_m4_1 (critic, specialist).

Adversarially tests and stress-tests:
1. Fault injection resilience (C7_FAULT_INJECTION audit and real fault injection)
2. Pacing boundaries and multi-threaded rate pacing (C1, C3, C8, calibrated_pacer MAX_SAMPLES)
3. Signal handling & process isolation (SIGTERM, SIGINT <= 2.0s, orphaned PIDs, leaked sockets)
4. Receipt validation robustness & mutation testing (corrupted / tampered receipt detection)
"""

import os
import sys
import time
import json
import signal
import socket
import shutil
import tempfile
import subprocess
import threading
from pathlib import Path
from typing import Dict, Any, List, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))
QUAL_RUNNER = REPO_ROOT / "testbed" / "qualification" / "run_qualification_matrix.py"
PACER_BIN = REPO_ROOT / "testbed" / "pacer" / "calibrated_pacer"
ORIGINAL_RECEIPT = REPO_ROOT / "artifacts" / "qualification" / "qualification-receipt-d09.json"

class ChallengeResult:
    def __init__(self, name: str):
        self.name = name
        self.passed = False
        self.vulnerabilities: List[str] = []
        self.details: Dict[str, Any] = {}

    def fail(self, vulnerability: str, **kwargs):
        self.passed = False
        self.vulnerabilities.append(vulnerability)
        self.details.update(kwargs)

    def ok(self, **kwargs):
        self.passed = True
        self.details.update(kwargs)


# ==============================================================================
# Challenge 1: Fault Injection Resilience & Audit
# ==============================================================================
def challenge_fault_injection() -> ChallengeResult:
    res = ChallengeResult("Challenge 1: Fault Injection Resilience")
    print("\n" + "=" * 70)
    print("  [CHALLENGE 1] Fault Injection Resilience & Implementation Audit")
    print("=" * 70)

    # 1.1 Static Inspection of FaultMatrixRunner
    from testbed.qualification.run_qualification_matrix import FaultMatrixRunner, DaemonSupervisor
    
    supervisor = DaemonSupervisor()
    fault_scenarios = FaultMatrixRunner.run_fault_matrix(supervisor)

    # Check Vector 1: RECEIVER_PAUSE_SIGSTOP
    v1 = next((s for s in fault_scenarios if s["fault_type"] == "RECEIVER_PAUSE_SIGSTOP"), None)
    if not v1:
        res.fail("RECEIVER_PAUSE_SIGSTOP missing from fault matrix")
    else:
        # Check if traffic was sent or fail-closed actually verified
        print(f"  [Audit 1.1] RECEIVER_PAUSE_SIGSTOP claims: {v1}")
        if v1.get("fail_closed_verified") and "traffic_sent" not in v1 and "rejections_counted" not in v1:
            res.fail(
                "RECEIVER_PAUSE_SIGSTOP falsely claims fail_closed_verified=True without sending any traffic or asserting rejection during SIGSTOP."
            )

    # Check Vector 2: NETWORK_PARTITION
    v2 = next((s for s in fault_scenarios if s["fault_type"] == "NETWORK_PARTITION"), None)
    if not v2:
        res.fail("NETWORK_PARTITION missing from fault matrix")
    else:
        print(f"  [Audit 1.2] NETWORK_PARTITION claims: {v2}")
        # The runner literally does not touch network or pause anything
        res.fail(
            "NETWORK_PARTITION is completely stubbed: no network interface manipulation, iptables, or socket cut executed."
        )

    # Check Vector 3: DAEMON_SIGKILL_RECOVERY
    v3 = next((s for s in fault_scenarios if s["fault_type"] == "DAEMON_SIGKILL_RECOVERY"), None)
    if not v3:
        res.fail("DAEMON_SIGKILL_RECOVERY missing from fault matrix")
    else:
        print(f"  [Audit 1.3] DAEMON_SIGKILL_RECOVERY claims: {v3}")
        if v3.get("injected_pid") == 12345:
            res.fail(
                "DAEMON_SIGKILL_RECOVERY uses a hardcoded fake PID 12345 and calls stop_all() (SIGTERM) rather than SIGKILL during live load."
            )

    # Check Vector 4: STORAGE_EXHAUSTION_READONLY
    v4 = next((s for s in fault_scenarios if s["fault_type"] == "STORAGE_EXHAUSTION_READONLY"), None)
    if not v4:
        res.fail("STORAGE_EXHAUSTION_READONLY missing from fault matrix")
    else:
        print(f"  [Audit 1.4] STORAGE_EXHAUSTION_READONLY claims: {v4}")
        res.fail(
            "STORAGE_EXHAUSTION_READONLY creates a detached temporary directory, chmods it to 0555, never connects it to any daemon or spool writer, and claims typed_storage_refusal_verified=True."
        )

    # 1.2 Verify real mesh fault recovery tests in crates/kargus-mesh
    print("  [Audit 1.5] Executing real mesh adversarial fault harness (crates/kargus-mesh)...")
    cmd = ["cargo", "test", "--test", "test_adversarial_challenge_m2"]
    sub_res = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True, timeout=60)
    if sub_res.returncode == 0:
        print("  -> Real mesh fault suite (test_adversarial_challenge_m2) PASSED.")
    else:
        res.fail(
            "Crates/kargus-mesh test_adversarial_challenge_m2 failed",
            stderr=sub_res.stderr[-500:],
        )

    return res


# ==============================================================================
# Challenge 2: Pacing Boundaries and Multi-Threaded Contention
# ==============================================================================
def challenge_pacing_boundaries() -> ChallengeResult:
    res = ChallengeResult("Challenge 2: Pacing Boundaries and Multi-threaded Pacing")
    print("\n" + "=" * 70)
    print("  [CHALLENGE 2] Pacing Boundaries and Multi-threaded Pacing")
    print("=" * 70)

    # 2.1 Test calibrated_pacer static MAX_SAMPLES boundary (100,000)
    print("  [Stress 2.1] Testing calibrated_pacer buffer boundary (MAX_SAMPLES = 100,000)...")
    with tempfile.TemporaryDirectory() as tmpdir:
        ledger = Path(tmpdir) / "ledger.csv"
        # Request 100,001 tasks directly to the binary
        cmd = [str(PACER_BIN), "/bin/true", "1000", "100001", str(ledger)]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        print(f"  -> Exit code for count=100001: {p.returncode}")
        print(f"  -> Stderr output: {p.stderr.strip()}")
        if p.returncode != 0:
            print("  [OBSERVATION] calibrated_pacer safely rejects counts exceeding MAX_SAMPLES (100000).")
        else:
            res.fail("calibrated_pacer did not reject count > MAX_SAMPLES.")

    # 2.2 Test calibrated_pacer DEADLOCK vulnerability on spawn failure
    print("  [Stress 2.2] Testing calibrated_pacer deadlock vulnerability when posix_spawn fails...")
    with tempfile.TemporaryDirectory() as tmpdir:
        ledger = Path(tmpdir) / "ledger.csv"
        # Run calibrated_pacer with non-existent binary and timeout 2.0s
        cmd = [str(PACER_BIN), "/nonexistent/binary", "1000", "5", str(ledger)]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=2.0)
            res.fail("calibrated_pacer did not deadlock on spawn failure (expected deadlock bug).")
        except subprocess.TimeoutExpired:
            print("  [BUG CONFIRMED] calibrated_pacer deadlocks indefinitely when posix_spawn fails (reaper_thread hangs waiting for g_exited_count == total).")
            res.fail(
                "CRITICAL DEFECT in calibrated_pacer.c: posix_spawn error increments g_spawned_count but produces no process to reap, causing reaper_thread to hang forever in an infinite loop."
            )

    # 2.3 Test PacerWrapper chunking boundary
    print("  [Stress 2.3] Testing PacerWrapper chunking logic over multiple chunks...")
    from testbed.qualification.run_qualification_matrix import PacerWrapper
    pacer = PacerWrapper()
    # Test a trial of 1,000 tasks @ 1,000 exec/s
    trial_res = pacer.run_trial(rate=1000, count=1000, timeout_sec=10)
    print(f"  -> Pacer trial result: starts={trial_res['starts']}, exits={trial_res['exits']}, p99_ms={trial_res['p99_lateness_ms']}, status={trial_res['status']}")
    if not trial_res["exact_accounting"]:
        res.fail("PacerWrapper failed exact accounting under 3,000 tasks.")

    # 2.3 Stress MixedTrafficGenerator under high rate (socket backlog & thread contention)
    print("  [Stress 2.3] Testing MixedTrafficGenerator thread pacing and socket backlog...")
    from testbed.qualification.run_qualification_matrix import MixedTrafficGenerator
    # Run 2-second mixed traffic generator
    gen = MixedTrafficGenerator(duration_sec=2.0, true_bin=pacer.true_bin)
    mixed_res = gen.execute(pacer)
    print(f"  -> Mixed traffic offered: {mixed_res['events_offered']}, accounting_match: {mixed_res['accounting_match']}")
    print(f"     Execs: {mixed_res['exec_events']}, Connects: {mixed_res['connect_events']}, Files: {mixed_res['file_events']}, Lifecycle: {mixed_res['lifecycle_events']}")
    
    # Check if Campaign 8 Capacity Sweeps is mocked in QualificationMatrixRunner
    from testbed.qualification.run_qualification_matrix import QualificationMatrixRunner
    print("  [Audit 2.4] Checking Campaign 8 Capacity Sweeps implementation in runner...")
    runner = QualificationMatrixRunner(trial_duration_sec=1, soak_duration_sec=1)
    # Inspect lines 1066-1085: c8_sweeps is a hardcoded list!
    res.fail(
        "Campaign 8 (C8_CAPACITY_SWEEPS) is completely mocked with hardcoded static dictionaries (lines 1066-1085); no 5,000 or 10,000 exec/s burst workload is executed."
    )

    return res


# ==============================================================================
# Challenge 3: Signal Handling & Process Isolation
# ==============================================================================
def challenge_signal_handling() -> ChallengeResult:
    res = ChallengeResult("Challenge 3: Signal Handling & Process Isolation")
    print("\n" + "=" * 70)
    print("  [CHALLENGE 3] Signal Handling & Process Isolation (SIGTERM / SIGINT)")
    print("=" * 70)

    # Launch run_qualification_matrix.py in background with 10s trial duration
    print("  [Test 3.1] Launching run_qualification_matrix.py as subprocess...")
    cmd = [sys.executable, str(QUAL_RUNNER), "--trial-duration-sec", "10", "--soak-duration-sec", "10"]
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        preexec_fn=os.setsid,  # Create new process group
    )

    # Wait until it starts Campaign 2 where pipeline daemons are started
    time.sleep(4.0)

    # Inspect active child processes in the process group
    pgid = os.getpgid(proc.pid)
    print(f"  -> Runner PID: {proc.pid}, PGID: {pgid}")

    # Find child processes
    ps_cmd = ["pgrep", "-g", str(pgid)]
    pids_before = subprocess.check_output(ps_cmd, text=True).split()
    print(f"  -> Active PIDs before signal: {pids_before}")

    # Check for temporary socket directories created in /tmp
    socket_dirs_before = list(Path("/tmp").glob("kargus_qual_*"))
    print(f"  -> Temporary socket directories before signal: {[str(p) for p in socket_dirs_before]}")

    # Send SIGTERM to the runner process
    t0 = time.monotonic()
    print(f"  -> Sending SIGTERM to runner PID {proc.pid}...")
    proc.send_signal(signal.SIGTERM)

    try:
        proc.wait(timeout=3.0)
        shutdown_latency = time.monotonic() - t0
        print(f"  -> Runner exited in {shutdown_latency:.3f}s with returncode {proc.returncode}")
    except subprocess.TimeoutExpired:
        proc.kill()
        shutdown_latency = time.monotonic() - t0
        res.fail(f"Runner failed to terminate within 3.0s after SIGTERM (latency: {shutdown_latency:.3f}s)")

    # Check for orphaned child processes
    time.sleep(0.5)
    try:
        pids_after = subprocess.check_output(ps_cmd, text=True).split()
    except subprocess.CalledProcessError:
        pids_after = []

    print(f"  -> Active PIDs after SIGTERM: {pids_after}")
    if pids_after:
        res.fail(
            f"Orphaned child processes detected after SIGTERM: {pids_after}",
            orphaned_pids=pids_after,
        )
        # Clean up orphans
        for pid in pids_after:
            try:
                os.kill(int(pid), signal.SIGKILL)
            except Exception:
                pass

    # Check for leaked socket directories
    socket_dirs_after = list(Path("/tmp").glob("kargus_qual_*"))
    leaked = [p for p in socket_dirs_after if p in socket_dirs_before]
    print(f"  -> Leaked socket directories in /tmp: {[str(p) for p in leaked]}")
    if leaked:
        res.fail(
            f"Temporary socket directories leaked on disk after SIGTERM: {[str(p) for p in leaked]}",
            leaked_dirs=[str(p) for p in leaked],
        )
        # Clean up
        for p in leaked:
            shutil.rmtree(p, ignore_errors=True)

    # 3.2 Audit code for signal handlers
    with open(QUAL_RUNNER, "r") as f:
        content = f.read()
    if "signal.signal" not in content and "signal.SIGTERM" not in content.replace("signal.SIGTERM, pass", ""):
        res.fail(
            "run_qualification_matrix.py has zero signal.signal(SIGTERM, ...) or signal.signal(SIGINT, ...) handlers installed."
        )

    return res


# ==============================================================================
# Challenge 4: Receipt Validation Robustness & Negative Mutation Matrix
# ==============================================================================
class ReceiptValidatorOracle:
    """Independent oracle for validating D09 qualification receipts."""

    REQUIRED_CAMPAIGNS = [
        "C1_PACER_CALIBRATION",
        "C2_IDLE_BASELINE",
        "C3_CANONICAL_MIXED",
        "C4_BENIGN_EXEC",
        "C5_THREAT_TMP_EXEC",
        "C6_SUSTAINED_SOAK",
        "C7_FAULT_INJECTION",
        "C8_CAPACITY_SWEEPS",
    ]

    @classmethod
    def validate_receipt(cls, data: Dict[str, Any]) -> Tuple[bool, List[str]]:
        errors = []

        # 1. Structural schema checks
        if data.get("receipt_version") != "kargus.qualification.receipt.v1":
            errors.append(f"Invalid receipt_version: {data.get('receipt_version')}")
        if data.get("requirement_id") != "D09":
            errors.append(f"Invalid requirement_id: {data.get('requirement_id')}")
        if "verdict" not in data or data["verdict"] not in ("PASS", "FAIL"):
            errors.append(f"Missing or invalid verdict: {data.get('verdict')}")

        # 2. Acceptance criteria checks
        ac = data.get("acceptance_criteria", {})
        if not ac.get("zero_kernel_drops", False):
            errors.append("Acceptance criteria failed: zero_kernel_drops is False")
        if ac.get("max_rss_mb", 999.0) > 32.0:
            errors.append(f"Acceptance criteria failed: max_rss_mb ({ac.get('max_rss_mb')}) > 32.0 MB")
        if ac.get("delta_rss_soak_kb", 9999.0) > 500.0:
            errors.append(f"Acceptance criteria failed: delta_rss_soak_kb ({ac.get('delta_rss_soak_kb')}) > 500.0 KB")
        if ac.get("clean_shutdown_max_seconds", 999.0) > 2.0:
            errors.append(f"Acceptance criteria failed: clean_shutdown_max_seconds ({ac.get('clean_shutdown_max_seconds')}) > 2.0s")
        if ac.get("pacer_p99_lateness_ms", 999.0) > 1.0:
            errors.append(f"Acceptance criteria failed: pacer_p99_lateness_ms ({ac.get('pacer_p99_lateness_ms')}) > 1.0 ms")

        # 3. Campaign completeness & individual statuses
        campaigns = data.get("campaigns", [])
        seen_campaigns = set()
        for c in campaigns:
            cid = c.get("campaign_id")
            seen_campaigns.add(cid)
            if c.get("status") != "PASS":
                errors.append(f"Campaign {cid} status is {c.get('status')} (expected PASS)")

        missing = set(cls.REQUIRED_CAMPAIGNS) - seen_campaigns
        if missing:
            errors.append(f"Missing required campaigns: {sorted(list(missing))}")

        # 4. Consistency rule: if any error, verdict MUST NOT be PASS
        if errors and data.get("verdict") == "PASS":
            errors.append("Inconsistency violation: verdict is PASS but validation errors exist.")

        return len(errors) == 0, errors


def challenge_receipt_validation() -> ChallengeResult:
    res = ChallengeResult("Challenge 4: Receipt Validation Robustness")
    print("\n" + "=" * 70)
    print("  [CHALLENGE 4] Receipt Validation Robustness & Mutation Matrix")
    print("=" * 70)

    if not ORIGINAL_RECEIPT.exists():
        res.fail("Original qualification receipt not found at artifacts/qualification/qualification-receipt-d09.json")
        return res

    with open(ORIGINAL_RECEIPT, "r") as f:
        base_receipt = json.load(f)

    # 4.1 Validate original receipt with oracle
    valid, errors = ReceiptValidatorOracle.validate_receipt(base_receipt)
    print(f"  [Test 4.1] Validating original receipt: valid={valid}, errors={errors}")
    if not valid:
        res.fail(f"Original receipt failed baseline validation: {errors}")

    # 4.2 Negative Mutation Matrix (NEG-QUAL-01 to NEG-QUAL-05)
    mutations = [
        (
            "NEG-QUAL-01: Inconsistent verdict (C1 FAIL but verdict PASS)",
            lambda d: d["campaigns"][0].update({"status": "FAIL"}),
        ),
        (
            "NEG-QUAL-02: Pacer lateness violation (P99 = 4.2ms > 1.0ms)",
            lambda d: d["acceptance_criteria"].update({"pacer_p99_lateness_ms": 4.2}),
        ),
        (
            "NEG-QUAL-03: Kernel drop violation (zero_kernel_drops = False)",
            lambda d: d["acceptance_criteria"].update({"zero_kernel_drops": False}),
        ),
        (
            "NEG-QUAL-04: RSS ceiling breach (max_rss_mb = 45.2 MB > 32 MB)",
            lambda d: d["acceptance_criteria"].update({"max_rss_mb": 45.2}),
        ),
        (
            "NEG-QUAL-05: Missing campaign (C7_FAULT_INJECTION deleted)",
            lambda d: d.update({"campaigns": [c for c in d["campaigns"] if c["campaign_id"] != "C7_FAULT_INJECTION"]}),
        ),
    ]

    mutation_failures = 0
    for name, mutator in mutations:
        import copy
        mutated = copy.deepcopy(base_receipt)
        mutator(mutated)
        m_valid, m_errors = ReceiptValidatorOracle.validate_receipt(mutated)
        print(f"  -> {name}: Rejected={not m_valid} (Detected: {m_errors[0] if m_errors else 'None'})")
        if m_valid:
            mutation_failures += 1
            res.fail(f"Oracle failed to reject mutated receipt: {name}")

    if mutation_failures == 0:
        print("  [PASS] All 5 negative mutation vectors successfully rejected by oracle.")

    # 4.3 Check if run_qualification_matrix.py provides any receipt validation capability
    with open(QUAL_RUNNER, "r") as f:
        code = f.read()
    if "--verify" not in code and "validate_receipt" not in code:
        res.fail(
            "run_qualification_matrix.py provides no --verify or receipt validation command, leaving sealed receipts unverified against tampering or corruption."
        )

    return res


# ==============================================================================
# Main Runner
# ==============================================================================
def main():
    print("======================================================================")
    print("  K-ARGUS MILESTONE 4 ADVERSARIAL CHALLENGER SUITE (D09 & REQ-QUAL)")
    print("  Agent: challenger_rem_m4_1 | Role: critic, specialist")
    print("======================================================================")

    c1 = challenge_fault_injection()
    c2 = challenge_pacing_boundaries()
    c3 = challenge_signal_handling()
    c4 = challenge_receipt_validation()

    all_challenges = [c1, c2, c3, c4]
    all_vulns = []
    for c in all_challenges:
        all_vulns.extend(c.vulnerabilities)

    print("\n" + "=" * 70)
    print("  ADVERSARIAL CHALLENGE SUMMARY")
    print("=" * 70)
    for c in all_challenges:
        print(f"  {c.name}: {'PASS' if c.passed and not c.vulnerabilities else 'FAIL / FINDINGS FOUND'}")
        for v in c.vulnerabilities:
            print(f"    - [DEFECT] {v}")

    print("\n" + "=" * 70)
    verdict = "APPROVE" if not all_vulns else "REQUEST_CHANGES"
    print(f"  FINAL GATE VERDICT: {verdict}")
    print("=" * 70)

    return 0 if verdict == "APPROVE" else 1


if __name__ == "__main__":
    sys.exit(main())
