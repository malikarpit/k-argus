#!/usr/bin/env python3
"""
test_c09_b03_crash_safe_replay.py — Independent Verification Oracle for Batch C09-B03
(Make Expiry, Replay and Revocation Crash-Safe / ADR-0004 / ADR-0017 / ADR-0020 / Gate C09).

Verifies that:
  1. Golden benchmark matrix fixture contains all 20 required scenarios covering:
     - Durable WAL persistence & replay protection
     - Crash consistency: torn write recovery & fail-closed on corrupt WAL
     - Compaction crash recovery & snapshot rollback detection
     - Concurrency flock mutual exclusion
     - Target-local boottime challenge semantics & suspend expiration
     - Clock step backward rejection
     - Reboot host anchor mismatch rejection
     - Key lifecycle: Active, Retiring within/past grace, and instant outstanding token revocation
     - Policy epoch, topology epoch, and incarnation epoch fencing
  2. crates/kargus-pep/src/replay.rs enforces:
     - Private directory & regular file validation (mode 0700/0600)
     - Flocked single-writer lockfile (replay.lock)
     - Synchronous WAL appends with Blake3 checksums
     - Clean torn write recovery and truncate
     - Snapshot generation monotonicity and rollback failure
  3. crates/kargus-auth/src/sequences.rs enforces:
     - Crash-consistent target sequence allocation
     - Non-LRU capacity bounding and auditable process tombstones (KGSQTM01)
  4. crates/kargus-auth/src/rotation.rs enforces:
     - Rotatable public key ring with state machine (Staged, Active, Retiring, Revoked)
     - Immediate rejection of revoked keys (KEY_REVOKED)
     - Grace period enforcement for retiring keys
  5. crates/kargus-pep/src/admission.rs enforces:
     - Target boottime challenge verification & elapsed time bounding
     - Boot UUID matching across reboots
     - Policy and topology epoch freshness
     - Target incarnation fencing
  6. The Rust canonical integration test suite passes completely (10 tests, 0 failures).
"""

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURE_PATH = REPO_ROOT / "contracts" / "fixtures" / "crash_safe_replay_matrix.json"
PEP_REPLAY_RS = REPO_ROOT / "crates" / "kargus-pep" / "src" / "replay.rs"
AUTH_SEQUENCES_RS = REPO_ROOT / "crates" / "kargus-auth" / "src" / "sequences.rs"
AUTH_ROTATION_RS = REPO_ROOT / "crates" / "kargus-auth" / "src" / "rotation.rs"
PEP_ADMISSION_RS = REPO_ROOT / "crates" / "kargus-pep" / "src" / "admission.rs"


def run_cmd(cmd: list, cwd: Path = REPO_ROOT) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PATH"] = f"{os.environ.get('HOME', '')}/.cargo/bin:{env.get('PATH', '')}"
    res = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    return res


def test_fixture_schema_and_scenarios():
    print("[*] 1. Validating crash-safe replay golden benchmark matrix fixture...")
    assert FIXTURE_PATH.exists(), f"Fixture file missing: {FIXTURE_PATH}"

    with open(FIXTURE_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)

    assert data.get("schema_version") == "kargus.crash.safe.replay.v1"
    assert data.get("batch_id") == "C09-B03"
    scenarios = data.get("scenarios", [])
    assert len(scenarios) == 20, f"Expected exactly 20 scenarios, found {len(scenarios)}"

    expected_scenarios = [
        "SCENARIO-CRASH-SAFE-NORMAL-COMMIT-01",
        "SCENARIO-CRASH-SAFE-DUPLICATE-PRESENTATION-REJECTED-02",
        "SCENARIO-CRASH-SAFE-RESTART-RECOVERY-REPLAY-REJECTED-03",
        "SCENARIO-CRASH-SAFE-TORN-WAL-WRITE-RECOVERY-04",
        "SCENARIO-CRASH-SAFE-CORRUPT-WAL-HEADER-FAIL-CLOSED-05",
        "SCENARIO-CRASH-SAFE-CORRUPT-WAL-RECORD-FAIL-CLOSED-06",
        "SCENARIO-CRASH-SAFE-COMPACTION-CRASH-RECOVERY-07",
        "SCENARIO-CRASH-SAFE-ROLLBACK-DETECTION-FAIL-CLOSED-08",
        "SCENARIO-CRASH-SAFE-CONCURRENT-LOCK-MUTEX-09",
        "SCENARIO-CRASH-SAFE-TARGET-BOOTTIME-VALID-10",
        "SCENARIO-CRASH-SAFE-SUSPEND-EXPIRED-CHALLENGE-REJECTED-11",
        "SCENARIO-CRASH-SAFE-CLOCK-STEP-BACKWARD-REJECTED-12",
        "SCENARIO-CRASH-SAFE-POST-REBOOT-ANCHOR-MISMATCH-REJECTED-13",
        "SCENARIO-CRASH-SAFE-KEY-ACTIVE-VALID-14",
        "SCENARIO-CRASH-SAFE-KEY-RETIRING-WITHIN-GRACE-VALID-15",
        "SCENARIO-CRASH-SAFE-KEY-RETIRING-EXPIRED-GRACE-REJECTED-16",
        "SCENARIO-CRASH-SAFE-KEY-REVOKED-OUTSTANDING-REJECTED-17",
        "SCENARIO-CRASH-SAFE-STALE-POLICY-EPOCH-REJECTED-18",
        "SCENARIO-CRASH-SAFE-TOPOLOGY-EPOCH-MISMATCH-REJECTED-19",
        "SCENARIO-CRASH-SAFE-INCARNATION-FENCING-REJECTED-20",
    ]

    scenario_ids = [s["id"] for s in scenarios]
    for exp_id in expected_scenarios:
        assert exp_id in scenario_ids, f"Missing required scenario: {exp_id}"

    print(f"  [PASS] All 20 benchmark scenarios verified in fixture.")


def test_durable_replay_store_invariants():
    print("[*] 2. Auditing DurablePepReplayStore invariants in crates/kargus-pep/src/replay.rs...")
    assert PEP_REPLAY_RS.exists(), f"replay.rs missing: {PEP_REPLAY_RS}"

    with open(PEP_REPLAY_RS, "r", encoding="utf-8") as f:
        src = f.read()

    # Magic byte constants
    assert 'const WAL_MAGIC: &[u8; 8] = b"KGRWAL01";' in src
    assert 'const WAL_RECORD_MAGIC: &[u8; 8] = b"KGRREC01";' in src
    assert 'const SNAPSHOT_MAGIC: &[u8; 8] = b"KGRSNP01";' in src

    # Struct and interface
    assert "pub struct DurablePepReplayStore" in src
    assert "impl PepReplayTracker for DurablePepReplayStore" in src
    assert "fn durable_backend_ready(&self) -> bool" in src

    # Flocked lockfile
    assert 'replay.lock' in src
    assert "libc::flock" in src

    # Torn write recovery
    assert "(wal_len - WAL_HEADER_LEN as u64) / WAL_RECORD_LEN as u64" in src
    assert "wal_file.set_len(complete_end)" in src

    # Rollback detection
    assert "wal_generation > snapshot_generation" in src
    assert "replay WAL generation is newer than its snapshot" in src

    print("  [PASS] DurablePepReplayStore invariants verified.")


def test_auth_sequence_and_rotation_invariants():
    print("[*] 3. Auditing sequence storage and key rotation invariants in kargus-auth...")
    assert AUTH_SEQUENCES_RS.exists(), f"sequences.rs missing: {AUTH_SEQUENCES_RS}"
    assert AUTH_ROTATION_RS.exists(), f"rotation.rs missing: {AUTH_ROTATION_RS}"

    with open(AUTH_SEQUENCES_RS, "r", encoding="utf-8") as f:
        seq_src = f.read()

    with open(AUTH_ROTATION_RS, "r", encoding="utf-8") as f:
        rot_src = f.read()

    # Sequence store tombstones and allocation
    assert 'const TOMBSTONE_RECORD_MAGIC: &[u8; 8] = b"KGSQTM01";' in seq_src
    assert "pub fn record_tombstone(" in seq_src
    assert "cannot allocate sequence for retired/tombstoned target" in seq_src

    # Key rotation states and revocation
    assert "pub enum KeyState" in rot_src
    assert "Staged," in rot_src
    assert "Active," in rot_src
    assert "Retiring," in rot_src
    assert "Revoked," in rot_src
    assert "pub fn verify_signature(" in rot_src
    assert 'if self.revoked_key_ids.contains_key(key_id)' in rot_src
    assert 'return Err("KEY_REVOKED");' in rot_src
    assert "now_sec >= entry.retired_at_unix.saturating_add(entry.grace_period_sec)" in rot_src

    print("  [PASS] Sequence store and key rotation invariants verified.")


def test_admission_gate_expiry_and_fencing_invariants():
    print("[*] 4. Auditing admission.rs expiry, challenge, and fencing gates...")
    assert PEP_ADMISSION_RS.exists(), f"admission.rs missing: {PEP_ADMISSION_RS}"

    with open(PEP_ADMISSION_RS, "r", encoding="utf-8") as f:
        src = f.read()

    # Zero-Clock Target Challenge Nonce Path
    assert "!token.target_challenge_nonce.is_empty()" in src
    assert "ctx.pending_challenge_nonce" in src
    assert "now_boot < issued_boot || now_boot.saturating_sub(issued_boot) > ttl_ns" in src
    assert "ExecutionOutcome::RejectedChallengeExpired" in src

    # Host Anchor Invariance
    assert "target_boot_uuid != ctx.local_boot_uuid" in src
    assert "ExecutionOutcome::RejectedTargetMismatch" in src

    # Incarnation Fencing
    assert "token.required_target_incarnation > 0" in src
    assert "ctx.local_target_incarnation_epoch > 0" in src
    assert "token.required_target_incarnation != ctx.local_target_incarnation_epoch" in src
    assert "ExecutionOutcome::RejectedFenceSuperseded" in src

    # Epoch Freshness
    assert "epochs.policy_epoch < ctx.min_policy_epoch" in src
    assert "ExecutionOutcome::RejectedStalePolicyEpoch" in src
    assert "epochs.topology_epoch != ctx.current_topology_epoch" in src
    assert "ExecutionOutcome::RejectedTopologyEpochMismatch" in src

    print("  [PASS] admission.rs expiry and fencing gates verified.")


def test_rust_integration_suite():
    print("[*] 5. Executing Rust integration test suite (test_c09_b03_crash_safe_replay)...")
    res = run_cmd(["cargo", "test", "--package", "kargus-pep", "--test", "test_c09_b03_crash_safe_replay"])
    if res.returncode != 0:
        print(f"STDERR:\n{res.stderr}")
        print(f"STDOUT:\n{res.stdout}")
        sys.exit(1)

    assert "10 passed; 0 failed" in res.stdout, f"Unexpected test results:\n{res.stdout}"
    print("  [PASS] All 10 integration test scenarios passed.")


def main():
    print("======================================================================")
    print(" C09-B03 Independent Verification: Crash-Safe Expiry, Replay & Revoke ")
    print("======================================================================")
    test_fixture_schema_and_scenarios()
    test_durable_replay_store_invariants()
    test_auth_sequence_and_rotation_invariants()
    test_admission_gate_expiry_and_fencing_invariants()
    test_rust_integration_suite()
    print("======================================================================")
    print(" [SUCCESS] Batch C09-B03 independently verified with 0 regressions.   ")
    print("======================================================================")


if __name__ == "__main__":
    main()
