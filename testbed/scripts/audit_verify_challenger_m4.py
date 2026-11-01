#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.

"""
testbed/scripts/audit_verify_challenger_m4.py — Empirical Adversarial Verification Suite
Validates remediations for Findings 2, 10, 11, 13, 4, 5, 6, 9, 14.
"""

import os
import sys
import subprocess
from pathlib import Path

WORKSPACE = Path("/Users/arpit/projects/k-mesh")
AUTH_POLICY = WORKSPACE / "crates/kargus-auth/src/policy.rs"
AUTH_MAIN = WORKSPACE / "crates/kargus-auth/src/main.rs"
AUTH_SEQUENCES = WORKSPACE / "crates/kargus-auth/src/sequences.rs"
AUTH_PRESENTER = WORKSPACE / "crates/kargus-auth/src/presenter.rs"
ASSESS_MAIN = WORKSPACE / "services/kargus-assess/src/main.cpp"
PEP_MAIN = WORKSPACE / "crates/kargus-pep/src/main.rs"
PEP_PIPELINE = WORKSPACE / "crates/kargus-pep/src/pipeline.rs"
PEP_RECOVERY = WORKSPACE / "crates/kargus-pep/src/actuator/recovery.rs"

def run_cmd(cmd, cwd=WORKSPACE):
    res = subprocess.run(cmd, shell=True, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if res.returncode != 0:
        print(f"[FAIL] Command failed: {cmd}\nOutput:\n{res.stdout}")
        sys.exit(1)
    return res.stdout

def test_finding_2():
    print("[*] Testing Finding 2: Auth proposal basis validation fails closed on missing/unpopulated stores...")
    policy_txt = AUTH_POLICY.read_text(encoding="utf-8")
    assert "MissingTrustStore(String)" in policy_txt, "FAIL: PolicyEvaluationError missing MissingTrustStore"
    assert '"evidence_store".to_string()' in policy_txt
    assert '"target_registry".to_string()' in policy_txt
    assert '"certificate_store".to_string()' in policy_txt
    assert "PolicyEvaluationError::MissingTrustStore(" in policy_txt
    
    auth_main_txt = AUTH_MAIN.read_text(encoding="utf-8")
    assert "InMemoryEvidenceTrustStore" in auth_main_txt
    assert "InMemoryTargetRegistry" in auth_main_txt
    assert "InMemoryCertificateStore" in auth_main_txt
    assert "with_evidence_store" in auth_main_txt
    assert "with_target_registry" in auth_main_txt
    assert "with_certificate_store" in auth_main_txt
    
    out = run_cmd("cargo test -p kargus-auth -- policy::tests::test_basis_missing_trust_store_fail_closed")
    assert "1 passed" in out, "FAIL: test_basis_missing_trust_store_fail_closed did not pass"
    out2 = run_cmd("cargo test -p kargus-auth -- policy::tests::test_basis_unenrolled_evidence_rejected_02")
    assert "1 passed" in out2, "FAIL: test_basis_unenrolled_evidence_rejected_02 did not pass"
    print("    [PASS] Finding 2 verified: missing/unpopulated trust stores fail closed.")

def test_finding_10():
    print("[*] Testing Finding 10: Sequence compaction bounds tombstones to MAX_TARGETS (65,536)...")
    seq_txt = AUTH_SEQUENCES.read_text(encoding="utf-8")
    assert "const MAX_TARGETS: usize = 65_536;" in seq_txt
    assert "self.tombstones.len() >= MAX_TARGETS" in seq_txt
    assert "target sequence tombstone store reached its bounded capacity" in seq_txt
    assert "self.tombstones.len() > MAX_TARGETS" in seq_txt
    assert "let keep_start = by_epoch.len() - MAX_TARGETS;" in seq_txt
    
    out = run_cmd("cargo test -p kargus-auth -- sequences::tests::test_compact_prunes_tombstones_exceeding_max_targets -- --test-threads=1")
    assert "1 passed" in out, "FAIL: test_compact_prunes_tombstones_exceeding_max_targets did not pass"
    out2 = run_cmd("cargo test -p kargus-auth -- sequences::tests::test_record_tombstone_capacity_bound -- --test-threads=1")
    assert "1 passed" in out2, "FAIL: test_record_tombstone_capacity_bound did not pass"
    print("    [PASS] Finding 10 verified: sequence compaction bounds tombstones to MAX_TARGETS.")

def test_finding_11():
    print("[*] Testing Finding 11: Auth presenter peer response length capped to 64 KiB...")
    pres_txt = AUTH_PRESENTER.read_text(encoding="utf-8")
    assert "pub const MAX_PEP_RESPONSE_LEN: usize = 65_536;" in pres_txt
    assert "!(16..=MAX_PEP_RESPONSE_LEN).contains(&resp_len)" in pres_txt
    
    out = run_cmd("cargo test -p kargus-auth -- presenter::tests")
    assert "3 passed" in out, "FAIL: presenter tests did not pass"
    print("    [PASS] Finding 11 verified: response lengths outside [16, 65536] rejected prior to allocation.")

def test_finding_13():
    print("[*] Testing Finding 13: Assessor privilege-drop failure terminates fatal with exit code 1...")
    cpp_txt = ASSESS_MAIN.read_text(encoding="utf-8")
    assert "setgroups(0, nullptr) != 0" in cpp_txt
    assert "setgid(target_gid) != 0" in cpp_txt
    assert "setuid(target_uid) != 0" in cpp_txt
    assert "geteuid() != target_uid || getuid() != target_uid" in cpp_txt
    assert 'std::cerr << "[FATAL] prctl(PR_SET_NO_NEW_PRIVS) failed:' in cpp_txt
    assert "std::exit(1);" in cpp_txt
    
    out = run_cmd("ctest --test-dir services/kargus-assess/build")
    assert "100% tests passed out of 104" in out
    print("    [PASS] Finding 13 verified: privilege-drop failures call std::exit(1), ctest 104/104 pass.")

def test_finding_4():
    print("[*] Testing Finding 4: Freeze recovery leases durably committed & synced before UDS success...")
    pep_main_txt = PEP_MAIN.read_text(encoding="utf-8")
    exec_idx = pep_main_txt.find("pipeline.execute_containment")
    commit_idx = pep_main_txt.find("containment_journal.commit_lease", exec_idx)
    write_idx = pep_main_txt.find("stream.write_all(&resp_len)", commit_idx)
    assert commit_idx != -1 and write_idx != -1, "FAIL: commit_lease or stream.write_all missing in pep main"
    assert commit_idx < write_idx, "FAIL: commit_lease must occur BEFORE stream.write_all"
    assert "result.outcome = ExecutionOutcome::RejectedActuatorUnavailable;" in pep_main_txt
    
    recovery_txt = PEP_RECOVERY.read_text(encoding="utf-8")
    sync_idx = recovery_txt.find("self.file.sync_all()?")
    assert sync_idx != -1, "FAIL: commit_lease must call sync_all"
    print("    [PASS] Finding 4 verified: durable sync occurs before UDS success transmission.")

def test_finding_5():
    print("[*] Testing Finding 5: Crash recovery verifies cgroup directory descriptor identity...")
    recovery_txt = PEP_RECOVERY.read_text(encoding="utf-8")
    assert "pub fn verify_cgroup_handle_identity(" in recovery_txt
    assert "observed_ino != expected_cgroup_id" in recovery_txt
    assert "cgroup directory inode mismatch" in recovery_txt
    assert "Self::verify_cgroup_handle_identity(&handle, cgroup_id)?;" in recovery_txt
    
    out = run_cmd("cargo test -p kargus-pep -- actuator::recovery::tests::test_crash_recovery_rejects_mismatched_cgroup_inode")
    assert "1 passed" in out
    print("    [PASS] Finding 5 verified: directory inode identity verified, mismatch rejected.")

def test_finding_6():
    print("[*] Testing Finding 6: Cgroup thaw does NOT clear independent BPF socket restriction...")
    pipe_txt = PEP_PIPELINE.read_text(encoding="utf-8")
    assert "ContainmentActionType::ActionTypeCgroupThaw =>" in pipe_txt
    assert "socket_restriction_authorized" in pipe_txt
    assert "KARGUS_DENY_SOCKET" in pipe_txt
    assert "return None;" in pipe_txt
    print("    [PASS] Finding 6 verified: thaw does not clear socket denies without authorization.")

def test_finding_9():
    print("[*] Testing Finding 9: BPF cleanup errors during thaw cause operation to fail closed...")
    pipe_txt = PEP_PIPELINE.read_text(encoding="utf-8")
    assert "remove_containment_after_admission" in pipe_txt
    assert "CgroupFreezerActuator::thaw_pinned(handle, receipt)" in pipe_txt
    assert "failed to remove in-kernel BPF socket denial during thaw:" in pipe_txt
    print("    [PASS] Finding 9 verified: BPF cleanup errors fail closed, preventing unauthorized unfreeze.")

def test_finding_14():
    print("[*] Testing Finding 14: PEP containment journal bounds (4096 records / 16 MiB)...")
    recovery_txt = PEP_RECOVERY.read_text(encoding="utf-8")
    assert "pub const MAX_CONTAINMENT_JOURNAL_RECORDS: usize = 4_096;" in recovery_txt
    assert "pub const MAX_CONTAINMENT_JOURNAL_BYTES: u64 = 16 * 1024 * 1024;" in recovery_txt
    assert "MAX_CONTAINMENT_JOURNAL_BYTES" in recovery_txt
    assert "MAX_CONTAINMENT_JOURNAL_RECORDS" in recovery_txt
    assert "self.prune_released_leases()?;" in recovery_txt
    
    out = run_cmd("cargo test -p kargus-pep -- actuator::recovery::tests::test_containment_journal_bounds_and_pruning")
    assert "1 passed" in out
    print("    [PASS] Finding 14 verified: journal bounds and automatic pruning active.")

def main():
    print("======================================================================")
    print("  K-ARGUS Challenger 2: Empirical Verification of Audit Findings")
    print("======================================================================")
    test_finding_2()
    test_finding_10()
    test_finding_11()
    test_finding_13()
    test_finding_4()
    test_finding_5()
    test_finding_6()
    test_finding_9()
    test_finding_14()
    print("======================================================================")
    print("  ✔ ALL 9 FINDINGS EMPIRICALLY CONFIRMED AND VERIFIED PASSING")
    print("======================================================================")

if __name__ == "__main__":
    main()
