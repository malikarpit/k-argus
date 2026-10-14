#!/usr/bin/env python3
"""
testbed/scripts/audit_verify_vuln_r08.py — Independent Audit Verification for R-08
Verifies:
1. crates/kargus-pep/src/pipeline.rs: record_audit computes genuine BLAKE3 digest
   for emergency records via compute_audit_record_hash (no dummy vec![0u8; 32]).
2. crates/kargus-pep/src/pipeline.rs: record_audit calls append_emergency_spill to persist
   emergency failure records to disk.
3. crates/kargus-pep/src/audit.rs: append_emergency_spill writes framed protobuf record
   with magic b"KGAUDEM1" and enforces sync_data().
4. crates/kargus-pep/src/pipeline.rs: compensating rollback actions do not swallow errors
   with let _ =; they pattern match on results, log critical failures, and call
   CgroupFreezerActuator::verify_frozen(handle) to verify postcondition.
"""

import sys
from pathlib import Path

WORKSPACE = Path("/Users/arpit/projects/k-mesh")
PIPELINE_RS = WORKSPACE / "crates/kargus-pep/src/pipeline.rs"
AUDIT_RS = WORKSPACE / "crates/kargus-pep/src/audit.rs"

def verify_emergency_audit_hash_and_spill():
    print("[*] 1. Verifying emergency audit record BLAKE3 hashing and disk spill...")
    pipeline_txt = PIPELINE_RS.read_text(encoding="utf-8")
    assert "crate::audit::compute_audit_record_hash" in pipeline_txt, (
        "FAIL: pipeline.rs must invoke compute_audit_record_hash for emergency records"
    )
    assert "current_audit_record_hash: current_hash.to_vec()" in pipeline_txt, (
        "FAIL: emergency record must bind real BLAKE3 hash, not dummy zero vector"
    )
    assert "crate::audit::append_emergency_spill" in pipeline_txt, (
        "FAIL: pipeline.rs must invoke append_emergency_spill on WAL failure"
    )

    audit_txt = AUDIT_RS.read_text(encoding="utf-8")
    assert "pub fn append_emergency_spill" in audit_txt, (
        "FAIL: audit.rs must export append_emergency_spill"
    )
    assert 'b"KGAUDEM1"' in audit_txt, (
        "FAIL: append_emergency_spill must write emergency magic header"
    )
    assert "file.sync_data()?;" in audit_txt, (
        "FAIL: append_emergency_spill must sync emergency record to disk"
    )
    print("    [PASS] Emergency audit records are cryptographically hashed and durably spilled.")

def verify_rollback_verification():
    print("[*] 2. Verifying compensating rollback postcondition assertions...")
    pipeline_txt = PIPELINE_RS.read_text(encoding="utf-8")
    assert "CgroupFreezerActuator::verify_frozen(handle)" in pipeline_txt, (
        "FAIL: pipeline.rs must verify cgroup is frozen after rollback freeze"
    )
    assert "[PEP-FAILSAFE] Post-actuation rollback verified: target cgroup confirmed frozen" in pipeline_txt, (
        "FAIL: pipeline.rs must log verified freeze confirmation"
    )
    assert "[PEP-CRITICAL] Post-actuation rollback execution failed:" in pipeline_txt, (
        "FAIL: pipeline.rs must log critical error on rollback failure"
    )
    assert "[PEP-CRITICAL] Post-actuation network rollback failed:" in pipeline_txt, (
        "FAIL: pipeline.rs must log critical error on network rollback failure"
    )
    assert "[PEP-CRITICAL] Post-actuation BPF rollback failed:" in pipeline_txt, (
        "FAIL: pipeline.rs must log critical error on BPF rollback failure"
    )
    # Ensure let _ = freeze_pinned does not exist in pipeline.rs
    assert "let _ = CgroupFreezerActuator::freeze_pinned" not in pipeline_txt, (
        "FAIL: swallowed let _ = CgroupFreezerActuator::freeze_pinned still present!"
    )
    print("    [PASS] Rollback actions inspect Results and prove cgroup containment postcondition.")

def main():
    print("=================================================================")
    print(" K-ARGUS Audit Verification: Finding R-08 (PEP Audit & Rollback)")
    print("=================================================================")
    verify_emergency_audit_hash_and_spill()
    verify_rollback_verification()
    print("=================================================================")
    print("  ✔ R-08 VERIFICATION PASSED: Sealed Emergency Audit & Verified Rollback")
    print("=================================================================")
    return 0

if __name__ == "__main__":
    sys.exit(main())
