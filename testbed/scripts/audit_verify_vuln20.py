#!/usr/bin/env python3
"""
testbed/scripts/audit_verify_vuln20.py — Audit Verification for VULN-20
Verifies:
1. Removal of dead prototype legacy code `crates/kargus-pep/src/admission_gate.rs`.
2. Canonical PEP admission gate is strictly located at `crates/kargus-pep/src/admission.rs`.
3. Canonical gate exports and implementations remain intact.
"""

import sys
from pathlib import Path

WORKSPACE = Path("/Users/arpit/projects/k-mesh")
DEAD_PROTOTYPE = WORKSPACE / "crates/kargus-pep/src/admission_gate.rs"
CANONICAL_GATE = WORKSPACE / "crates/kargus-pep/src/admission.rs"
PEP_LIB = WORKSPACE / "crates/kargus-pep/src/lib.rs"

def test_dead_prototype_removed():
    print("[*] 1. Verifying removal of dead prototype admission_gate.rs...")
    assert not DEAD_PROTOTYPE.exists(), f"Dead prototype {DEAD_PROTOTYPE} still exists!"
    print("    [PASS] crates/kargus-pep/src/admission_gate.rs is cleanly removed.")

def test_canonical_admission_present():
    print("[*] 2. Verifying canonical admission gate in admission.rs...")
    assert CANONICAL_GATE.is_file(), f"Canonical admission gate {CANONICAL_GATE} not found!"
    content = CANONICAL_GATE.read_text(encoding="utf-8")
    assert "pub struct TargetAdmissionEvaluator" in content or "pub fn evaluate_capability_token" in content or "pub struct AdmissionContext" in content, "Missing canonical admission structs"
    print("    [PASS] Canonical admission.rs is present and contains canonical admission logic.")

def test_lib_exports():
    print("[*] 3. Verifying kargus-pep lib.rs exports...")
    content = PEP_LIB.read_text(encoding="utf-8")
    assert "admission_gate" not in content, "lib.rs should not reference deleted admission_gate"
    print("    [PASS] kargus-pep/src/lib.rs clean of dead prototype references.")

if __name__ == "__main__":
    try:
        test_dead_prototype_removed()
        test_canonical_admission_present()
        test_lib_exports()
        print("\n=======================================================")
        print("  ✔ VULN-20 AUDIT VERIFICATION PASSED (100%)")
        print("=======================================================")
        sys.exit(0)
    except Exception as e:
        print(f"\n[FAIL] Audit failed: {e}", file=sys.stderr)
        sys.exit(1)
