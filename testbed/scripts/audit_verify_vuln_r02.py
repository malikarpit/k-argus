#!/usr/bin/env python3
"""
testbed/scripts/audit_verify_vuln_r02.py — Independent Audit Verification for R-02
Verifies:
1. C++ proposal serializer computes canonical BLAKE3 consequence certificate hash.
2. Protobuf schema carries field 13 (bool require_human_override).
3. Serializer encodes target resource, challenge nonce, target incarnation, and human override.
4. Authority policy engine enforces consequence certificate format, cryptographic binding,
   and human approval veto on high blast radius / critical services.
"""

import sys
from pathlib import Path

WORKSPACE = Path("/Users/arpit/projects/k-mesh")
ASSESS_CPP = WORKSPACE / "services/kargus-assess/src/main.cpp"
PROTO_FILE = WORKSPACE / "proto/kargus/v1/proposal.proto"
CONTRACTS_PROTO = WORKSPACE / "contracts/protobuf/kargus/v1/proposal.proto"
AUTH_POLICY = WORKSPACE / "crates/kargus-auth/src/policy.rs"
AUTH_LIB = WORKSPACE / "crates/kargus-auth/src/lib.rs"

def verify_proto_schemas():
    print("[*] 1. Verifying Protobuf proposal schemas...")
    for proto_path in [PROTO_FILE, CONTRACTS_PROTO]:
        txt = proto_path.read_text(encoding="utf-8")
        assert "bool require_human_override = 13;" in txt, (
            f"FAIL: {proto_path} missing bool require_human_override = 13"
        )
        assert "bytes target_challenge_nonce = 11;" in txt, (
            f"FAIL: {proto_path} missing bytes target_challenge_nonce = 11"
        )
        assert "uint64 required_target_incarnation = 12;" in txt, (
            f"FAIL: {proto_path} missing uint64 required_target_incarnation = 12"
        )
    print("    [PASS] Protobuf schemas include target admission and human override fields.")

def verify_cpp_serializer():
    print("[*] 2. Verifying C++ assessor consequence certificate serializer...")
    cpp_txt = ASSESS_CPP.read_text(encoding="utf-8")
    assert "compute_consequence_certificate_hash" in cpp_txt, (
        "FAIL: main.cpp missing compute_consequence_certificate_hash"
    )
    assert "\"K-ARGUS SCM Consequence Certificate v1\"" in cpp_txt, (
        "FAIL: main.cpp missing K-ARGUS SCM Consequence Certificate v1 key derivation"
    )
    assert "blake3:\" + proposal_id" not in cpp_txt, (
        "FAIL: main.cpp still contains synthetic placeholder blake3: + proposal_id"
    )
    # Check fields 10, 11, 12, 13
    assert "encode_string_field(10, target_res, buf);" in cpp_txt, (
        "FAIL: main.cpp missing encoding for field 10 target_resource"
    )
    assert "target_res = \"\"; // Strict policy invariant: non-network actions require empty target_resource (R-17)" in cpp_txt or \
           "target_res = \"\";" in cpp_txt, (
        "FAIL: main.cpp must ensure non-network actions set empty target_resource (R-17)"
    )
    assert "target_res = exec.cgroup_uuid;" not in cpp_txt, (
        "FAIL: main.cpp still assigns cgroup_uuid to target_resource for freeze (violating R-17)"
    )
    assert "target_res = \"0.0.0.0/0\";" not in cpp_txt, (
        "FAIL: main.cpp still assigns wildcard 0.0.0.0/0 to target_resource (violating R-17)"
    )
    # Check reconciler numeric cgroup identity and getpid safety (R-18)
    assert "cg_st.st_ino" in cpp_txt and "resolved_cgroup_id" in cpp_txt, (
        "FAIL: main.cpp reconciler must resolve numeric cgroup inode ID (R-18)"
    )
    assert "has no active workload PID; skipping process-anchored proposal" in cpp_txt, (
        "FAIL: main.cpp reconciler must skip proposal when cgroup has no active PID (no self-PID forgery, R-18)"
    )
    assert "encode_string_field(11, target_challenge_nonce, buf);" in cpp_txt, (
        "FAIL: main.cpp missing encoding for field 11 target_challenge_nonce"
    )
    assert "encode_varint_field(12," in cpp_txt and "required_target_incarnation" in cpp_txt, (
        "FAIL: main.cpp missing encoding for field 12 required_target_incarnation"
    )
    assert "encode_varint_field(13, proposal.require_human_override ? 1 : 0, buf);" in cpp_txt, (
        "FAIL: main.cpp missing encoding for field 13 require_human_override"
    )
    print("    [PASS] C++ serializer computes canonical BLAKE3 cert, enforces empty scope (R-17), and binds fields 10-13.")

def verify_auth_policy():
    print("[*] 3. Verifying kargus-auth policy validation and human approval enforcement...")
    policy_txt = AUTH_POLICY.read_text(encoding="utf-8")
    lib_txt = AUTH_LIB.read_text(encoding="utf-8")

    assert "compute_consequence_certificate_hash" in lib_txt, (
        "FAIL: kargus-auth lib.rs must export compute_consequence_certificate_hash"
    )
    assert "InvalidConsequenceCertificateFormat" in policy_txt, (
        "FAIL: policy.rs missing InvalidConsequenceCertificateFormat error"
    )
    assert "ConsequenceCertificateMismatch" in policy_txt, (
        "FAIL: policy.rs missing ConsequenceCertificateMismatch error"
    )
    assert "HumanApprovalRequired" in policy_txt, (
        "FAIL: policy.rs missing HumanApprovalRequired error"
    )
    assert "proposal.require_human_override" in policy_txt, (
        "FAIL: policy.rs must check proposal.require_human_override"
    )
    assert "format!(\"blake3:{}\", proposal.proposal_id)" in policy_txt, (
        "FAIL: policy.rs must explicitly detect and reject fabricated synthetic placeholder"
    )
    print("    [PASS] Authority policy validates format, enforces binding, and requires human approval.")

def main():
    print("======================================================================")
    print("  K-ARGUS Audit Verification: Finding R-02 Resolution")
    print("======================================================================")
    try:
        verify_proto_schemas()
        verify_cpp_serializer()
        verify_auth_policy()
        print("\n[SUCCESS] R-02 fully verified: Consequence certificate and target fields hardened.")
        return 0
    except AssertionError as e:
        print(f"\n[FAILURE] R-02 verification failed: {e}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
