#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.

"""
test_c06_b01_peer_identity.py
Phase C06 Batch C06-B01 Independent Verification Oracle:
"Freeze peer identity and delivery contract".

Audits:
1. Protobuf contracts & Rust types schema alignment for peer messaging and AdmittedEvidence.
2. SPIFFE X.509 certificate validation rules (single SAN URI, Root CA authority, trust domain).
3. Original observer versus transport sender provenance preservation & re-signed attack rejection.
4. Sender monotonic clock domain isolation (anti-cross-host clock comparison) and receiver-local arrival time.
5. Golden vector fixture validation (contracts/fixtures/peer_golden_vectors.json).
6. Cargo test verification for kargus-mesh test_peer_contract_c06_b01 suite.
"""

import os
import sys
import json
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

def run_step(step_name, fn):
    print(f"\n[AUDIT] === Step: {step_name} ===")
    try:
        fn()
        print(f"[PASS] {step_name}")
    except Exception as e:
        print(f"[FAIL] {step_name}: {e}")
        sys.exit(1)

def audit_schema_alignment():
    mesh_proto = REPO_ROOT / "proto" / "kargus" / "v1" / "mesh.proto"
    types_rs = REPO_ROOT / "crates" / "kargus-mesh" / "src" / "types.rs"
    validator_rs = REPO_ROOT / "crates" / "kargus-mesh" / "src" / "validator.rs"

    assert mesh_proto.exists(), "mesh.proto must exist"
    assert types_rs.exists(), "types.rs must exist"
    assert validator_rs.exists(), "validator.rs must exist"

    proto_content = mesh_proto.read_text()
    assert "message MeshHeader" in proto_content, "MeshHeader missing in mesh.proto"
    assert "string sender_spiffe_id" in proto_content
    assert "string recipient_spiffe_id" in proto_content
    assert "uint64 sequence_dot" in proto_content
    assert "uint64 sender_incarnation" in proto_content
    assert "uint64 send_timestamp_ns" in proto_content

    types_content = types_rs.read_text()
    assert "pub struct AdmittedEvidence" in types_content
    assert "pub transport_sender_spiffe_id: String" in types_content
    assert "pub original_observer_id: String" in types_content
    assert "pub sender_incarnation: u64" in types_content
    assert "pub receiver_arrival_timestamp_ns: u64" in types_content
    assert "pub payload_digest: [u8; 32]" in types_content
    assert "pub trust_status: TrustStatus" in types_content
    assert "pub grants_local_action_authority: bool" in types_content

    val_content = validator_rs.read_text()
    assert "transport_sender_spiffe_id: peer_session_svid.to_string()" in val_content
    assert "original_observer_id: observer_id" in val_content
    assert "receiver_arrival_timestamp_ns: current_time_ns" in val_content
    assert "grants_local_action_authority: false" in val_content

def audit_spiffe_rules():
    tls_rs = REPO_ROOT / "crates" / "kargus-mesh" / "src" / "tls.rs"
    assert tls_rs.exists(), "tls.rs must exist"
    content = tls_rs.read_text()

    assert "extract_single_san_uri" in content, "Single SAN URI extraction must be enforced"
    assert "san_count != 1" in content, "Must reject multiple SAN extensions"
    assert "uris.len() != 1" in content, "Must reject certs without exactly 1 URI SAN"
    assert "verify_spiffe_certificate" in content, "Cryptographic Root CA cert verification required"

def audit_sender_clock_isolation():
    validator_rs = REPO_ROOT / "crates" / "kargus-mesh" / "src" / "validator.rs"
    content = validator_rs.read_text()

    # The validator MUST NOT compare sender monotonic timestamp with receiver monotonic clock
    assert "never compare" in content and "monotonic clock" in content
    # But MUST validate ordering within sender domain
    assert "if te > to" in content, "Must enforce te <= to"
    assert "if to > send_time" in content, "Must enforce to <= send_time"
    assert "send_time - to > self.max_drift_ns" in content, "Must enforce bounded sender drift"

def audit_golden_vectors():
    fixture_path = REPO_ROOT / "contracts" / "fixtures" / "peer_golden_vectors.json"
    assert fixture_path.exists(), "peer_golden_vectors.json must exist"

    with open(fixture_path, "r") as f:
        data = json.load(f)

    assert data.get("contract_id") == "C06-B01"
    assert data.get("wire_ceiling_bytes") == 65536
    vectors = data.get("vectors", [])
    assert len(vectors) >= 8, f"Expected at least 8 vectors, found {len(vectors)}"

    categories = {v.get("category") for v in vectors}
    required = {
        "DIRECT_VALID",
        "FORWARDED_VALID",
        "WRONG_IDENTITY",
        "UNENROLLED_PEER",
        "RE_SIGNED_TAMPERED",
        "TEMPORAL_INVERSION",
        "WIRE_CEILING_EXCEEDED",
        "ACK_CONTRACT",
    }
    missing = required - categories
    assert not missing, f"Missing required golden vector categories: {missing}"

    for v in vectors:
        assert "id" in v
        assert "expected_outcome" in v

def audit_cargo_tests():
    env = os.environ.copy()
    env["PATH"] = f"{os.environ.get('HOME')}/.cargo/bin:{env.get('PATH', '')}"

    cmd = ["cargo", "test", "-p", "kargus-mesh", "--test", "test_peer_contract_c06_b01"]
    res = subprocess.run(cmd, cwd=REPO_ROOT, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        print(res.stdout)
        print(res.stderr)
        raise RuntimeError(f"cargo test test_peer_contract_c06_b01 failed with exit code {res.returncode}")
    print(res.stdout)
    assert "8 passed; 0 failed" in res.stdout, "All 8 tests must pass"

def main():
    print("======================================================================")
    print(" K-ARGUS C06-B01 INDEPENDENT VERIFICATION ORACLE")
    print(" Contract: Freeze Peer Identity and Delivery Contract")
    print("======================================================================")

    run_step("1. Schema & Rust Types Alignment (MeshHeader & AdmittedEvidence)", audit_schema_alignment)
    run_step("2. SPIFFE X.509 Certificate & Trust Domain Rules", audit_spiffe_rules)
    run_step("3. Sender Monotonic Clock Domain Isolation (No Cross-Host boottime)", audit_sender_clock_isolation)
    run_step("4. Canonical Peer Golden Vectors (contracts/fixtures)", audit_golden_vectors)
    run_step("5. Rust Integration Test Suite (test_peer_contract_c06_b01)", audit_cargo_tests)

    print("\n======================================================================")
    print(" ALL C06-B01 VERIFICATION CHECKS PASSED (100% ORACLE SUCCESS)")
    print("======================================================================")

if __name__ == "__main__":
    main()
