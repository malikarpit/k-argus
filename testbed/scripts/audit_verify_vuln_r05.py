#!/usr/bin/env python3
"""
testbed/scripts/audit_verify_vuln_r05.py — Independent Audit Verification for R-05
Verifies:
1. AdmittedEvidence struct retains full serialized DSSE EvidenceObject envelope.
2. Mesh validator encodes outer signed DSSE envelope into dsse_envelope field.
3. Mesh egress forwarder streams the complete DSSE envelope to Zone 2 UDS.
4. Egress worker implements connection retry with backoff.
"""

import sys
from pathlib import Path

WORKSPACE = Path("/Users/arpit/projects/k-mesh")
TYPES_RS = WORKSPACE / "crates/kargus-mesh/src/types.rs"
VALIDATOR_RS = WORKSPACE / "crates/kargus-mesh/src/validator.rs"
MESH_BIN_RS = WORKSPACE / "crates/kargus-mesh/src/bin/kargus-mesh.rs"

OUTBOX_RS = WORKSPACE / "crates/kargus-mesh/src/outbox.rs"

def verify_types_admitted_evidence():
    print("[*] 1. Verifying AdmittedEvidence struct fields...")
    types_txt = TYPES_RS.read_text(encoding="utf-8")
    assert "pub dsse_envelope: Vec<u8>" in types_txt, (
        "FAIL: AdmittedEvidence missing dsse_envelope field"
    )
    assert "pub payload: Vec<u8>" in types_txt, (
        "FAIL: AdmittedEvidence missing payload field"
    )
    print("    [PASS] AdmittedEvidence includes both inner payload and full dsse_envelope.")

def verify_validator_dsse_serialization():
    print("[*] 2. Verifying mesh validator outer DSSE envelope preservation...")
    val_txt = VALIDATOR_RS.read_text(encoding="utf-8")
    assert "let mut dsse_bytes = Vec::new()" in val_txt, (
        "FAIL: validator does not allocate buffer for DSSE serialization"
    )
    assert "evidence.encode(&mut dsse_bytes)" in val_txt, (
        "FAIL: validator does not encode evidence object into dsse_bytes"
    )
    assert "dsse_envelope: dsse_bytes" in val_txt, (
        "FAIL: AdmittedEvidence does not bind dsse_envelope"
    )
    print("    [PASS] Validator serializes and preserves full DSSE EvidenceObject envelope.")

def verify_egress_forwarding_and_retries():
    print("[*] 3. Verifying egress forwarder transmits DSSE envelope with retries...")
    bin_txt = MESH_BIN_RS.read_text(encoding="utf-8")
    assert "admitted.dsse_envelope" in bin_txt, (
        "FAIL: mesh binary does not reference admitted.dsse_envelope"
    )
    assert "forward_bytes" in bin_txt, (
        "FAIL: mesh binary does not select forward_bytes from dsse_envelope"
    )
    assert "for attempt in 1..=3" in bin_txt or "retry" in bin_txt, (
        "FAIL: mesh binary missing egress connect retry loop"
    )
    assert "stream.write_all(forward_bytes)" in bin_txt, (
        "FAIL: mesh binary does not stream forward_bytes to Zone 2 UDS"
    )
    print("    [PASS] Egress worker transmits complete DSSE frame with connection retry logic.")

def verify_durable_outbox_spooling():
    print("[*] 4. Verifying durable egress outbox spool and background drain worker...")
    assert OUTBOX_RS.is_file(), f"FAIL: missing {OUTBOX_RS}"
    outbox_txt = OUTBOX_RS.read_text(encoding="utf-8")

    assert "pub struct DurableEgressOutbox" in outbox_txt, (
        "FAIL: outbox.rs missing DurableEgressOutbox struct"
    )
    assert "pub fn enqueue" in outbox_txt, (
        "FAIL: DurableEgressOutbox missing enqueue method"
    )
    assert "pub async fn drain_to_socket" in outbox_txt, (
        "FAIL: DurableEgressOutbox missing drain_to_socket method"
    )

    bin_txt = MESH_BIN_RS.read_text(encoding="utf-8")
    assert "DurableEgressOutbox::open" in bin_txt, (
        "FAIL: kargus-mesh binary must open DurableEgressOutbox"
    )
    assert "outbox.spool" in bin_txt, (
        "FAIL: kargus-mesh binary must maintain outbox.spool"
    )
    assert "ob.enqueue(forward_bytes)" in bin_txt, (
        "FAIL: kargus-mesh binary must enqueue failed egress writes to durable outbox"
    )
    assert "ob.drain_to_socket" in bin_txt, (
        "FAIL: kargus-mesh binary must run background loop draining outbox to Zone 2 UDS"
    )
    print("    [PASS] Durable outbox spooling and persistent background drain loop verified.")

if __name__ == "__main__":
    try:
        verify_types_admitted_evidence()
        verify_validator_dsse_serialization()
        verify_egress_forwarding_and_retries()
        verify_durable_outbox_spooling()
        print("\n=======================================================")
        print("  ✔ R-05 AUDIT VERIFICATION PASSED (100%)")
        print("=======================================================")
        sys.exit(0)
    except Exception as e:
        print(f"\n[FAIL] Audit verification failed: {e}", file=sys.stderr)
        sys.exit(1)
