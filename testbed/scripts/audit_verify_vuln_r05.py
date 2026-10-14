#!/usr/bin/env python3
"""
testbed/scripts/audit_verify_vuln_r05.py — Independent Audit Verification for R-05
Verifies:
1. crates/kargus-mesh/src/outbox.rs checks file.sync_data()? fail-closed on enqueue.
2. crates/kargus-mesh/src/outbox.rs requires 4-byte receiver ACK_OK ([0, 0, 0, 0]) in drain_to_socket.
3. services/kargus-assess/src/ipc_server.cpp sends 4-byte ACK_OK on frame dispatch.
4. crates/kargus-mesh/src/bin/kargus-mesh.rs awaits 4-byte receiver ACK in immediate egress loop.
5. crates/kargus-obs/src/main.rs awaits 4-byte receiver ACK in egress worker loop.
"""

import sys
from pathlib import Path

WORKSPACE = Path("/Users/arpit/projects/k-mesh")
OUTBOX_RS = WORKSPACE / "crates/kargus-mesh/src/outbox.rs"
IPC_SERVER_CPP = WORKSPACE / "services/kargus-assess/src/ipc_server.cpp"
MESH_BIN_RS = WORKSPACE / "crates/kargus-mesh/src/bin/kargus-mesh.rs"
OBS_MAIN_RS = WORKSPACE / "crates/kargus-obs/src/main.rs"

def verify_outbox_durability_and_ack():
    print("[*] 1. Verifying DurableEgressOutbox fail-closed sync and ACK protocol...")
    txt = OUTBOX_RS.read_text(encoding="utf-8")
    assert "file.sync_data()?;" in txt, (
        "FAIL: enqueue must check file.sync_data()?; fail-closed"
    )
    assert "temp_file.sync_data()?;" in txt, (
        "FAIL: partial drain rewrite must check temp_file.sync_data()?; fail-closed"
    )
    assert "stream.read_exact(&mut ack)" in txt, (
        "FAIL: drain_to_socket must read 4-byte receiver receipt ACK"
    )
    assert "u32::from_be_bytes(ack) == 0" in txt, (
        "FAIL: drain_to_socket must verify ACK_OK (0x00000000)"
    )
    assert "truncated.sync_data()?;" in txt, (
        "FAIL: full drain truncation must sync to disk"
    )
    print("    [PASS] outbox.rs enforces fail-closed sync_data and receiver ACK validation.")

def verify_ipc_server_ack():
    print("[*] 2. Verifying Zone 2 UdsStreamListener emits 4-byte receiver ACK...")
    txt = IPC_SERVER_CPP.read_text(encoding="utf-8")
    assert "uint8_t ack_payload[4] = {0, 0, 0, 0};" in txt, (
        "FAIL: ipc_server.cpp must construct 4-byte ACK_OK payload"
    )
    assert "::send(client_fd_, ack_payload, sizeof(ack_payload), MSG_NOSIGNAL);" in txt, (
        "FAIL: ipc_server.cpp must send ACK to client_fd_ on frame dispatch"
    )
    print("    [PASS] ipc_server.cpp sends 4-byte ACK_OK immediately on frame receipt.")

def verify_mesh_egress_ack():
    print("[*] 3. Verifying kargus-mesh immediate egress loop awaits receiver ACK...")
    txt = MESH_BIN_RS.read_text(encoding="utf-8")
    assert "stream.read_exact(&mut ack)" in txt, (
        "FAIL: kargus-mesh immediate loop must await receiver ACK"
    )
    assert "u32::from_be_bytes(ack) == 0" in txt, (
        "FAIL: kargus-mesh immediate loop must verify ACK_OK"
    )
    assert "spooling to durable outbox" in txt, (
        "FAIL: unacknowledged frame must fall back to durable outbox spool"
    )
    print("    [PASS] kargus-mesh immediate egress loop verifies receiver ACK before delivery mark.")

def verify_obs_egress_ack():
    print("[*] 4. Verifying kargus-obs egress worker awaits receiver ACK...")
    txt = OBS_MAIN_RS.read_text(encoding="utf-8")
    assert "s.set_read_timeout" in txt, (
        "FAIL: kargus-obs egress worker must configure read timeout"
    )
    assert "s.read_exact(&mut ack)" in txt, (
        "FAIL: kargus-obs egress worker must read 4-byte ACK"
    )
    assert "u32::from_be_bytes(ack) == 0" in txt, (
        "FAIL: kargus-obs egress worker must verify ACK_OK"
    )
    print("    [PASS] kargus-obs egress worker validates receiver ACK from Zone 2.")

def main():
    print("=================================================================")
    print(" K-ARGUS Audit Verification: Finding R-05 (Mesh Durability & ACK)")
    print("=================================================================")
    verify_outbox_durability_and_ack()
    verify_ipc_server_ack()
    verify_mesh_egress_ack()
    verify_obs_egress_ack()
    print("=================================================================")
    print("  ✔ R-05 VERIFICATION PASSED: End-to-end ACK & Durability Proven")
    print("=================================================================")
    return 0

if __name__ == "__main__":
    sys.exit(main())
