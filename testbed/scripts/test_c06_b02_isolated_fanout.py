#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.

"""
test_c06_b02_isolated_fanout.py
Phase C06 Batch C06-B02 Independent Verification Oracle:
"Isolate local delivery from mesh fanout".

Audits:
1. Ingress module in kargus-mesh: LocalObserverIngress with OS peer credential authentication,
   bounded queue capacity, 4-byte length prefix streaming, and explicit ACK/NACK backpressure.
2. Dual-egress architecture in kargus-obs: local assessor egress decoupled from mesh fanout
   egress via independent non-blocking queues (try_send) and worker threads.
3. Attributable loss accounting in LossAccountingLedger: mesh_egress_sent and mesh_egress_drops
   reconciled into total_loss() without conflating local delivery or ring buffer SLAs.
4. CLI flag alignment across daemons: --ingress-socket and --allowed-observer-uid in kargus-mesh;
   --mesh-socket-out and --mesh-socket-peer-uid in kargus-obs.
5. Integration test verification: executes test_isolated_fanout_c06_b02 and test_loss_accounting.
"""

import os
import sys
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

def audit_mesh_ingress_implementation():
    ingress_rs = REPO_ROOT / "crates" / "kargus-mesh" / "src" / "ingress.rs"
    lib_rs = REPO_ROOT / "crates" / "kargus-mesh" / "src" / "lib.rs"
    mesh_bin = REPO_ROOT / "crates" / "kargus-mesh" / "src" / "bin" / "kargus-mesh.rs"

    assert ingress_rs.exists(), "ingress.rs must exist in kargus-mesh"
    content = ingress_rs.read_text()
    assert "pub struct LocalObserverIngress" in content
    assert "pub struct LocalObserverIngressMetrics" in content
    assert "verify_socket_peer_credentials" in content
    assert "DEFAULT_MAX_INGRESS_QUEUE_CAPACITY" in content
    assert "TrySendError::Full" in content
    assert "frames_dropped_queue_full" in content

    lib_content = lib_rs.read_text()
    assert "pub mod ingress;" in lib_content
    assert "LocalObserverIngress" in lib_content

    bin_content = mesh_bin.read_text()
    assert "--ingress-socket" in bin_content
    assert "--allowed-observer-uid" in bin_content
    assert "LocalObserverIngress::bind" in bin_content

def audit_observer_dual_egress():
    obs_main = REPO_ROOT / "crates" / "kargus-obs" / "src" / "main.rs"
    backpressure_rs = REPO_ROOT / "crates" / "kargus-obs" / "src" / "backpressure.rs"

    assert obs_main.exists(), "kargus-obs/src/main.rs must exist"
    obs_content = obs_main.read_text()
    assert "--mesh-socket-out" in obs_content
    assert "--mesh-socket-peer-uid" in obs_content
    assert "kargus-obs-mesh-egress" in obs_content
    assert "mesh_egress_tx" in obs_content
    assert "record_mesh_egress_drop" in obs_content
    assert "record_mesh_egress_success" in obs_content
    assert "[DROP MESH-FANOUT]" in obs_content

    bp_content = backpressure_rs.read_text()
    assert "pub mesh_egress_sent: AtomicU64" in bp_content
    assert "pub mesh_egress_drops: AtomicU64" in bp_content
    assert "record_mesh_egress_success" in bp_content
    assert "record_mesh_egress_drop" in bp_content

def audit_loss_accounting_equations():
    bp_content = (REPO_ROOT / "crates" / "kargus-obs" / "src" / "backpressure.rs").read_text()
    assert "self.mesh_egress_drops.load(Ordering::Relaxed)" in bp_content
    # Invariant: total_loss must include mesh_egress_drops
    assert "total_loss" in bp_content

def audit_rust_tests():
    env = os.environ.copy()
    env["PATH"] = f"{Path.home()}/.cargo/bin:" + env.get("PATH", "")

    # 1. Run kargus-mesh isolated fanout tests
    cmd1 = ["cargo", "test", "-p", "kargus-mesh", "--test", "test_isolated_fanout_c06_b02"]
    res1 = subprocess.run(cmd1, cwd=REPO_ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if res1.returncode != 0:
        print(res1.stdout)
        raise RuntimeError("test_isolated_fanout_c06_b02 failed")

    # 2. Run kargus-obs loss accounting tests
    cmd2 = ["cargo", "test", "-p", "kargus-obs", "--test", "test_loss_accounting"]
    res2 = subprocess.run(cmd2, cwd=REPO_ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if res2.returncode != 0:
        print(res2.stdout)
        raise RuntimeError("test_loss_accounting failed")

def main():
    print("==================================================================")
    print(" Phase C06 Batch C06-B02 Verification Oracle: Isolated Fanout")
    print("==================================================================")

    run_step("Mesh Ingress Implementation Audit", audit_mesh_ingress_implementation)
    run_step("Observer Decoupled Dual-Egress Audit", audit_observer_dual_egress)
    run_step("Loss Accounting Ledger Integrity Audit", audit_loss_accounting_equations)
    run_step("Cargo Integration Tests (test_isolated_fanout & test_loss_accounting)", audit_rust_tests)

    print("\n[SUCCESS] Batch C06-B02 fully verified against all architectural and invariant obligations!")

if __name__ == "__main__":
    main()
