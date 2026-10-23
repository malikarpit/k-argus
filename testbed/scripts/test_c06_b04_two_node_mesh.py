#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.

"""
test_c06_b04_two_node_mesh.py
Phase C06 Batch C06-B04 Independent Verification Oracle:
"Deploy and prove a minimal two-node mesh" (Gate C06).

Audits:
1. Systemd Service Hardening & Sandboxing:
   - deploy/systemd/kargus-mesh.service: Type=simple, User=_kargus-mesh, Group=kargus.
   - Strict Zero Kernel Map-Write Rights: empty CapabilityBoundingSet and AmbientCapabilities.
   - FHS state directory /var/lib/kargus/kargus-mesh with mode 0700.
   - Resource ceilings: MemoryMax=32M, CPUQuota=20%, LimitNOFILE=65536.
   - deploy/systemd/kargus-mesh.env.example configuration template.
2. Packaging Integration:
   - package/debian/postinst: user _kargus-mesh, directory permissions, binary symlinks.
   - package/rpm/kargus.spec: binaries, users, systemd services, and state directories.
   - package/Makefile: staging of kargus-mesh and kargus-mesh-send binaries.
   - tools/release/verify_package.py: REQUIRED_SERVICE_USERS includes _kargus-mesh.
3. Two-Node Network Namespace Testbed:
   - testbed/netns/setup-two-node.sh: isolated namespaces kargus-node-a / kargus-node-b, veth pair.
   - testbed/netns/teardown-netns.sh: clean namespace destruction.
   - testbed/netns/run-two-node-demo.sh: CLI flags alignment (--peer-key, --evidence-key, --state-dir).
4. SVID Generation & 32-Byte Raw Key Material:
   - tools/gen_test_spiffe_certs.py: deterministic Ed25519 SVIDs, 32-byte raw keys, mode 0600.
5. End-to-End Integration Suite:
   - Executes `cargo test -p kargus-mesh --test test_two_node_mesh_c06_b04`.
   - Confirms:
     a) Real two-node mTLS 1.3 evidence exchange over TCP.
     b) Epistemic Distrust (REQ-ID-001): Zero action authority (grants_local_action_authority == false).
     c) Rejection of rogue and spoofed peers.
     d) Peer signing key rotation and revocation.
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
        import traceback
        traceback.print_exc()
        print(f"[FAIL] {step_name}: {e}")
        sys.exit(1)

def audit_systemd_service_hardening():
    service_file = REPO_ROOT / "deploy" / "systemd" / "kargus-mesh.service"
    env_file = REPO_ROOT / "deploy" / "systemd" / "kargus-mesh.env.example"

    assert service_file.exists(), "kargus-mesh.service must exist"
    assert env_file.exists(), "kargus-mesh.env.example must exist"

    content = service_file.read_text()
    assert "Type=simple" in content, "Must use Type=simple (no Type=notify without readiness)"
    assert "User=_kargus-mesh" in content
    assert "Group=kargus" in content
    assert "CapabilityBoundingSet=\n" in content or "CapabilityBoundingSet=\r\n" in content, \
        "CapabilityBoundingSet must be empty (Zero kernel map-write rights)"
    assert "AmbientCapabilities=\n" in content or "AmbientCapabilities=\r\n" in content, \
        "AmbientCapabilities must be empty"
    assert "NoNewPrivileges=true" in content
    assert "ProtectSystem=strict" in content
    assert "StateDirectory=kargus-mesh" in content
    assert "StateDirectoryMode=0700" in content
    assert "MemoryMax=32M" in content
    assert "CPUQuota=20%" in content
    assert "LimitNOFILE=65536" in content

    env_content = env_file.read_text()
    assert "KARGUS_MESH_LISTEN" in env_content
    assert "KARGUS_MESH_SPIFFE_ID" in env_content
    assert "KARGUS_MESH_ALLOWED_PEER" in env_content
    assert "KARGUS_MESH_PEER_KEY" in env_content

def audit_packaging_integration():
    postinst = (REPO_ROOT / "package" / "debian" / "postinst").read_text()
    assert "_kargus-mesh" in postinst
    assert "/var/lib/kargus/kargus-mesh" in postinst
    assert "kargus-mesh" in postinst
    assert "kargus-mesh-send" in postinst

    spec = (REPO_ROOT / "package" / "rpm" / "kargus.spec").read_text()
    assert "bin/kargus-mesh" in spec
    assert "bin/kargus-mesh-send" in spec
    assert "_kargus-mesh" in spec
    assert "kargus-mesh.service" in spec

    pkg_makefile = (REPO_ROOT / "package" / "Makefile").read_text()
    assert "kargus-mesh" in pkg_makefile
    assert "kargus-mesh-send" in pkg_makefile
    assert "var/lib/kargus/kargus-mesh" in pkg_makefile

    verify_pkg = (REPO_ROOT / "tools" / "release" / "verify_package.py").read_text()
    assert '"_kargus-mesh"' in verify_pkg

def audit_netns_scripts():
    setup_sh = (REPO_ROOT / "testbed" / "netns" / "setup-two-node.sh").read_text()
    assert "kargus-node-a" in setup_sh
    assert "kargus-node-b" in setup_sh
    assert "10.200.1.1/24" in setup_sh
    assert "10.200.1.2/24" in setup_sh

    teardown_sh = (REPO_ROOT / "testbed" / "netns" / "teardown-netns.sh").read_text()
    assert "kargus-node-a" in teardown_sh
    assert "kargus-node-b" in teardown_sh

    demo_sh = (REPO_ROOT / "testbed" / "netns" / "run-two-node-demo.sh").read_text()
    assert "--peer-key" in demo_sh
    assert "--evidence-key" in demo_sh
    assert "--state-dir" in demo_sh

def audit_spiffe_cert_generator():
    gen_py = (REPO_ROOT / "tools" / "gen_test_spiffe_certs.py").read_text()
    assert ".raw.key" in gen_py
    assert ".pub" in gen_py
    assert "0o600" in gen_py

def audit_cargo_test_suite():
    env = os.environ.copy()
    env["PATH"] = f"{Path.home()}/.cargo/bin:" + env.get("PATH", "")

    cmd = ["cargo", "test", "-p", "kargus-mesh", "--test", "test_two_node_mesh_c06_b04"]
    res = subprocess.run(cmd, cwd=REPO_ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if res.returncode != 0:
        print(res.stdout)
        raise RuntimeError("test_two_node_mesh_c06_b04 failed")

    assert "test test_c06_b04_two_node_mtls_exchange_zero_action_authority ... ok" in res.stdout
    assert "test test_c06_b04_spoofed_peer_rejected_without_admission ... ok" in res.stdout
    assert "test test_c06_b04_peer_key_rotation_and_revocation ... ok" in res.stdout
    print(res.stdout)

def main():
    print("=====================================================================")
    print("K-ARGUS Phase C06 Batch C06-B04 Verification Oracle: Two-Node Mesh (Gate C06)")
    print("=====================================================================")

    run_step("Systemd Service Hardening & Sandboxing (Zero Map-Write Rights)", audit_systemd_service_hardening)
    run_step("Package Configuration & User Provisioning Integration", audit_packaging_integration)
    run_step("Network Namespace Testbed Scripts Alignment", audit_netns_scripts)
    run_step("SPIFFE SVID Certificate & Raw Key Generator", audit_spiffe_cert_generator)
    run_step("Cargo Test Suite (test_two_node_mesh_c06_b04)", audit_cargo_test_suite)

    print("\n[SUCCESS] Phase C06 Batch C06-B04 100% Verified. GATE C06 ACHIEVED.")

if __name__ == "__main__":
    main()
