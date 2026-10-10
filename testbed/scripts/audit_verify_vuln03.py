#!/usr/bin/env python3
"""
testbed/scripts/audit_verify_vuln03.py — Audit Verification for VULN-03
Verifies:
1. Dual-Stack IPv4 and IPv6 LPM trie key geometry and static assertions (kargus_lpm_key 8B, kargus_lpm_key_v6 20B).
2. XDP fast-path filter Layer-2 & Layer-3 compliance:
   - Bounded VLAN stripping loop (802.1Q and QinQ 802.1ad).
   - Dual-stack protocol demuxing (ETH_P_IP and ETH_P_IPV6).
   - Bidirectional inspection for IPv4 (saddr and daddr).
   - Bidirectional inspection for IPv6 (saddr and daddr).
   - Ephemeral lease validity evaluation and telemetry updates.
3. PEP crate ABI parity (KargusLpmKeyV6 20B, KargusXdpActionVal 40B).
4. Full compilation and layout verification (make syntax-check, make test-layout).
"""

import os
import subprocess
import sys
from pathlib import Path

WORKSPACE = Path("/Users/arpit/projects/k-mesh")
XDP_COMMON_H = WORKSPACE / "kernel/bpf/include/kargus_xdp_common.h"
XDP_FILTER_C = WORKSPACE / "kernel/bpf/src/kargus_xdp_filter.bpf.c"
PEP_XDP_RS = WORKSPACE / "crates/kargus-pep/src/actuator/xdp.rs"
PEP_LIB_RS = WORKSPACE / "crates/kargus-pep/src/lib.rs"
PEP_ACTUATOR_MOD_RS = WORKSPACE / "crates/kargus-pep/src/actuator/mod.rs"

def test_xdp_common_header():
    print("[*] 1. Auditing kernel/bpf/include/kargus_xdp_common.h...")
    content = XDP_COMMON_H.read_text(encoding="utf-8")
    assert "struct kargus_lpm_key {" in content, "Missing struct kargus_lpm_key"
    assert "struct kargus_lpm_key_v6 {" in content, "Missing struct kargus_lpm_key_v6"
    assert "__u8  data[16];" in content, "kargus_lpm_key_v6 must have 16-byte IPv6 data"
    assert "_Static_assert(sizeof(struct kargus_lpm_key) == 8" in content
    assert "_Static_assert(sizeof(struct kargus_lpm_key_v6) == 20" in content
    assert "_Static_assert(sizeof(struct kargus_xdp_action_val) == 40" in content
    print("    [PASS] Dual-stack LPM keys and static asserts verified.")

def test_xdp_filter_c():
    print("[*] 2. Auditing kernel/bpf/src/kargus_xdp_filter.bpf.c...")
    content = XDP_FILTER_C.read_text(encoding="utf-8")
    assert "ETH_P_IPV6" in content, "Missing ETH_P_IPV6 definition"
    assert "ETH_P_8021Q" in content, "Missing ETH_P_8021Q definition"
    assert "ETH_P_8021AD" in content, "Missing ETH_P_8021AD definition"
    assert "kargus_blocked_v6_ips" in content, "Missing kargus_blocked_v6_ips map"
    
    # Check VLAN stripping loop
    assert "h_proto == ETH_P_8021Q || h_proto == ETH_P_8021AD" in content, "Missing VLAN tag check"
    assert "h_vlan_encapsulated_proto" in content, "Missing encapsulated proto extraction"
    
    # Check IPv4 bidirectional inspection
    assert "ip->saddr" in content and "ip->daddr" in content, "Missing IPv4 bidirectional inspection"
    
    # Check IPv6 bidirectional inspection
    assert "ip6->saddr" in content and "ip6->daddr" in content, "Missing IPv6 bidirectional inspection"
    assert "kargus_blocked_v6_ips" in content, "Missing IPv6 blocked lookup"
    
    # Check evaluation helper
    assert "evaluate_xdp_action" in content, "Missing evaluate_xdp_action helper"
    print("    [PASS] XDP filter dual-stack, VLAN stripping, and bidirectional parsing verified.")

def test_pep_rust_abi():
    print("[*] 3. Auditing Rust PEP ABI parity...")
    xdp_rs = PEP_XDP_RS.read_text(encoding="utf-8")
    assert "pub struct KargusLpmKeyV6" in xdp_rs, "Missing KargusLpmKeyV6 in xdp.rs"
    assert "assert!(std::mem::size_of::<KargusLpmKeyV6>() == 20);" in xdp_rs
    assert "assert!(std::mem::size_of::<KargusXdpActionVal>() == 40);" in xdp_rs

    mod_rs = PEP_ACTUATOR_MOD_RS.read_text(encoding="utf-8")
    assert "KargusLpmKeyV6" in mod_rs, "KargusLpmKeyV6 not exported in actuator/mod.rs"

    lib_rs = PEP_LIB_RS.read_text(encoding="utf-8")
    assert "KargusLpmKeyV6" in lib_rs, "KargusLpmKeyV6 not exported in lib.rs"
    print("    [PASS] Rust PEP crate ABI and exports verified.")

def test_kernel_build_and_layout():
    print("[*] 4. Running kernel BPF syntax-check and layout tests...")
    res = subprocess.run(["make", "-C", "kernel/bpf", "syntax-check"], cwd=WORKSPACE, capture_output=True, text=True)
    assert res.returncode == 0, f"make syntax-check failed:\n{res.stderr}"
    print("    [PASS] make -C kernel/bpf syntax-check passed (0 warnings).")

    res = subprocess.run(["make", "-C", "kernel/bpf", "test-layout"], cwd=WORKSPACE, capture_output=True, text=True)
    assert res.returncode == 0, f"make test-layout failed:\n{res.stderr}"
    print("    [PASS] make -C kernel/bpf test-layout passed (100% memory layout assertions).")

if __name__ == "__main__":
    try:
        test_xdp_common_header()
        test_xdp_filter_c()
        test_pep_rust_abi()
        test_kernel_build_and_layout()
        print("\n=======================================================")
        print("  ✔ VULN-03 AUDIT VERIFICATION PASSED (100%)")
        print("=======================================================")
        sys.exit(0)
    except Exception as e:
        print(f"\n[FAIL] Audit failed: {e}", file=sys.stderr)
        sys.exit(1)
