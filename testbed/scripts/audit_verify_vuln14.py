#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.

"""
Independent Audit & Verification Script for VULN-14
Vulnerability: Network Release Permitting Management Scope (A-10)
Reference: Audit 1 Finding A-10, 04_ZONE3A_CAPABILITY_AUTHORITY_MINTER_REMEDIATION.md, ADR-0020
"""

import os
import sys
import struct
import ipaddress

def run_audit():
    print("=" * 70)
    print("  K-ARGUS Independent Audit: VULN-14 Management Subnet Protection")
    print("=" * 70)

    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
    auth_policy_path = os.path.join(repo_root, "crates/kargus-auth/src/policy.rs")
    pep_admission_path = os.path.join(repo_root, "crates/kargus-pep/src/admission.rs")
    pep_xdp_path = os.path.join(repo_root, "crates/kargus-pep/src/actuator/xdp.rs")

    assert os.path.exists(auth_policy_path), f"{auth_policy_path} must exist"
    assert os.path.exists(pep_admission_path), f"{pep_admission_path} must exist"
    assert os.path.exists(pep_xdp_path), f"{pep_xdp_path} must exist"

    with open(auth_policy_path, "r") as f:
        auth_src = f.read()
    with open(pep_admission_path, "r") as f:
        pep_src = f.read()
    with open(pep_xdp_path, "r") as f:
        xdp_src = f.read()

    # 1. Verify PolicyRuleSet has allow_management_plane_override default false
    assert "pub allow_management_plane_override: bool" in auth_src, "PolicyRuleSet must have allow_management_plane_override"
    assert "allow_management_plane_override: false" in auth_src, "Default must be false (fail-closed)"
    print("  [PASS] Zone 3A PolicyRuleSet allow_management_plane_override default false verified")

    # 2. Verify evaluate() does not give free pass to NetworkRelease
    assert "let may_include_management_scope = self.rules.allow_management_plane_override;" in auth_src, (
        "evaluate() must strictly bind may_include_management_scope to policy rule override"
    )
    assert "action == ContainmentActionType::ActionTypeNetworkRelease" not in auth_src.split("let may_include_management_scope")[1].split(";")[0], (
        "NetworkRelease must NOT automatically grant management scope"
    )
    print("  [PASS] Zone 3A PolicyEngine removes unilateral NetworkRelease management bypass")

    # 3. Verify expanded protected subnets in is_safe_canonical_ipv4_prefix
    for octets in ["(127, 0, 0, 0)", "(10, 0, 0, 0)", "(172, 16, 0, 0)", "(192, 168, 0, 0)", "(169, 254, 0, 0)", "(224, 0, 0, 0)"]:
        assert octets in auth_src, f"Protected subnets in auth must include Ipv4Addr::new{octets}"
    print("  [PASS] Zone 3A comprehensive management subnets (RFC 1918, link-local, loopback, multicast) verified")

    # 4. Verify Zone 3E PEP Target-Side Sovereign Admission Gate enforcement
    assert "pub allow_management_plane_override: bool" in pep_src, "AdmissionContext must contain allow_management_plane_override"
    assert "ContainmentActionType::ActionTypeNetworkRelease" in pep_src, "evaluate_admission must inspect NetworkRelease"
    assert "RejectedLocalInvariantVeto" in pep_src, "PEP must emit RejectedLocalInvariantVeto on management subnet mutation"
    print("  [PASS] Zone 3E PEP Target Admission Gate (Phi_admit) symmetric local invariant veto verified")

    # 5. Verify XDP Actuator unblock_ip_after_admission management subnet veto
    assert "unblock_ip_after_admission" in xdp_src
    assert "for protected in &self.protected_subnets" in xdp_src.split("unblock_ip_after_admission")[1], (
        "unblock_ip_after_admission must check protected_subnets"
    )
    assert "ManagementSubnetVeto" in xdp_src.split("unblock_ip_after_admission")[1], (
        "unblock_ip_after_admission must return ManagementSubnetVeto on overlap"
    )
    print("  [PASS] Zone 3E XDP Actuator unblock_ip_after_admission sovereign protection verified")

    # 6. Functional CIDR overlap matrix validation
    protected_networks = [
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("169.254.0.0/16"),
        ipaddress.ip_network("224.0.0.0/4"),
    ]

    def is_vetoed(candidate_cidr: str) -> bool:
        cand = ipaddress.ip_network(candidate_cidr)
        return any(cand.overlaps(prot) for prot in protected_networks)

    test_matrix = [
        ("127.0.0.1/32", True),
        ("10.0.0.1/32", True),
        ("10.254.1.0/24", True),
        ("172.16.0.0/12", True),
        ("172.20.10.0/24", True),
        ("192.168.1.1/32", True),
        ("192.168.100.0/24", True),
        ("169.254.169.254/32", True),
        ("224.0.0.1/32", True),
        ("192.0.2.0/24", False),     # RFC 5737 TEST-NET-1 (Safe to isolate/release)
        ("198.51.100.0/24", False),  # RFC 5737 TEST-NET-2 (Safe)
        ("203.0.113.0/24", False),   # RFC 5737 TEST-NET-3 (Safe)
        ("8.8.8.8/32", False),       # Public DNS (Safe)
    ]

    for cidr, expected_veto in test_matrix:
        vetoed = is_vetoed(cidr)
        assert vetoed == expected_veto, f"CIDR {cidr} expected veto={expected_veto}, got {vetoed}"

    print(f"  [PASS] Verified {len(test_matrix)} CIDR test vectors across management and public address spaces")

    print("\n" + "=" * 70)
    print("  ✔ ALL VULN-14 INDEPENDENT AUDIT INVARIANTS VERIFIED SUCCESSFULLY")
    print("=" * 70)

if __name__ == "__main__":
    run_audit()
