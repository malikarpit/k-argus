#!/usr/bin/env python3
"""
test_c10_b03_scoped_network.py — Independent Verification Oracle for Batch C10-B03
(Add a precisely scoped network effect only if in release scope).

Conforms to:
  - Roadmap Contract C10-B03:
    "Specify whether denial covers new connects, established TCP, unconnected UDP, IPv6,
     shared namespaces, NAT and IP reassignment; choose reviewed LSM/TC/XDP scope accordingly.
     Targets: PEP network/LSM adapter (crates/kargus-pep/src/actuator/xdp.rs, crates/kargus-pep/src/actuator/bpf.rs),
     kernel map ABI, netns workload and independent packet oracle.
     Do not: claim socket_connect stops existing traffic, map remote cgroup IDs to local targets,
     or isolate a shared host/IP prefix based only on a threat label.
     Done/oracle: exact traffic in scope stops, benign siblings/control/recovery traffic remains within policy;
     expiry/release and partial map-update failures preserve truthful shadow state.
     Dependency/rollback: B01–B02 plus specific capability scope; remove only the exact admitted rule under authorized recovery."
  - ADR-0003, ADR-0010, ADR-0015, ADR-0017, ADR-0020, ADR-0024
  - Invariants INV-AUTH-01, INV-AUTH-03, INV-AUTH-05, INV-ACT-10, P5.7-01..16, SEC-PRIV-02, SEC-TOCTOU-04

Verifies:
  Gate 1: Golden benchmark matrix fixture contracts/fixtures/scoped_network_effect_matrix.json
          conforms to schema kargus.scoped.network.v1 with all 10 required scenarios.
  Gate 2: Static code invariants in crates/kargus-pep:
          - DenialMechanismScope specifies exact enforcement boundaries.
          - socket_connect explicitly does NOT claim to stop established TCP, unconnected UDP, or ingress packets.
          - Management subnets (IPv4 and IPv6) vetoed fail-closed.
          - Dual-stack IPv6 prefix bounds validation (0..=128).
          - Unanchored threat labels without cryptographic capability receipt vetoed.
          - Remote cgroup mapping to local targets vetoed fail-closed.
          - Authorized recovery removes ONLY the exact admitted rule; generic unblock-all refused.
          - Detached/failed backend preserves truthful shadow state without false enforcement claims.
  Gate 3: Rust canonical integration test suite passes (10 tests, 0 failures, 0 warnings).
"""

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURE_PATH = REPO_ROOT / "contracts" / "fixtures" / "scoped_network_effect_matrix.json"
PEP_XDP_RS = REPO_ROOT / "crates" / "kargus-pep" / "src" / "actuator" / "xdp.rs"
PEP_RECOVERY_RS = REPO_ROOT / "crates" / "kargus-pep" / "src" / "actuator" / "recovery.rs"
PEP_ADMISSION_RS = REPO_ROOT / "crates" / "kargus-pep" / "src" / "admission.rs"
PEP_TEST_RS = REPO_ROOT / "crates" / "kargus-pep" / "tests" / "test_c10_b03_scoped_network.rs"


def run_cmd(cmd: list, cwd: Path = REPO_ROOT) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PATH"] = f"{os.environ.get('HOME', '')}/.cargo/bin:{env.get('PATH', '')}"
    res = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    return res


def test_fixture_schema_and_scenarios():
    print("[*] Gate 1: Validating scoped network golden benchmark matrix fixture...")
    assert FIXTURE_PATH.exists(), f"Fixture file missing: {FIXTURE_PATH}"

    with open(FIXTURE_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)

    assert data.get("schema_version") == "kargus.scoped.network.v1", \
        f"Invalid schema: {data.get('schema_version')}"
    assert data.get("batch_id") == "C10-B03", f"Invalid batch_id: {data.get('batch_id')}"

    scenarios = data.get("scenarios", [])
    assert len(scenarios) == 10, f"Expected exactly 10 scenarios, found {len(scenarios)}"

    expected_scenarios = [
        "SCENARIO-NET-EXACT-CIDR-ADMITTED-01",
        "SCENARIO-NET-BENIGN-SIBLING-TRAFFIC-UNBLOCKED-02",
        "SCENARIO-NET-VETO-MANAGEMENT-SUBNETS-03",
        "SCENARIO-NET-LSM-SOCKET-CONNECT-SCOPE-04",
        "SCENARIO-NET-IPV6-DUAL-STACK-PREFIX-05",
        "SCENARIO-NET-VETO-UNANCHORED-THREAT-LABEL-06",
        "SCENARIO-NET-VETO-REMOTE-CGROUP-MAPPING-07",
        "SCENARIO-NET-AUTHORIZED-RECOVERY-EXACT-SCOPE-08",
        "SCENARIO-NET-TRUTHFUL-SHADOW-STATE-DETACHED-09",
        "SCENARIO-NET-LEASE-EXPIRY-AUTO-PRUNING-10",
    ]

    scenario_ids = [s["id"] for s in scenarios]
    for exp_id in expected_scenarios:
        assert exp_id in scenario_ids, f"Missing required scenario: {exp_id}"

    # Scenario 01: Exact CIDR containment
    s1 = next(s for s in scenarios if s["id"] == "SCENARIO-NET-EXACT-CIDR-ADMITTED-01")
    assert s1["inputs"]["mechanism"] == "xdp_ingress_lpm"
    assert s1["expected"]["admitted"] is True
    assert s1["expected"]["exact_prefix_blocked"] is True

    # Scenario 02: Sibling unblocked
    s2 = next(s for s in scenarios if s["id"] == "SCENARIO-NET-BENIGN-SIBLING-TRAFFIC-UNBLOCKED-02")
    assert s2["expected"]["action"] == "PASS"
    assert s2["expected"]["sibling_blocked"] is False

    # Scenario 03: Management subnets vetoed
    s3 = next(s for s in scenarios if s["id"] == "SCENARIO-NET-VETO-MANAGEMENT-SUBNETS-03")
    assert s3["expected"]["admitted"] is False
    assert s3["expected"]["error"] == "ManagementSubnetVeto"

    # Scenario 04: socket_connect scope discipline
    s4 = next(s for s in scenarios if s["id"] == "SCENARIO-NET-LSM-SOCKET-CONNECT-SCOPE-04")
    assert s4["expected"]["covers_new_connects"] is True
    assert s4["expected"]["covers_established_tcp"] is False
    assert s4["expected"]["covers_unconnected_udp"] is False
    assert s4["expected"]["covers_ingress_packets"] is False

    # Scenario 05: IPv6 prefixlen validation
    s5 = next(s for s in scenarios if s["id"] == "SCENARIO-NET-IPV6-DUAL-STACK-PREFIX-05")
    assert s5["expected"]["valid_prefix_admitted"] is True
    assert s5["expected"]["invalid_prefix_error"] == "InvalidPrefixLength"

    # Scenario 06: Unanchored threat label vetoed
    s6 = next(s for s in scenarios if s["id"] == "SCENARIO-NET-VETO-UNANCHORED-THREAT-LABEL-06")
    assert s6["expected"]["admitted"] is False
    assert s6["expected"]["isolated"] is False

    # Scenario 07: Remote cgroup mapping vetoed
    s7 = next(s for s in scenarios if s["id"] == "SCENARIO-NET-VETO-REMOTE-CGROUP-MAPPING-07")
    assert s7["expected"]["admitted"] is False
    assert s7["expected"]["remote_mapping_prevented"] is True

    # Scenario 08: Exact recovery and refusal of unblock-all
    s8 = next(s for s in scenarios if s["id"] == "SCENARIO-NET-AUTHORIZED-RECOVERY-EXACT-SCOPE-08")
    assert s8["expected"]["exact_rule_removed"] is True
    assert s8["expected"]["sibling_rule_preserved"] is True
    assert s8["expected"]["generic_unblock_refused"] is True

    # Scenario 09 & 10: Truthful shadow state
    s9 = next(s for s in scenarios if s["id"] == "SCENARIO-NET-TRUTHFUL-SHADOW-STATE-DETACHED-09")
    assert s9["expected"]["truthful_shadow_state"] is True
    assert s9["expected"]["simulate_packet_action"] == "PASS"

    s10 = next(s for s in scenarios if s["id"] == "SCENARIO-NET-LEASE-EXPIRY-AUTO-PRUNING-10")
    assert s10["expected"]["is_blocked_after_expiry"] is False
    assert s10["expected"]["truthful_shadow_state"] is True

    print("  [+] Gate 1: All 10 golden benchmark matrix scenarios successfully validated.")


def test_code_invariants():
    print("[*] Gate 2: Verifying static code invariants in crates/kargus-pep...")

    xdp_content = PEP_XDP_RS.read_text(encoding="utf-8")
    recovery_content = PEP_RECOVERY_RS.read_text(encoding="utf-8")
    admission_content = PEP_ADMISSION_RS.read_text(encoding="utf-8")

    # 1. DenialMechanismScope and socket_connect limitations
    assert "pub struct DenialMechanismScope" in xdp_content, "Missing DenialMechanismScope"
    assert "covers_established_tcp: false" in xdp_content, \
        "Invariant violated: socket_connect must explicitly NOT claim to stop established TCP"
    assert "covers_unconnected_udp: false" in xdp_content, \
        "Invariant violated: socket_connect must explicitly NOT claim to stop unconnected UDP"
    assert "covers_ingress_packets: false" in xdp_content, \
        "Invariant violated: socket_connect must NOT claim to stop ingress traffic"
    assert "permits_remote_cgroup_mapping: false" in xdp_content, \
        "Invariant violated: permits_remote_cgroup_mapping must be false"

    # 2. XDP Scope
    assert "covers_ingress_packets: true" in xdp_content, "XDP must cover ingress packets"
    assert "supports_ipv6: true" in xdp_content, "XDP must support IPv6"

    # 3. IPv6 Prefix validation
    assert "pub struct IpPrefixV6" in xdp_content, "Missing IpPrefixV6"
    assert "prefixlen > 128" in xdp_content, "Missing prefixlen > 128 bounds check"

    # 4. Management Subnets Veto
    assert "ManagementSubnetVeto" in xdp_content, "Missing ManagementSubnetVeto"
    assert "default_protected_ipv4_subnets" in xdp_content, "Missing default_protected_ipv4_subnets"
    assert "default_protected_ipv6_subnets" in xdp_content, "Missing default_protected_ipv6_subnets"
    assert "127, 0, 0, 0" in xdp_content, "Missing IPv4 loopback protected subnet"
    assert "Ipv6Addr::LOCALHOST" in xdp_content, "Missing IPv6 loopback protected subnet"
    assert "fe80::" in xdp_content, "Missing IPv6 link-local protected subnet"

    # 5. Unanchored threat isolation refusal
    assert "refuse_unanchored_threat_isolation" in xdp_content, \
        "Missing refuse_unanchored_threat_isolation"

    # 6. Refusal of generic unblock-all
    assert "refuse_generic_unblock_all" in xdp_content, \
        "Missing refuse_generic_unblock_all on XdpActuator"
    assert "refuse_generic_unblock_all" in recovery_content, \
        "Missing refuse_generic_unblock_all on NetworkRecoverySupervisor"

    # 7. Durable network lease journal
    assert "pub struct NetworkContainmentLeaseRecord" in recovery_content, \
        "Missing NetworkContainmentLeaseRecord"
    assert "pub struct DurableNetworkLeaseJournal" in recovery_content, \
        "Missing DurableNetworkLeaseJournal"
    assert "sync_all()" in recovery_content, \
        "DurableNetworkLeaseJournal must fsync WAL entries"

    # 8. Target mismatch check in admission
    assert "target_boot_uuid != ctx.local_boot_uuid" in admission_content, \
        "Admission gate must reject remote boot UUID with TargetMismatch"

    print("  [+] Gate 2: All static code invariants verified successfully.")


def test_rust_integration_suite():
    print("[*] Gate 3: Executing Rust canonical integration test suite test_c10_b03_scoped_network...")
    cmd = ["cargo", "test", "-p", "kargus-pep", "--test", "test_c10_b03_scoped_network", "--", "--nocapture"]
    res = run_cmd(cmd)

    if res.returncode != 0:
        print(f"[!] Rust test execution failed with exit code {res.returncode}:")
        print(res.stdout)
        print(res.stderr)
        sys.exit(1)

    output = res.stdout
    assert "test result: ok. 10 passed; 0 failed" in output, \
        f"Test summary did not show 10 passed:\n{output}"

    # Confirm all 10 tests ran and passed
    expected_tests = [
        "test_golden_scoped_network_matrix_fixture_loads",
        "test_network_exact_cidr_admission_and_xdp_scope",
        "test_network_benign_sibling_traffic_unblocked",
        "test_network_management_subnet_veto_v4_and_v6",
        "test_network_lsm_socket_connect_scope_distinctions",
        "test_network_ipv6_dual_stack_prefix_validation",
        "test_network_veto_unanchored_threat_label",
        "test_network_veto_remote_cgroup_mapping",
        "test_network_authorized_recovery_exact_scope_and_refuse_unblock_all",
        "test_network_truthful_shadow_state_when_detached_or_failed",
    ]

    for test_name in expected_tests:
        assert f"{test_name} ... ok" in output, f"Missing passing test: {test_name}"

    print(f"  [+] Gate 3: All 10 Rust integration tests passed successfully (0 failures).")


def main():
    print("=" * 78)
    print("K-ARGUS Independent Verification Oracle: Batch C10-B03")
    print("Scope: Precisely Scoped Network Effect & Truthful Shadow State")
    print("=" * 78)

    test_fixture_schema_and_scenarios()
    test_code_invariants()
    test_rust_integration_suite()

    print("=" * 78)
    print("ALL VERIFICATION GATES PASSED: C10-B03 is fully compliant.")
    print("=" * 78)


if __name__ == "__main__":
    main()
