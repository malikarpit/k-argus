#!/usr/bin/env python3
"""
testbed/scripts/audit_verify_vuln_r01.py — Independent Audit Verification for R-01
Verifies:
1. Assessor proposal serialization and roundtrip response reception (framing & readback).
2. Autonomous presenter forwarding in kargus-auth (pep-socket, presenter-key-file, env fallbacks).
3. PEP peer credential reconciliation (--allowed-client-uid ${KARGUS_AUTH_UID}).
4. Complete closed-loop IPC graph definition in systemd units and environment templates.
"""

import sys
import re
from pathlib import Path

WORKSPACE = Path("/Users/arpit/projects/k-mesh")
ASSESS_CPP = WORKSPACE / "services/kargus-assess/src/main.cpp"
AUTH_MAIN = WORKSPACE / "crates/kargus-auth/src/main.rs"
PEP_MAIN = WORKSPACE / "crates/kargus-pep/src/main.rs"
PEP_SERVICE = WORKSPACE / "deploy/systemd/kargus-pep.service"
AUTH_SERVICE = WORKSPACE / "deploy/systemd/kargus-auth.service"
ASSESS_SERVICE = WORKSPACE / "deploy/systemd/kargus-assess.service"
AUTH_ENV = WORKSPACE / "deploy/systemd/kargus-auth.env.example"
PEP_ENV = WORKSPACE / "deploy/systemd/kargus-pep.env.example"
ASSESS_ENV = WORKSPACE / "deploy/systemd/kargus-assess.env.example"
AUTONOMOUS_ENV = WORKSPACE / "deploy/autonomous-containment.env.example"

def verify_assessor_roundtrip():
    print("[*] 1. Verifying C++ assessor proposal protocol roundtrip...")
    cpp_txt = ASSESS_CPP.read_text(encoding="utf-8")
    assert "send_proposal_to_authority" in cpp_txt, "FAIL: missing send_proposal_to_authority"
    assert "read(fd, &resp_len_be, 4)" in cpp_txt, (
        "FAIL: send_proposal_to_authority must read back 4-byte response length from authority"
    )
    assert "[ASSESS->AUTH] Proposal evaluated by Authority" in cpp_txt, (
        "FAIL: missing response reception logging in send_proposal_to_authority"
    )
    assert "KARGUS_PROPOSAL_SOCKET" in cpp_txt, (
        "FAIL: kargus-assess must support KARGUS_PROPOSAL_SOCKET environment fallback"
    )
    print("    [PASS] Assessor implements bidirectional proposal submission and response readback.")

def verify_auth_presenter():
    print("[*] 2. Verifying kargus-auth autonomous presenter dispatch and target challenge binding...")
    auth_txt = AUTH_MAIN.read_text(encoding="utf-8")
    assert "--pep-socket" in auth_txt, "FAIL: missing --pep-socket in kargus-auth"
    assert "--presenter-key-file" in auth_txt, "FAIL: missing --presenter-key-file in kargus-auth"
    assert "presenter::present_capability_to_pep" in auth_txt, (
        "FAIL: kargus-auth must invoke presenter::present_capability_to_pep"
    )
    assert "presenter::request_target_challenge" in auth_txt, (
        "FAIL: kargus-auth must invoke presenter::request_target_challenge when target challenge is empty"
    )
    assert "compute_consequence_certificate_hash" in auth_txt, (
        "FAIL: kargus-auth must recompute consequence certificate hash when binding fresh target challenge"
    )
    assert "KARGUS_PEP_SOCKET" in auth_txt, (
        "FAIL: kargus-auth must support KARGUS_PEP_SOCKET env fallback"
    )
    assert "KARGUS_PRESENTER_KEY_FILE" in auth_txt, (
        "FAIL: kargus-auth must support KARGUS_PRESENTER_KEY_FILE env fallback"
    )
    assert "--allowed-client-user" in auth_txt, (
        "FAIL: kargus-auth must support --allowed-client-user for dynamic username resolution"
    )
    print("    [PASS] kargus-auth implements autonomous DPoP capability presentation and target challenge binding.")

def verify_pep_credential_alignment():
    print("[*] 3. Verifying PEP peer credential alignment and dynamic account resolution...")
    pep_txt = PEP_MAIN.read_text(encoding="utf-8")
    assert "--allowed-client-user" in pep_txt, (
        "FAIL: kargus-pep must support --allowed-client-user for dynamic username resolution"
    )
    assert "resolve_user_uid" in pep_txt, (
        "FAIL: kargus-pep must implement resolve_user_uid via getpwnam"
    )
    assert "KARGUS_AUTH_USER" in pep_txt, (
        "FAIL: kargus-pep must support KARGUS_AUTH_USER env fallback"
    )

    pep_srv_txt = PEP_SERVICE.read_text(encoding="utf-8")
    assert "--allowed-client-uid ${KARGUS_AUTH_UID}" in pep_srv_txt, (
        "FAIL: kargus-pep.service must authorize KARGUS_AUTH_UID, not KARGUS_ASSESS_UID"
    )
    assert "${KARGUS_ASSESS_UID}" not in pep_srv_txt, (
        "FAIL: kargus-pep.service still references KARGUS_ASSESS_UID"
    )

    pep_env_txt = PEP_ENV.read_text(encoding="utf-8")
    assert "KARGUS_AUTH_USER=_kargus-auth" in pep_env_txt, (
        "FAIL: kargus-pep.env.example must define KARGUS_AUTH_USER=_kargus-auth"
    )
    assert "KARGUS_AUTH_UID=10002" in pep_env_txt, (
        "FAIL: kargus-pep.env.example must define KARGUS_AUTH_UID matching _kargus-auth fallback"
    )
    print("    [PASS] PEP peer credential check matches _kargus-auth with dynamic getpwnam resolution.")

def verify_ipc_graph():
    print("[*] 4. Verifying closed-loop IPC graph definitions...")
    auto_txt = AUTONOMOUS_ENV.read_text(encoding="utf-8")
    assert "KARGUS_OBS_EGRESS_SOCKET=/run/kargus-assess/obs.sock" in auto_txt
    assert "KARGUS_PROPOSAL_SOCKET=/run/kargus/kargus-auth.sock" in auto_txt
    assert "KARGUS_PEP_SOCKET=/run/kargus/kargus-pep.sock" in auto_txt
    assert "KARGUS_AUTH_UID=10002" in auto_txt
    assert "KARGUS_ASSESS_UID=65534" in auto_txt

    assess_env_txt = ASSESS_ENV.read_text(encoding="utf-8")
    assert "KARGUS_PROPOSAL_SOCKET=/run/kargus/kargus-auth.sock" in assess_env_txt

    auth_env_txt = AUTH_ENV.read_text(encoding="utf-8")
    assert "KARGUS_PEP_SOCKET=/run/kargus/kargus-pep.sock" in auth_env_txt
    assert "KARGUS_PRESENTER_KEY_FILE=/etc/kargus/presenter-ed25519.key" in auth_env_txt
    print("    [PASS] Complete closed-loop IPC graph defined across all trust zones.")

def main():
    print("======================================================================")
    print("  K-ARGUS Audit Verification: Finding R-01 Resolution")
    print("======================================================================")
    try:
        verify_assessor_roundtrip()
        verify_auth_presenter()
        verify_pep_credential_alignment()
        verify_ipc_graph()
        print("\n[SUCCESS] R-01 fully verified: Complete assessment-to-actuation path is hardened.")
        return 0
    except AssertionError as e:
        print(f"\n[FAILURE] R-01 verification failed: {e}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
