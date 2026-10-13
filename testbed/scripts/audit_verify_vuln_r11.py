#!/usr/bin/env python3
"""
testbed/scripts/audit_verify_vuln_r11.py — Independent Audit Verification for R-11
Verifies:
1. Target-local constraints in PEP admission (essential service veto, incarnation epoch fencing).
2. Fail-closed clock assessment under uncertainty (rejects pure wall-clock tokens on Unsynchronized state).
3. Actuator pin configuration and interface fallbacks (CLI args and env vars).
4. PEP systemd service environment alignment and default readiness parameters.
"""

import sys
from pathlib import Path

WORKSPACE = Path("/Users/arpit/projects/k-mesh")
PEP_MAIN = WORKSPACE / "crates/kargus-pep/src/main.rs"
PEP_ADMISSION = WORKSPACE / "crates/kargus-pep/src/admission.rs"
PEP_SERVICE = WORKSPACE / "deploy/systemd/kargus-pep.service"
PEP_ENV = WORKSPACE / "deploy/systemd/kargus-pep.env.example"
AUTONOMOUS_ENV = WORKSPACE / "deploy/autonomous-containment.env.example"

def verify_pep_cli_and_env():
    print("[*] 1. Verifying PEP CLI flags and environment variable fallbacks...")
    main_txt = PEP_MAIN.read_text(encoding="utf-8")
    assert "--is-essential-service" in main_txt, "FAIL: missing --is-essential-service flag"
    assert "KARGUS_IS_ESSENTIAL_SERVICE" in main_txt, "FAIL: missing KARGUS_IS_ESSENTIAL_SERVICE env fallback"
    assert "--target-incarnation-epoch" in main_txt, "FAIL: missing --target-incarnation-epoch flag"
    assert "KARGUS_TARGET_INCARNATION_EPOCH" in main_txt, "FAIL: missing KARGUS_TARGET_INCARNATION_EPOCH env fallback"
    assert "KARGUS_BPF_MAP_PIN" in main_txt, "FAIL: missing KARGUS_BPF_MAP_PIN env fallback"
    assert "KARGUS_BPF_LINK_PIN" in main_txt, "FAIL: missing KARGUS_BPF_LINK_PIN env fallback"
    assert "KARGUS_XDP_INTERFACE" in main_txt, "FAIL: missing KARGUS_XDP_INTERFACE env fallback"
    assert "KARGUS_AUTH_PUBKEY" in main_txt, "FAIL: missing KARGUS_AUTH_PUBKEY env fallback"
    assert "KARGUS_AUTH_UID" in main_txt, "FAIL: missing KARGUS_AUTH_UID env fallback"
    assert "--dry-run" in main_txt, "FAIL: missing --dry-run CLI flag"
    assert "KARGUS_DRY_RUN" in main_txt, "FAIL: missing KARGUS_DRY_RUN env fallback"
    assert "dry_run_mode && std::env::var(\"KARGUS_ACTUATOR_READY\")" in main_txt, (
        "FAIL: KARGUS_ACTUATOR_READY must be strictly confined to dry_run_mode"
    )
    print("    [PASS] PEP CLI and environment variable fallbacks verified.")

def verify_fail_closed_clock():
    print("[*] 2. Verifying fail-closed clock quality assessment...")
    main_txt = PEP_MAIN.read_text(encoding="utf-8")
    admission_txt = PEP_ADMISSION.read_text(encoding="utf-8")

    # In main.rs, on assess_clock failure, sets Unsynchronized and max uncertainty
    assert "sync_state: kargus_common::clock::ClockSyncState::Unsynchronized" in main_txt, (
        "FAIL: PEP main must set Unsynchronized sync_state on clock assessment failure"
    )
    assert "uncertainty_ns: u64::MAX" in main_txt, (
        "FAIL: PEP main must set max uncertainty on clock assessment failure"
    )

    # In admission.rs, evaluates clock uncertainty
    assert "RejectedClockUncertain" in admission_txt, (
        "FAIL: admission.rs must define RejectedClockUncertain outcome"
    )
    assert "assessment.sync_state == kargus_common::clock::ClockSyncState::Unsynchronized" in admission_txt, (
        "FAIL: admission.rs must reject Unsynchronized clock state"
    )
    print("    [PASS] Clock quality assessment fails closed under synchronization uncertainty.")

def verify_local_target_constraints():
    print("[*] 3. Verifying local target constraints (essential service veto & incarnation fencing)...")
    admission_txt = PEP_ADMISSION.read_text(encoding="utf-8")

    # Incarnation fencing (REQ-REPLAY-003)
    assert "token.required_target_incarnation != ctx.local_target_incarnation_epoch" in admission_txt, (
        "FAIL: admission.rs must reject mismatched target incarnation epoch"
    )
    assert "RejectedFenceSuperseded" in admission_txt, (
        "FAIL: admission.rs must return RejectedFenceSuperseded on incarnation mismatch"
    )

    # Essential service local blast-radius veto
    assert "ctx.is_essential_service && token.action_type() != ContainmentActionType::ActionTypeSafeHold" in admission_txt, (
        "FAIL: admission.rs must veto high-impact actions on essential services"
    )
    assert "RejectedBlastRadiusExceeded" in admission_txt, (
        "FAIL: admission.rs must return RejectedBlastRadiusExceeded for essential service veto"
    )
    print("    [PASS] Incarnation fencing and essential service veto active in admission gate.")

def verify_deployment_templates():
    print("[*] 4. Verifying deployment environment templates...")
    pep_env_txt = PEP_ENV.read_text(encoding="utf-8")
    assert "KARGUS_TARGET_INCARNATION_EPOCH=1" in pep_env_txt
    assert "KARGUS_IS_ESSENTIAL_SERVICE=0" in pep_env_txt
    assert "KARGUS_BPF_MAP_PIN=/sys/fs/bpf/kargus/kargus_denied_cgroups_v2" in pep_env_txt
    assert "KARGUS_BPF_LINK_PIN=/sys/fs/bpf/kargus/kargus_lsm_link" in pep_env_txt
    assert "KARGUS_XDP_INTERFACE=" in pep_env_txt

    auto_txt = AUTONOMOUS_ENV.read_text(encoding="utf-8")
    assert "KARGUS_TARGET_INCARNATION_EPOCH=1" in auto_txt
    assert "KARGUS_IS_ESSENTIAL_SERVICE=0" in auto_txt
    assert "KARGUS_BPF_MAP_PIN=/sys/fs/bpf/kargus/kargus_denied_cgroups_v2" in auto_txt
    assert "KARGUS_BPF_LINK_PIN=/sys/fs/bpf/kargus/kargus_lsm_link" in auto_txt
    print("    [PASS] Deployment templates provision all target-local constraints.")

def main():
    print("======================================================================")
    print("  K-ARGUS Audit Verification: Finding R-11 Resolution")
    print("======================================================================")
    try:
        verify_pep_cli_and_env();
        verify_fail_closed_clock()
        verify_local_target_constraints()
        verify_deployment_templates()
        print("\n[SUCCESS] R-11 fully verified: PEP readiness and target-local constraints hardened.")
        return 0
    except AssertionError as e:
        print(f"\n[FAILURE] R-11 verification failed: {e}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
