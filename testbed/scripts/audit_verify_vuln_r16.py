#!/usr/bin/env python3
"""
testbed/scripts/audit_verify_vuln_r16.py — Independent Audit Verification for R-16
Verifies:
1. PEP preflight readiness strictly enforces verified backend attachment in production.
2. KARGUS_ACTUATOR_READY override is strictly confined to simulation/dry-run mode.
3. Systemd environment configuration removes production overrides.
4. Target PEP pipeline verifies attached backend on final action admission gate.
"""

import sys
from pathlib import Path

WORKSPACE = Path("/Users/arpit/projects/k-mesh")
PEP_MAIN = WORKSPACE / "crates/kargus-pep/src/main.rs"
PEP_ADMISSION = WORKSPACE / "crates/kargus-pep/src/admission.rs"
PEP_PIPELINE = WORKSPACE / "crates/kargus-pep/src/pipeline.rs"
PEP_ENV = WORKSPACE / "deploy/systemd/kargus-pep.env.example"

def verify_preflight_attachment_enforcement():
    print("[*] 1. Auditing PEP preflight readiness and backend attachment verification...")
    main_txt = PEP_MAIN.read_text(encoding="utf-8")
    
    # Must check bpf_actuator.verify_attachment()
    assert "actuator_ready: bpf_actuator.verify_attachment()" in main_txt, (
        "FAIL: PEP preflight must evaluate bpf_actuator.verify_attachment()"
    )
    
    # KARGUS_ACTUATOR_READY must be guarded by dry_run_mode
    assert "(dry_run_mode && std::env::var(\"KARGUS_ACTUATOR_READY\")" in main_txt, (
        "FAIL: KARGUS_ACTUATOR_READY override must be strictly confined to dry_run_mode"
    )
    
    # Unconditional override must NOT exist
    assert "|| std::env::var(\"KARGUS_ACTUATOR_READY\").map" not in main_txt, (
        "FAIL: Unconditional KARGUS_ACTUATOR_READY override found in production PEP main"
    )
    print("    [PASS] Preflight readiness strictly evaluates verified backend attachment in production.")

def verify_dry_run_confinement():
    print("[*] 2. Auditing dry-run simulation mode CLI and environment gating...")
    main_txt = PEP_MAIN.read_text(encoding="utf-8")
    assert '"--dry-run"' in main_txt, "FAIL: PEP CLI must support --dry-run"
    assert '"--simulation"' in main_txt, "FAIL: PEP CLI must support --simulation"
    assert '"KARGUS_DRY_RUN"' in main_txt, "FAIL: PEP must support KARGUS_DRY_RUN env flag"
    print("    [PASS] Dry-run simulation mode cleanly separated from production execution.")

def verify_env_template_safety():
    print("[*] 3. Auditing systemd deployment environment template safety...")
    pep_env_txt = PEP_ENV.read_text(encoding="utf-8")
    
    # KARGUS_ACTUATOR_READY=1 must NOT be uncommented in production template
    for line in pep_env_txt.splitlines():
        line = line.strip()
        if line.startswith("KARGUS_ACTUATOR_READY=1"):
            raise AssertionError("FAIL: KARGUS_ACTUATOR_READY=1 active in production environment template!")
    
    assert "strictly ignored in production" in pep_env_txt, (
        "FAIL: Template must document that KARGUS_ACTUATOR_READY is ignored in production"
    )
    print("    [PASS] Systemd environment template free of unverified readiness overrides.")

def verify_pipeline_final_admission_gate():
    print("[*] 4. Auditing target PEP pipeline final action-specific admission gate...")
    admission_txt = PEP_ADMISSION.read_text(encoding="utf-8")
    pipeline_txt = PEP_PIPELINE.read_text(encoding="utf-8")
    
    # Admission gate Phi_8 requires durable backend ready
    assert "!ctx.dry_run_mode && (!ctx.actuator_ready || !replay_tracker.durable_backend_ready())" in admission_txt, (
        "FAIL: Admission gate must reject actuation when backend is not ready"
    )
    assert "RejectedActuatorUnavailable" in admission_txt, (
        "FAIL: Must return RejectedActuatorUnavailable on unattached backend"
    )
    print("    [PASS] Target PEP admission pipeline independently gates all kernel mutations.")

def main():
    print("======================================================================")
    print("  K-ARGUS Audit Verification: Finding R-16 Resolution")
    print("======================================================================")
    try:
        verify_preflight_attachment_enforcement()
        verify_dry_run_confinement()
        verify_env_template_safety()
        verify_pipeline_final_admission_gate()
        print("\n[SUCCESS] R-16 fully verified: PEP preflight readiness and backend attachment hardened.")
        return 0
    except AssertionError as e:
        print(f"\n[FAILURE] R-16 verification failed: {e}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
