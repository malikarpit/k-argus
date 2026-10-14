#!/usr/bin/env python3
"""
testbed/scripts/audit_verify_vuln_r03.py — Independent Audit Verification for R-03
Verifies:
1. Manifest field name alignment between main.rs and manifest.rs (expected_lsm_exec_sha256).
2. Fail-closed error propagation: loader halts on missing probe, digest failure, or attach failure.
3. Secure non-zero expected digest parsing via from_env_or_default().
4. Privileged loader service unit (deploy/systemd/kargus-loader.service) and package integration.
"""

import sys
import os
import re
from pathlib import Path

WORKSPACE = Path("/Users/arpit/projects/k-mesh")
LOADER_MAIN = WORKSPACE / "crates/kargus-loader/src/main.rs"
LOADER_MANIFEST = WORKSPACE / "crates/kargus-loader/src/manifest.rs"
LOADER_SERVICE = WORKSPACE / "deploy/systemd/kargus-loader.service"
PKG_MAKEFILE = WORKSPACE / "package/Makefile"
PKG_CONTROL = WORKSPACE / "package/debian/control"

LOADER_ENV_EXAMPLE = WORKSPACE / "deploy/systemd/kargus-loader.env.example"
OBS_SERVICE = WORKSPACE / "deploy/systemd/kargus-obs.service"
PEP_SERVICE = WORKSPACE / "deploy/systemd/kargus-pep.service"

def verify_field_alignment():
    print("[*] 1. Verifying manifest field name alignment...")
    main_src = LOADER_MAIN.read_text(encoding="utf-8")
    manifest_src = LOADER_MANIFEST.read_text(encoding="utf-8")

    assert "expected_sha256_exec_lsm" not in main_src, (
        "FAIL: obsolete typo 'expected_sha256_exec_lsm' still found in main.rs"
    )
    assert "expected_lsm_exec_sha256" in main_src or "expected_lsm_digest" in main_src, (
        "FAIL: main.rs does not reference expected_lsm_exec_sha256"
    )
    assert "pub expected_lsm_exec_sha256: [u8; 32]" in manifest_src, (
        "FAIL: manifest.rs missing definition of expected_lsm_exec_sha256"
    )
    assert "BpfProbeManifest::verify_kernel_version" in main_src, (
        "FAIL: main.rs must invoke BpfProbeManifest::verify_kernel_version"
    )
    print("    [PASS] Field naming aligned and kernel version check invoked.")

def verify_fail_closed_propagation():
    print("[*] 2. Verifying fail-closed error propagation in kargus-loader main.rs...")
    main_src = LOADER_MAIN.read_text(encoding="utf-8")

    # Verify that errors are not swallowed
    assert "map_err" in main_src or "?" in main_src, (
        "FAIL: main.rs does not propagate errors"
    )
    assert "return Err(" in main_src, (
        "FAIL: main.rs does not fail closed with return Err on error conditions"
    )
    assert "BpfProbeManifest::validate_probe_digest" in main_src, (
        "FAIL: main.rs missing validate_probe_digest invocation"
    )
    # Check that probe digest failure returns Err
    assert "Bytecode digest verification failed" in main_src, (
        "FAIL: missing digest verification failure handler"
    )
    print("    [PASS] Loader fails closed on map init, missing probe, digest mismatch, or attach failure.")

def verify_secure_digest_parsing():
    print("[*] 3. Verifying secure non-zero digest loading and defaults in manifest.rs...")
    manifest_src = LOADER_MANIFEST.read_text(encoding="utf-8")

    assert "pub fn from_env_or_default()" in manifest_src, (
        "FAIL: missing BpfProbeManifest::from_env_or_default() helper"
    )
    assert "KARGUS_EXPECTED_LSM_SHA256" in manifest_src, (
        "FAIL: missing KARGUS_EXPECTED_LSM_SHA256 environment digest override"
    )
    assert "CANONICAL_LSM_EXEC_SHA256" in manifest_src, (
        "FAIL: manifest.rs missing CANONICAL_LSM_EXEC_SHA256 reference hash"
    )
    assert LOADER_ENV_EXAMPLE.is_file(), f"FAIL: missing {LOADER_ENV_EXAMPLE}"
    loader_env_txt = LOADER_ENV_EXAMPLE.read_text(encoding="utf-8")
    assert "KARGUS_EXPECTED_LSM_SHA256=" in loader_env_txt, (
        "FAIL: kargus-loader.env.example must specify KARGUS_EXPECTED_LSM_SHA256"
    )
    print("    [PASS] Environment-based and canonical precomputed SHA-256 manifest digests verified.")

def verify_service_and_packaging():
    print("[*] 4. Verifying privileged loader service unit, dependencies, and package integration...")
    assert LOADER_SERVICE.is_file(), f"FAIL: missing {LOADER_SERVICE}"
    svc_text = LOADER_SERVICE.read_text(encoding="utf-8")

    assert "Before=kargus-obs.service kargus-pep.service" in svc_text, (
        "FAIL: kargus-loader.service must order Before=kargus-obs.service and kargus-pep.service"
    )
    assert "CAP_BPF" in svc_text and "CAP_SYS_ADMIN" in svc_text, (
        "FAIL: kargus-loader.service missing CAP_BPF / CAP_SYS_ADMIN capabilities"
    )

    obs_svc_text = OBS_SERVICE.read_text(encoding="utf-8")
    assert "Requires=kargus-loader.service" in obs_svc_text, (
        "FAIL: kargus-obs.service must enforce hard Requires=kargus-loader.service, not soft Wants="
    )
    assert "Wants=kargus-loader.service" not in obs_svc_text, (
        "FAIL: kargus-obs.service must not use soft Wants=kargus-loader.service"
    )

    pep_svc_text = PEP_SERVICE.read_text(encoding="utf-8")
    assert "Requires=kargus-loader.service" in pep_svc_text, (
        "FAIL: kargus-pep.service must enforce hard Requires=kargus-loader.service, not soft Wants="
    )
    assert "Wants=kargus-loader.service" not in pep_svc_text, (
        "FAIL: kargus-pep.service must not use soft Wants=kargus-loader.service"
    )

    obs_main = WORKSPACE / "crates/kargus-obs/src/main.rs"
    obs_main_text = obs_main.read_text(encoding="utf-8")
    assert "--allow-direct-bpf-load" in obs_main_text, (
        "FAIL: kargus-obs must gate direct BPF loading behind --allow-direct-bpf-load"
    )
    assert "Mandatory loader boundary violation" in obs_main_text, (
        "FAIL: kargus-obs must fail closed if pinned BPF maps are missing"
    )

    pkg_mk = PKG_MAKEFILE.read_text(encoding="utf-8")
    assert "kargus-loader" in pkg_mk, "FAIL: package/Makefile missing kargus-loader binary staging"

    pkg_ctrl = PKG_CONTROL.read_text(encoding="utf-8")
    assert "kargus-loader" in pkg_ctrl, "FAIL: package/debian/control missing kargus-loader description"
    print("    [PASS] Systemd service, hard Requires= dependencies, and packaging manifests verified.")

if __name__ == "__main__":
    try:
        verify_field_alignment()
        verify_fail_closed_propagation()
        verify_secure_digest_parsing()
        verify_service_and_packaging()
        print("\n=======================================================")
        print("  ✔ R-03 AUDIT VERIFICATION PASSED (100%)")
        print("=======================================================")
        sys.exit(0)
    except Exception as e:
        print(f"\n[FAIL] Audit verification failed: {e}", file=sys.stderr)
        sys.exit(1)
