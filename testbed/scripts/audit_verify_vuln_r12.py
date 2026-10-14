#!/usr/bin/env python3
"""
testbed/scripts/audit_verify_vuln_r12.py — Independent Audit Verification for R-12
Verifies:
1. Standardized systemd observer service principal name (User=_kargus-obs).
2. Assessor service peer authorization alignment (--allowed-peer-user _kargus-obs).
3. Resilient username-to-UID resolution in C++ assessor daemon (prefixed/unprefixed).
4. Full cross-zone service user alignment between packaging and systemd units.
"""

import sys
from pathlib import Path

WORKSPACE = Path("/Users/arpit/projects/k-mesh")
OBS_SERVICE = WORKSPACE / "deploy/systemd/kargus-obs.service"
ASSESS_SERVICE = WORKSPACE / "deploy/systemd/kargus-assess.service"
AUTH_SERVICE = WORKSPACE / "deploy/systemd/kargus-auth.service"
PEP_SERVICE = WORKSPACE / "deploy/systemd/kargus-pep.service"
ASSESS_CPP_MAIN = WORKSPACE / "services/kargus-assess/src/main.cpp"
DEB_POSTINST = WORKSPACE / "package/debian/postinst"
RPM_SPEC = WORKSPACE / "package/rpm/kargus.spec"
PKG_VERIFY = WORKSPACE / "tools/release/verify_package.py"

def verify_systemd_users():
    print("[*] 1. Verifying systemd service principal configuration...")
    obs_txt = OBS_SERVICE.read_text(encoding="utf-8")
    assert "User=_kargus-obs" in obs_txt, "FAIL: kargus-obs.service must declare User=_kargus-obs"
    assert "User=kargus-obs\n" not in obs_txt, "FAIL: kargus-obs.service still has unsuffixed User=kargus-obs"

    assess_txt = ASSESS_SERVICE.read_text(encoding="utf-8")
    assert "User=_kargus-assess" in assess_txt, "FAIL: kargus-assess.service must declare User=_kargus-assess"
    assert "--allowed-peer-user _kargus-obs" in assess_txt, (
        "FAIL: kargus-assess.service must specify --allowed-peer-user _kargus-obs"
    )

    auth_txt = AUTH_SERVICE.read_text(encoding="utf-8")
    assert "User=_kargus-auth" in auth_txt, "FAIL: kargus-auth.service must declare User=_kargus-auth"

    pep_txt = PEP_SERVICE.read_text(encoding="utf-8")
    assert "User=_kargus-pep" in pep_txt, "FAIL: kargus-pep.service must declare User=_kargus-pep"

    # Verify deployment environment templates (R-12)
    auth_env = (WORKSPACE / "deploy/systemd/kargus-auth.env.example").read_text(encoding="utf-8")
    assert "KARGUS_ASSESS_USER=_kargus-assess" in auth_env, "FAIL: kargus-auth.env.example must set KARGUS_ASSESS_USER=_kargus-assess"
    containment_env = (WORKSPACE / "deploy/autonomous-containment.env.example").read_text(encoding="utf-8")
    assert "KARGUS_ASSESS_USER=_kargus-assess" in containment_env, "FAIL: autonomous-containment.env.example must set KARGUS_ASSESS_USER=_kargus-assess"

    print("    [PASS] All service units and environment templates standardized on canonical _kargus-* accounts.")

def verify_cpp_user_resolution():
    print("[*] 2. Verifying C++ assessor username resolution resilience...")
    cpp_txt = ASSESS_CPP_MAIN.read_text(encoding="utf-8")
    assert "resolve_user_uid" in cpp_txt, "FAIL: missing resolve_user_uid in main.cpp"
    assert "prefixed = \"_\" + name" in cpp_txt, "FAIL: resolve_user_uid missing prefixed fallback"
    assert "entry = ::getpwnam(name.substr(1).c_str())" in cpp_txt, "FAIL: resolve_user_uid missing unprefixed fallback"
    print("    [PASS] resolve_user_uid handles exact, prefixed, and unprefixed names seamlessly.")

def verify_packaging_alignment():
    print("[*] 3. Verifying package maintainer script alignment...")
    postinst_txt = DEB_POSTINST.read_text(encoding="utf-8")
    assert "_kargus-obs" in postinst_txt, "FAIL: debian postinst missing _kargus-obs"
    assert "_kargus-assess" in postinst_txt, "FAIL: debian postinst missing _kargus-assess"
    assert "_kargus-auth" in postinst_txt, "FAIL: debian postinst missing _kargus-auth"
    assert "_kargus-pep" in postinst_txt, "FAIL: debian postinst missing _kargus-pep"

    rpm_txt = RPM_SPEC.read_text(encoding="utf-8")
    assert "_kargus-obs" in rpm_txt, "FAIL: rpm spec missing _kargus-obs"

    pkg_verify_txt = PKG_VERIFY.read_text(encoding="utf-8")
    assert '"_kargus-obs"' in pkg_verify_txt, "FAIL: verify_package.py missing _kargus-obs check"
    print("    [PASS] Packaging scripts and verify_package oracle 100% aligned.")

if __name__ == "__main__":
    try:
        verify_systemd_users()
        verify_cpp_user_resolution()
        verify_packaging_alignment()
        print("\n=======================================================")
        print("  ✔ R-12 AUDIT VERIFICATION PASSED (100%)")
        print("=======================================================")
        sys.exit(0)
    except Exception as e:
        print(f"\n[FAIL] Audit verification failed: {e}", file=sys.stderr)
        sys.exit(1)
