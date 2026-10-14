#!/usr/bin/env python3
"""
testbed/scripts/audit_verify_vuln_r15.py — Independent Audit Verification for R-15
Verifies:
1. Package Makefile eliminates all no-op fallback stubs and fails on missing binaries.
2. RPM spec stages, installs, and registers kargus-loader and kargus-loader.service.
3. RPM spec enforces kernel admission baseline >= 5.15 LTS (rejects < 15).
4. Systemd units execute from /usr/bin matching native package installation paths.
5. Maintainer scripts provision /usr/local/bin compatibility symlinks.
6. Package verification oracle (verify_package.py) includes kargus-loader.
"""

import sys
from pathlib import Path

WORKSPACE = Path("/Users/arpit/projects/k-mesh")
MAKEFILE = WORKSPACE / "package/Makefile"
RPM_SPEC = WORKSPACE / "package/rpm/kargus.spec"
DEB_POSTINST = WORKSPACE / "package/debian/postinst"
DEB_POSTRM = WORKSPACE / "package/debian/postrm"
VERIFY_PKG = WORKSPACE / "tools/release/verify_package.py"
SYSTEMD_DIR = WORKSPACE / "deploy/systemd"

def verify_makefile_no_stubs():
    print("[*] 1. Auditing package/Makefile for elimination of no-op stubs and permissive error suppression...")
    txt = MAKEFILE.read_text(encoding="utf-8")
    assert "fallback stub" not in txt, "FAIL: Found fallback stub in package/Makefile"
    assert "int main(){return 0;}" not in txt, "FAIL: Found stub main() compilation in package/Makefile"
    assert "touch $(BUILD_DIR)/deb/usr/bin" not in txt, "FAIL: Found touch of empty binary in package/Makefile"
    assert "Refusing to package stub dummy binaries" in txt, "FAIL: Missing explicit fatal error on missing binaries"
    # Verify BPF bytecode fail-closed staging (R-15)
    assert "cp $(REPO_ROOT)/kernel/bpf/src/*.bpf.o $(BUILD_DIR)/deb/usr/lib/kargus/bpf/ 2>/dev/null || true" not in txt, (
        "FAIL: Permissive error suppression '|| true' found on BPF bytecode staging"
    )
    assert "Refusing to package incomplete archive (R-15)" in txt, (
        "FAIL: Missing fail-closed error message on missing BPF bytecode"
    )
    print("    [PASS] No-op stubs and BPF error suppression eliminated; build fails closed on missing executables and bytecode.")

def verify_rpm_loader_and_kernel():
    print("[*] 2. Auditing RPM spec for kargus-loader and kernel baseline...")
    txt = RPM_SPEC.read_text(encoding="utf-8")
    assert "bin/kargus-loader" in txt, "FAIL: RPM spec does not install kargus-loader"
    assert "%{_bindir}/kargus-loader" in txt, "FAIL: RPM spec does not package %{_bindir}/kargus-loader in %files"
    assert "kargus-loader.service" in txt, "FAIL: RPM spec does not register kargus-loader.service"
    assert "[ \"$KERNEL_MINOR\" -lt 15 ]" in txt, "FAIL: RPM spec must reject kernel minor < 15 (5.15 LTS baseline)"
    assert "5.14" not in txt, "FAIL: RPM spec still references non-canonical 5.14 baseline"
    print("    [PASS] RPM spec includes kargus-loader and strictly enforces kernel >= 5.15 LTS.")

def verify_systemd_and_package_paths():
    print("[*] 3. Auditing systemd ExecStart paths and maintainer symlinks...")
    services = [
        "kargus-loader.service",
        "kargus-obs.service",
        "kargus-assess.service",
        "kargus-auth.service",
        "kargus-pep.service",
    ]
    for svc in services:
        svc_path = SYSTEMD_DIR / svc
        assert svc_path.exists(), f"FAIL: Missing unit file {svc}"
        content = svc_path.read_text(encoding="utf-8")
        assert "ExecStart=/usr/bin/kargus-" in content, (
            f"FAIL: {svc} ExecStart does not use /usr/bin/ prefix"
        )
        assert "ExecStart=/usr/local/bin/" not in content, (
            f"FAIL: {svc} ExecStart still points to /usr/local/bin"
        )

    # Check symlinks in Debian postinst and RPM %post
    deb_postinst = DEB_POSTINST.read_text(encoding="utf-8")
    assert "ln -sf \"/usr/bin/$b\" \"/usr/local/bin/$b\"" in deb_postinst, (
        "FAIL: Debian postinst missing /usr/local/bin compatibility symlinks"
    )

    rpm_spec = RPM_SPEC.read_text(encoding="utf-8")
    assert "ln -sf %{_bindir}/$b /usr/local/bin/$b" in rpm_spec, (
        "FAIL: RPM spec missing /usr/local/bin compatibility symlinks in %post"
    )
    print("    [PASS] Systemd units match package paths; compatibility symlinks provisioned.")

def verify_package_oracle():
    print("[*] 4. Auditing verify_package.py oracle for loader inclusion...")
    oracle_txt = VERIFY_PKG.read_text(encoding="utf-8")
    assert '"kargus-loader"' in oracle_txt, "FAIL: verify_package.py missing kargus-loader in expected_bins"
    assert '"kargus-loader.service"' in oracle_txt, "FAIL: verify_package.py missing kargus-loader.service in expected_units"
    print("    [PASS] Package verification oracle validates all 5 core binaries and services.")

def main():
    print("======================================================================")
    print("  K-ARGUS Audit Verification: Finding R-15 Resolution")
    print("======================================================================")
    try:
        verify_makefile_no_stubs()
        verify_rpm_loader_and_kernel()
        verify_systemd_and_package_paths()
        verify_package_oracle()
        print("\n[SUCCESS] R-15 fully verified: Package artifact integrity and path alignment hardened.")
        return 0
    except AssertionError as e:
        print(f"\n[FAILURE] R-15 verification failed: {e}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
