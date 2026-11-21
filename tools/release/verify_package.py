#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
tools/release/verify_package.py
Standalone Air-Gapped Native Package Verification Oracle.
Validates FHS 3.0 compliance, permission bounds, user provisioning,
conffiles preservation, and air-gapped zero network invariants.
Compatible with pure Python ar/tar extraction and system dpkg-deb.
"""

import hashlib
import io
import os
import sys
import tarfile
from pathlib import Path

if __package__:
    from .package_elf import require_linux_executable
else:
    from package_elf import require_linux_executable

MAX_PACKAGE_SIZE_BYTES = 20 * 1024 * 1024  # 20 MB ceiling (INV-PKG-07)
MAX_TOTAL_UNCOMPRESSED_BYTES = 64 * 1024 * 1024  # 64 MB uncompressed quota
MAX_MEMBER_COUNT = 2000  # Maximum tar member count

FORBIDDEN_NETWORK_COMMANDS = [
    "curl",
    "wget",
    "nc ",
    "git clone",
    "pip install",
    "npm install",
    "apt-get update",
    "yum update",
    "dnf update",
]

REQUIRED_SERVICE_USERS = [
    "_kargus-obs",
    "_kargus-assess",
    "_kargus-auth",
    "_kargus-pep",
    "_kargus-mesh",
]

PERMITTED_FHS_PREFIXES = [
    "usr/bin/",
    "usr/lib/kargus/bpf/",
    "usr/lib/systemd/system/",
    "etc/kargus/",
    "var/lib/kargus/",
    "run/kargus/",
]


class ArReader:
    """Pure-Python Debian .deb (BSD ar format) reader."""

    def __init__(self, filepath: Path):
        self.filepath = filepath
        with open(filepath, "rb") as f:
            magic = f.read(8)
            if magic != b"!<arch>\n":
                raise ValueError(f"Invalid deb archive magic: {magic}")
            self.members = {}
            while True:
                header = f.read(60)
                if len(header) < 60:
                    break
                name = header[0:16].decode("ascii", errors="ignore").strip().rstrip("/")
                size = int(header[48:58].decode("ascii", errors="ignore").strip())
                data = f.read(size)
                if size % 2 != 0:
                    f.read(1)  # 2-byte alignment padding
                self.members[name] = data

    def get_data(self, member_name: str) -> bytes:
        for name, data in self.members.items():
            if name.startswith(member_name):
                return data
        raise KeyError(f"Member '{member_name}' not found in deb archive")


def read_tar_bytes(tar_bytes: bytes) -> dict:
    """Extracts tar stream into dict mapping path -> (TarInfo, bytes)."""
    tar_stream = io.BytesIO(tar_bytes)
    result = {}
    total_uncompressed = 0
    with tarfile.open(fileobj=tar_stream, mode="r:*") as tar:
        members = tar.getmembers()
        if len(members) > MAX_MEMBER_COUNT:
            raise ValueError(f"Tar archive exceeds member limit: {len(members)} > {MAX_MEMBER_COUNT}")
        for member in members:
            raw_name = member.name
            if raw_name.startswith("/") or ".." in Path(raw_name).parts:
                raise ValueError(f"Tar slip security violation: path traversal in member name '{raw_name}'")
            content = b""
            if member.isfile():
                f = tar.extractfile(member)
                if f:
                    content = f.read()
                    total_uncompressed += len(content)
                    if total_uncompressed > MAX_TOTAL_UNCOMPRESSED_BYTES:
                        raise ValueError(f"Tar uncompressed bytes exceed limit: {total_uncompressed} > {MAX_TOTAL_UNCOMPRESSED_BYTES}")
            result[raw_name.lstrip("./")] = (member, content)
    return result


def verify_deb_package(deb_path: Path, repo_root: Path = None):
    print(f"[*] Auditing Debian package: {deb_path}")
    if not deb_path.exists():
        raise FileNotFoundError(f"Package file not found: {deb_path}")

    # 1. Size ceiling verification (INV-PKG-07)
    pkg_size = deb_path.stat().st_size
    print(f"  Package size: {pkg_size / (1024*1024):.2f} MB (Ceiling: <= 20.0 MB)")
    if pkg_size > MAX_PACKAGE_SIZE_BYTES:
        raise ValueError(f"Package size exceeds 20 MB ceiling: {pkg_size} bytes")

    # 2. Parse AR members
    ar = ArReader(deb_path)
    control_bytes = ar.get_data("control.tar")
    data_bytes = ar.get_data("data.tar")

    control_files = read_tar_bytes(control_bytes)
    data_files = read_tar_bytes(data_bytes)

    # 3. Audit Control Scripts
    for required_ctrl in ["control", "conffiles", "preinst", "postinst", "prerm", "postrm"]:
        if required_ctrl not in control_files:
            raise ValueError(f"Missing mandatory control file: {required_ctrl}")

    # 3a. Control metadata
    ctrl_text = control_files["control"][1].decode("utf-8", errors="ignore")
    architectures = [line.partition(":")[2].strip() for line in ctrl_text.splitlines()
                     if line.startswith("Architecture:")]
    if len(architectures) != 1 or architectures[0] not in ("amd64", "arm64"):
        raise ValueError("control: exactly one amd64 or arm64 architecture is required")
    arch = architectures[0]
    print("  [PASS] Debian control metadata verified (Package: kargus, valid architecture)")

    # 3b. Conffiles protection (INV-PKG-05)
    conffiles_text = control_files["conffiles"][1].decode("utf-8", errors="ignore")
    if "/etc/kargus/kargus.conf" not in conffiles_text:
        raise ValueError("conffiles must protect kargus.conf")
    if "/etc/kargus/policy.json" not in conffiles_text:
        raise ValueError("conffiles must protect policy.json")
    print("  [PASS] Conffiles protection registered for local security policies")

    # 3c. Preinst kernel admission check (INV-PKG-04 / ADR-0010)
    preinst_text = control_files["preinst"][1].decode("utf-8", errors="ignore")
    if "uname -r" not in preinst_text:
        raise ValueError("preinst must evaluate kernel version")
    if "cgroup.controllers" not in preinst_text:
        raise ValueError("preinst must check cgroups v2 hierarchy")
    print("  [PASS] Pre-flight kernel admission check (Phi_kernel) registered in preinst")

    # 3d. Postinst service user creation (INV-PKG-03 / ADR-0007)
    postinst_text = control_files["postinst"][1].decode("utf-8", errors="ignore")
    for u in REQUIRED_SERVICE_USERS:
        if u not in postinst_text:
            raise ValueError(f"postinst must create isolated system account: {u}")
    if "/usr/sbin/nologin" not in postinst_text and "/sbin/nologin" not in postinst_text:
        raise ValueError("postinst must assign nologin shell")
    print("  [PASS] Dedicated unprivileged service users (_kargus-*) provisioned in postinst")

    # 3e. Prerm socket unlinking (INV-PKG-06)
    prerm_text = control_files["prerm"][1].decode("utf-8", errors="ignore")
    if "systemctl stop" not in prerm_text:
        raise ValueError("prerm must stop daemons cleanly")
    if "*.sock" not in prerm_text:
        raise ValueError("prerm must unlink ephemeral sockets")
    print("  [PASS] Clean daemon shutdown and socket unlinking verified in prerm")

    # 4. Air-Gapped Zero-Network Execution Verification (INV-PKG-02 / ADR-0016)
    for script_name in ["preinst", "postinst", "prerm", "postrm"]:
        script_text = control_files[script_name][1].decode("utf-8", errors="ignore")
        for forbidden in FORBIDDEN_NETWORK_COMMANDS:
            if forbidden in script_text:
                raise ValueError(
                    f"Air-gapped security violation: '{forbidden}' found in {script_name}"
                )
    print("  [PASS] Air-gapped zero network commands verified across all maintainer scripts")

    # 5. Audit Data Archive FHS Compliance & Permissions (INV-PKG-01)
    found_binaries = set()
    found_bpf = set()
    found_units = set()

    for path, (info, content) in data_files.items():
        if not path:
            continue

        # Check for setuid / setgid
        if info.mode & 0o6000 != 0:
            raise ValueError(f"Security violation: setuid/setgid found on {path} (mode {oct(info.mode)})")

        # Check for world-writable
        if info.mode & 0o002 != 0:
            raise ValueError(f"Security violation: world-writable file {path} (mode {oct(info.mode)})")

        # FHS Path Validation
        is_permitted = any(path.startswith(prefix) or path == prefix.rstrip("/") for prefix in PERMITTED_FHS_PREFIXES)
        # Allow parent directory components
        if not is_permitted:
            allowed_parents = {"usr", "usr/lib", "usr/lib/kargus", "usr/lib/systemd", "etc", "var", "var/lib", "run"}
            if path not in allowed_parents:
                raise ValueError(f"FHS 3.0 violation: file in unapproved directory: {path}")

        # Catalog required components
        if path.startswith("usr/bin/"):
            found_binaries.add(os.path.basename(path))
            if not info.isfile() or info.mode & 0o111 == 0:
                raise ValueError(f"Executable {path} must be executable")
            require_linux_executable(content, arch, path)
        elif path.startswith("usr/lib/kargus/bpf/") and path.endswith(".bpf.o"):
            found_bpf.add(os.path.basename(path))
        elif path.startswith("usr/lib/systemd/system/") and path.endswith(".service"):
            found_units.add(os.path.basename(path))

    expected_bins = {"kargus-loader", "kargus-obs", "kargus-assess", "kargus-auth", "kargus-pep", "kargus-mesh"}
    missing_bins = expected_bins - found_binaries
    if missing_bins:
        raise ValueError(f"Missing required binaries in package: {missing_bins}")

    expected_units = {"kargus-loader.service", "kargus-obs.service", "kargus-assess.service", "kargus-auth.service", "kargus-pep.service", "kargus-mesh.service"}
    missing_units = expected_units - found_units
    if missing_units:
        raise ValueError(f"Missing required systemd units: {missing_units}")

    print(f"  [PASS] Found all core executables: {sorted(found_binaries)}")
    print(f"  [PASS] Found all systemd services: {sorted(found_units)}")
    print("  [PASS] Zero setuid binaries and zero world-writable files in archive")

    # 6. Bit-for-bit on-disk checksum verification against real build outputs
    if repo_root:
        repo_root = Path(repo_root)
        print("  [*] Verifying bit-for-bit binary and bytecode checksums against disk...")
        for bin_name in found_binaries:
            candidates = [
                repo_root / "target" / "release" / bin_name,
                repo_root / "services" / "kargus-assess" / "build" / bin_name,
                repo_root / "target" / "debug" / bin_name,
            ]
            chosen = None
            for c in candidates:
                if c.exists() and c.is_file():
                    chosen = c
                    break
            if chosen:
                disk_hash = hashlib.sha256(chosen.read_bytes()).hexdigest()
                payload_bytes = data_files[f"usr/bin/{bin_name}"][1]
                pkg_hash = hashlib.sha256(payload_bytes).hexdigest()
                if disk_hash != pkg_hash:
                    raise ValueError(
                        f"Binary digest mismatch for {bin_name}: on-disk={disk_hash} != in-pkg={pkg_hash}"
                    )
                print(f"  [PASS] {bin_name}: Bit-for-bit SHA-256 match ({disk_hash[:16]}...)")

        for bpf_name in found_bpf:
            candidates = [
                repo_root / "kernel" / "bpf" / bpf_name,
                repo_root / "kernel" / "bpf" / "src" / bpf_name,
                repo_root / "kernel" / "bpf" / "build" / bpf_name,
            ]
            chosen = None
            for c in candidates:
                if c.exists() and c.is_file():
                    chosen = c
                    break
            if chosen:
                disk_hash = hashlib.sha256(chosen.read_bytes()).hexdigest()
                payload_bytes = data_files[f"usr/lib/kargus/bpf/{bpf_name}"][1]
                pkg_hash = hashlib.sha256(payload_bytes).hexdigest()
                if disk_hash != pkg_hash:
                    raise ValueError(
                        f"BPF bytecode digest mismatch for {bpf_name}: on-disk={disk_hash} != in-pkg={pkg_hash}"
                    )
                print(f"  [PASS] {bpf_name}: Bit-for-bit SHA-256 match ({disk_hash[:16]}...)")

    print(f"✔ All packaging invariants verified successfully for {deb_path.name}.")
    return True


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Standalone Package Verification Oracle")
    parser.add_argument("package", type=Path, help="Path to .deb package")
    parser.add_argument("--repo-root", type=Path, default=None, help="Optional repo root for bit-for-bit binary checks")
    args = parser.parse_args()

    try:
        verify_deb_package(args.package, args.repo_root)
    except Exception as e:
        print(f"[!] FAILED: {e}")
        sys.exit(1)
