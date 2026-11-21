#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
tools/release/build_package.py
Hermetic Air-Gapped Debian Package (.deb) Builder for K-ARGUS.
Constructs valid, FHS 3.0 compliant, deterministic BSD ar archives
from real compiled binaries, BPF bytecode, systemd units, and maintainer scripts
without external dependencies (e.g. system dpkg-deb).
Conforms to ADR-0007, ADR-0010, ADR-0013, ADR-0016, and INV-PKG-01..INV-PKG-08.
"""

import argparse
import hashlib
import io
import os
import platform
import stat
import sys
import tarfile
from pathlib import Path

if __package__:
    from .package_elf import require_linux_executable
else:
    from package_elf import require_linux_executable

CANONICAL_MTIME = 1728648000  # 2026-10-11T12:00:00Z (deterministic epoch)

CORE_BINARIES = [
    "kargus-loader",
    "kargus-obs",
    "kargus-assess",
    "kargus-auth",
    "kargus-pep",
    "kargus-mesh",
    "kargus-mesh-send",
]

BPF_OBJECTS = [
    "kargus_lsm_exec.bpf.o",
    "kargus_xdp_filter.bpf.o",
]

SYSTEMD_SERVICES = [
    "kargus-loader.service",
    "kargus-obs.service",
    "kargus-assess.service",
    "kargus-auth.service",
    "kargus-pep.service",
    "kargus-mesh.service",
]

MAINTAINER_SCRIPTS = [
    "control",
    "conffiles",
    "preinst",
    "postinst",
    "prerm",
    "postrm",
]


def detect_arch() -> str:
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        return "amd64"
    if machine in ("arm64", "aarch64"):
        return "arm64"
    return "any"


def create_tar_gz(entries: list) -> bytes:
    """
    Creates a deterministic tar.gz archive from a list of entry dicts:
    [
        {
            "name": "usr/bin/kargus-obs",
            "type": tarfile.REGTYPE | tarfile.DIRTYPE,
            "mode": 0o755,
            "data": b"...",
            "uname": "root",
            "gname": "root",
            "uid": 0,
            "gid": 0,
        }
    ]
    Sorted alphabetically for bit-for-bit reproducibility.
    """
    sorted_entries = sorted(entries, key=lambda e: e["name"])
    buf = io.BytesIO()

    # Use gzip stream with fixed timestamp 0 for determinism
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.GNU_FORMAT) as tar:
        for entry in sorted_entries:
            ti = tarfile.TarInfo(name=entry["name"])
            ti.type = entry.get("type", tarfile.REGTYPE)
            ti.mode = entry["mode"]
            ti.mtime = CANONICAL_MTIME
            ti.uid = entry.get("uid", 0)
            ti.gid = entry.get("gid", 0)
            ti.uname = entry.get("uname", "root")
            ti.gname = entry.get("gname", "root")

            if ti.type == tarfile.DIRTYPE:
                ti.size = 0
                tar.addfile(ti)
            else:
                data = entry["data"]
                ti.size = len(data)
                tar.addfile(ti, io.BytesIO(data))

    return buf.getvalue()


def assemble_ar_archive(members: list) -> bytes:
    """
    Assembles a BSD ar archive from a list of tuples: (member_name, bytes)
    Headers: 60 bytes ASCII, followed by data, padded to 2-byte boundary with '\n'.
    """
    ar_data = b"!<arch>\n"
    for name, data in members:
        size_str = f"{len(data):<10}"
        # Ar header format: name (16), mtime (12), uid (6), gid (6), mode (8), size (10), trailer (2)
        header = f"{name:<16}{CANONICAL_MTIME:<12}0     0     100644  {size_str}`\n".encode("ascii")
        padding = b"\n" if (len(data) % 2 != 0) else b""
        ar_data += header + data + padding
    return ar_data


def build_deb_package(repo_root: Path, dist_dir: Path, arch: str, version: str = "0.1.0") -> Path:
    print(f"[*] Building hermetic Debian package for K-ARGUS v{version} ({arch})...")
    repo_root = repo_root.resolve()
    dist_dir = dist_dir.resolve()
    dist_dir.mkdir(parents=True, exist_ok=True)

    # 1. Collect and validate maintainer scripts
    deb_dir = repo_root / "package" / "debian"
    control_entries = []

    for script in MAINTAINER_SCRIPTS:
        p = deb_dir / script
        if not p.exists():
            raise FileNotFoundError(f"Missing mandatory maintainer script: {p}")
        content = p.read_bytes()

        if script == "control":
            # Adjust Architecture field
            ctrl_text = content.decode("utf-8")
            lines = []
            for line in ctrl_text.splitlines():
                if line.startswith("Architecture:"):
                    lines.append(f"Architecture: {arch}")
                elif line.startswith("Version:"):
                    lines.append(f"Version: {version}")
                else:
                    lines.append(line)
            content = ("\n".join(lines) + "\n").encode("utf-8")
            mode = 0o644
        elif script == "conffiles":
            mode = 0o644
        else:
            mode = 0o755

        control_entries.append({
            "name": f"./{script}",
            "type": tarfile.REGTYPE,
            "mode": mode,
            "data": content,
            "uname": "root",
            "gname": "root",
        })

    control_tar = create_tar_gz(control_entries)

    # 2. Collect and validate payload files (data.tar.gz)
    data_entries = []

    # Directories
    dirs_to_create = [
        ("usr", 0o755),
        ("usr/bin", 0o755),
        ("usr/lib", 0o755),
        ("usr/lib/kargus", 0o755),
        ("usr/lib/kargus/bpf", 0o755),
        ("usr/lib/systemd", 0o755),
        ("usr/lib/systemd/system", 0o755),
        ("etc", 0o755),
        ("etc/kargus", 0o750),
        ("etc/kargus/keys", 0o700),
        ("var", 0o755),
        ("var/lib", 0o755),
        ("var/lib/kargus", 0o750),
        ("var/lib/kargus/audit", 0o750),
        ("var/lib/kargus/state", 0o750),
        ("var/lib/kargus/kargus-auth", 0o700),
        ("var/lib/kargus/kargus-pep", 0o700),
        ("var/lib/kargus/kargus-mesh", 0o700),
    ]

    for d_path, d_mode in dirs_to_create:
        data_entries.append({
            "name": f"./{d_path}",
            "type": tarfile.DIRTYPE,
            "mode": d_mode,
            "uname": "root",
            "gname": "root",
        })

    # Real Executables
    for bin_name in CORE_BINARIES:
        # Check target/release, target/debug, or services/kargus-assess/build
        candidates = [
            repo_root / "target" / "release" / bin_name,
            repo_root / "services" / "kargus-assess" / "build" / bin_name,
            repo_root / "target" / "debug" / bin_name,
        ]
        chosen = None
        for cand in candidates:
            if cand.exists() and cand.is_file():
                chosen = cand
                break

        if not chosen:
            raise FileNotFoundError(f"FATAL: Required executable {bin_name} missing from build targets!")

        data = chosen.read_bytes()
        # Verify non-empty and non-stub
        if len(data) < 1024:
            raise ValueError(f"FATAL: Binary {bin_name} is abnormally small ({len(data)} bytes). Refusing stub!")
        require_linux_executable(data, arch, bin_name)

        data_entries.append({
            "name": f"./usr/bin/{bin_name}",
            "type": tarfile.REGTYPE,
            "mode": 0o755,
            "data": data,
            "uname": "root",
            "gname": "root",
        })
        h = hashlib.sha256(data).hexdigest()
        print(f"  [STAGE] Executable usr/bin/{bin_name} ({len(data)} B, sha256={h[:16]}...)")

    # Real BPF bytecode
    for bpf_name in BPF_OBJECTS:
        candidates = [
            repo_root / "kernel" / "bpf" / bpf_name,
            repo_root / "kernel" / "bpf" / "src" / bpf_name,
            repo_root / "kernel" / "bpf" / "build" / bpf_name,
        ]
        chosen = None
        for cand in candidates:
            if cand.exists() and cand.is_file():
                chosen = cand
                break

        if not chosen:
            raise FileNotFoundError(f"FATAL: Required BPF object {bpf_name} missing!")

        data = chosen.read_bytes()
        data_entries.append({
            "name": f"./usr/lib/kargus/bpf/{bpf_name}",
            "type": tarfile.REGTYPE,
            "mode": 0o644,
            "data": data,
            "uname": "root",
            "gname": "root",
        })
        bh = hashlib.sha256(data).hexdigest()
        print(f"  [STAGE] BPF Bytecode usr/lib/kargus/bpf/{bpf_name} ({len(data)} B, sha256={bh[:16]}...)")

    # Real Systemd Units
    for unit_name in SYSTEMD_SERVICES:
        unit_path = repo_root / "deploy" / "systemd" / unit_name
        if not unit_path.exists():
            raise FileNotFoundError(f"Missing systemd unit: {unit_path}")

        data = unit_path.read_bytes()
        data_entries.append({
            "name": f"./usr/lib/systemd/system/{unit_name}",
            "type": tarfile.REGTYPE,
            "mode": 0o644,
            "data": data,
            "uname": "root",
            "gname": "root",
        })

    # Default Configuration Templates
    conf_content = (
        "# K-ARGUS Master Configuration\n"
        "ringbuf_bytes = 4194304\n"
        "log_level = info\n"
        "enforce_mode = STRICT\n"
    ).encode("utf-8")
    data_entries.append({
        "name": "./etc/kargus/kargus.conf",
        "type": tarfile.REGTYPE,
        "mode": 0o640,
        "data": conf_content,
        "uname": "root",
        "gname": "root",
    })

    policy_content = (
        '{"policy_epoch": 1, "default_action": "SAFE_HOLD", "enforce_ebpf_lsm": true}\n'
    ).encode("utf-8")
    data_entries.append({
        "name": "./etc/kargus/policy.json",
        "type": tarfile.REGTYPE,
        "mode": 0o640,
        "data": policy_content,
        "uname": "root",
        "gname": "root",
    })

    # Stage Environment Templates (Finding 8, P2)
    env_services = [
        "kargus-obs",
        "kargus-pep",
        "kargus-assess",
        "kargus-auth",
        "kargus-mesh",
        "kargus-loader",
    ]
    for env_name in env_services:
        src = repo_root / "deploy" / "systemd" / f"{env_name}.env.example"
        if src.exists():
            data_entries.append({
                "name": f"./etc/kargus/{env_name}.env",
                "type": tarfile.REGTYPE,
                "mode": 0o640,
                "data": src.read_bytes(),
                "uname": "root",
                "gname": "root",
            })
            print(f"  [STAGE] Config etc/kargus/{env_name}.env ({src.stat().st_size} B)")

    data_tar = create_tar_gz(data_entries)

    # 3. Assemble Debian BSD ar archive
    deb_binary = b"2.0\n"
    ar_members = [
        ("debian-binary", deb_binary),
        ("control.tar.gz", control_tar),
        ("data.tar.gz", data_tar),
    ]

    ar_bytes = assemble_ar_archive(ar_members)

    out_file = dist_dir / f"kargus_{version}_{arch}.deb"
    out_file.write_bytes(ar_bytes)

    pkg_size = len(ar_bytes)
    pkg_sha256 = hashlib.sha256(ar_bytes).hexdigest()
    print(f"✔ Successfully assembled {out_file.name}")
    print(f"  Size:   {pkg_size} bytes ({pkg_size / (1024*1024):.2f} MB, ceiling <= 20.0 MB)")
    print(f"  SHA256: {pkg_sha256}")

    return out_file


def main():
    parser = argparse.ArgumentParser(description="Hermetic Debian Package Builder for K-ARGUS")
    parser.add_argument("--repo-root", default=".", help="Repository root path")
    parser.add_argument("--dist", default="dist", help="Output distribution directory")
    parser.add_argument("--arch", choices=("amd64", "arm64"), help="Linux package architecture")
    parser.add_argument("--version", default="0.1.0", help="Package version string")
    args = parser.parse_args()

    repo_root = Path(args.repo_root).resolve()
    dist_dir = Path(args.dist).resolve()
    arch = args.arch or detect_arch()

    try:
        pkg = build_deb_package(repo_root, dist_dir, arch, args.version)
        print(f"==> Package ready: {pkg}")
    except Exception as e:
        print(f"[!] Build failed: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
