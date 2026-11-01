#!/usr/bin/env python3
"""
tools/export_public_release.py — Public Release Harvester & Sync Tool
Exports the curated public tier of K-ARGUS from the internal private repository
into a clean, standalone directory or public git release branch.

Excludes:
- specs/ (Internal working specs, 1,055 mathematical invariants, archaeology dossiers)
- tools/p13_recorder/ (Empirical research trial runner)
- scratch/ (Temporary build/debug scripts)

Includes:
- Root files (README.md, Makefile, Cargo.toml, rust-toolchain.toml, LICENSE, SECURITY.md)
- crates/ (All 6 Rust workspace crates + eBPF probes)
- proto/ (Protocol Buffers v3 schemas)
- docs/ (Curated public documentation)
- deploy/ (Production systemd, seccomp, and Kubernetes manifests)
- testbed/ (Local network namespace testbeds)
"""

import os
import shutil
import sys
import argparse
import subprocess
from pathlib import Path

WORKSPACE = Path("/Users/arpit/projects/k-mesh")

PUBLIC_INCLUSIONS = [
    "Cargo.toml",
    "Makefile",
    "README.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "rust-toolchain.toml",
    ".editorconfig",
    ".gitignore",
    "crates",
    "proto",
    "docs",
    "deploy",
    "testbed",
]

def validate_export_target(target_dir: Path) -> Path:
    target_resolved = target_dir.resolve()
    workspace_resolved = WORKSPACE.resolve()
    
    if target_resolved == workspace_resolved:
        raise ValueError(f"Destination path cannot be the workspace directory: {target_resolved}")
    if target_resolved in workspace_resolved.parents:
        raise ValueError(f"Destination path cannot be a parent of the workspace directory: {target_resolved}")
    if workspace_resolved in target_resolved.parents:
        raise ValueError(f"Destination path cannot be inside the workspace directory: {target_resolved}")
    if target_resolved in (Path("/").resolve(), Path.home().resolve()):
        raise ValueError(f"Destination path cannot be the filesystem root or user home directory: {target_resolved}")
    
    system_paths = {Path(p).resolve() for p in ("/etc", "/var", "/usr", "/bin", "/sbin", "/sys", "/proc", "/dev")}
    if target_resolved in system_paths:
        raise ValueError(f"Destination path cannot be a critical system directory: {target_resolved}")
        
    return target_resolved

def export_to_directory(target_dir: Path):
    target_resolved = validate_export_target(target_dir)
    print(f"[*] Preparing public release export to: {target_resolved}")
    if target_resolved.exists():
        shutil.rmtree(target_resolved)
    target_resolved.mkdir(parents=True, exist_ok=True)
    
    for item_name in PUBLIC_INCLUSIONS:
        src = WORKSPACE / item_name
        dest = target_resolved / item_name
        if not src.exists():
            print(f"[!] Warning: item does not exist: {src}")
            continue
        if src.is_dir():
            shutil.copytree(src, dest, ignore=shutil.ignore_patterns(".DS_Store", "__pycache__", "target"))
            print(f"  [+] Copied directory: {item_name}/")
        else:
            shutil.copy2(src, dest)
            print(f"  [+] Copied file: {item_name}")
            
    print(f"[✔] Public release exported successfully to {target_resolved}")
    print("[*] To push to your public GitHub repo:")
    print(f"    cd {target_resolved}")
    print("    git init")
    print("    git add .")
    print('    git commit -m "feat: initial public release of K-ARGUS"')
    print("    git remote add origin https://github.com/malikarpit/k-argus.git")
    print("    git branch -M main")
    print("    git push -u origin main --force")

def main():
    parser = argparse.ArgumentParser(description="Export public release of K-ARGUS")
    parser.add_argument("--out", type=str, default="/tmp/kargus-public-release", help="Destination export directory")
    args = parser.parse_args()
    
    target_dir = Path(args.out)
    export_to_directory(target_dir)

if __name__ == "__main__":
    main()
