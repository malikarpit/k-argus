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

def export_to_directory(target_dir: Path):
    print(f"[*] Preparing public release export to: {target_dir}")
    if target_dir.exists():
        shutil.rmtree(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    
    for item_name in PUBLIC_INCLUSIONS:
        src = WORKSPACE / item_name
        dest = target_dir / item_name
        if not src.exists():
            print(f"[!] Warning: item does not exist: {src}")
            continue
        if src.is_dir():
            shutil.copytree(src, dest, ignore=shutil.ignore_patterns(".DS_Store", "__pycache__", "target"))
            print(f"  [+] Copied directory: {item_name}/")
        else:
            shutil.copy2(src, dest)
            print(f"  [+] Copied file: {item_name}")
            
    print(f"[✔] Public release exported successfully to {target_dir}")
    print("[*] To push to your public GitHub repo:")
    print(f"    cd {target_dir}")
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
