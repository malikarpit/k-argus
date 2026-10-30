#!/usr/bin/env python3
"""Read-only Linux observation prerequisites; never builds, loads or attaches BPF."""
import argparse
import json
from pathlib import Path
import platform
import re
import shutil

TEXT_LIMIT = 4096


def read_prefix(path, limit):
    with Path(path).open("rb") as stream:
        return stream.read(limit)


def read_small_text(path):
    value = read_prefix(path, TEXT_LIMIT + 1)
    if len(value) > TEXT_LIMIT:
        raise ValueError("prerequisite text exceeds bounded limit")
    return value.decode("utf-8").strip()


def collect(build_only=False, runtime_only=False):
    checks = []
    report = {"schema_version": 1, "result": "BLOCKED", "checks": checks,
              "runtime_acceptance": "NOT_RUN", "pinned_toolchain": "NOT_VERIFIED"}

    def check(identity, present, detail):
        checks.append({"id": identity, "status": "PASS" if present else "BLOCKED", "detail": detail})

    if not build_only:
        system = platform.system()
        check("linux", system == "Linux", system)
        if system != "Linux":
            return report
        machine = platform.machine()
        release = platform.release()
        check("supported_architecture", machine == "x86_64", machine)
        version = re.match(r"^(\d+)\.(\d+)\.(\d+)(?:[-+.]|$)", release)
        check("minimum_kernel", bool(version and tuple(map(int, version.groups())) >= (5, 15, 0)), release)
        try:
            active = read_small_text("/sys/kernel/security/lsm").split(",")
            check("active_bpf_lsm", "bpf" in active, "exact active LSM token required")
        except (OSError, ValueError) as error:
            check("active_bpf_lsm", False, type(error).__name__)
        try:
            header = read_prefix("/sys/kernel/btf/vmlinux", 24)
            byteorder = "little" if header[:2] == b"\x9f\xeb" else "big"
            check("kernel_btf_prefix", len(header) == 24 and header[:2] in (b"\x9f\xeb", b"\xeb\x9f")
                  and header[2] == 1 and int.from_bytes(header[4:8], byteorder) >= 24,
                  "header prefix only; full BTF validation NOT_RUN")
        except OSError as error:
            check("kernel_btf_prefix", False, type(error).__name__)
        try:
            controllers = read_small_text("/sys/fs/cgroup/cgroup.controllers").split()
            check("cgroup_v2", "pids" in controllers, "v2 controller file with pids required")
        except (OSError, ValueError) as error:
            check("cgroup_v2", False, type(error).__name__)

    if not runtime_only:
        for tool in ("make", "clang", "llvm-strip", "bpftool", "pkg-config"):
            check("tool_" + tool, shutil.which(tool) is not None, "PATH presence only; version/target/link closure NOT_VERIFIED")

    if all(item["status"] == "PASS" for item in checks):
        report["result"] = "PREREQUISITES_PRESENT"
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-only", action="store_true", help="Gate T2a: Check build toolchain prerequisites only")
    parser.add_argument("--runtime-only", action="store_true", help="Gate T2b: Check Linux runtime environment prerequisites only")
    args = parser.parse_args()
    report = collect(build_only=args.build_only, runtime_only=args.runtime_only)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["result"] == "PREREQUISITES_PRESENT" else 2


if __name__ == "__main__":
    raise SystemExit(main())
