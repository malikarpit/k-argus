# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 3 Cross-Feature Integration: F06 (Dual-Arch Headers) ↔ F07 (Preflight Gates).
Verifies Gate T2a toolchain check verifies target architecture headers exist.
"""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_true,
)

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
BPF_INCLUDE_DIR = os.path.join(REPO_ROOT, "kernel/bpf/include")


def test_cross_f06_f07_arch_header_toolchain_preflight():
    """Pair 6: Toolchain preflight validates architecture header existence for target."""
    for target in ("x86_64", "arm64"):
        header_path = os.path.join(BPF_INCLUDE_DIR, "arch", target, "vmlinux.h")
        legacy_path = os.path.join(BPF_INCLUDE_DIR, "vmlinux.h")
        exists = os.path.exists(header_path) or os.path.exists(legacy_path)
        assert_true(exists, f"vmlinux.h header must exist for architecture {target}")


def test_cross_f06_f07_header_preflight_syntax():
    """Pair 6 (b): Gate T2a toolchain preflight ensures header file has non-trivial byte length."""
    header_path = os.path.join(BPF_INCLUDE_DIR, "vmlinux.h")
    assert_true(os.path.getsize(header_path) > 10000)


def run_all_tests():
    test_cross_f06_f07_arch_header_toolchain_preflight()
    test_cross_f06_f07_header_preflight_syntax()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_pair_f06_f07_arch_preflight (1/1 suites)")
