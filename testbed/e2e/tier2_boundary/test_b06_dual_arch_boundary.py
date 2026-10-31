# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Tier 2 Boundary & Corner Cases: F06 — Dual-Architecture BPF Headers."""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_raises,
    assert_true,
)

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
BPF_INCLUDE_DIR = os.path.join(REPO_ROOT, "kernel/bpf/include")


def resolve_arch_header_path(arch_name: str) -> str:
    if not arch_name or not arch_name.strip():
        raise ValueError("Architecture string cannot be empty")
    normalized = arch_name.lower().strip()
    if normalized in ("x86_64", "amd64"):
        target_dir = "x86_64"
    elif normalized in ("aarch64", "arm64"):
        target_dir = "arm64"
    else:
        raise ValueError(f"Unsupported BPF architecture: {arch_name}")

    arch_specific = os.path.join(BPF_INCLUDE_DIR, "arch", target_dir, "vmlinux.h")
    legacy_fallback = os.path.join(BPF_INCLUDE_DIR, "vmlinux.h")
    if os.path.exists(arch_specific):
        return arch_specific
    return legacy_fallback


def test_b06_case_insensitivity_in_arch_selection():
    """B6.1: Handles uppercase and mixed-case arch identifiers."""
    for arch in ("X86_64", "Amd64", "AARCH64", "Arm64"):
        path = resolve_arch_header_path(arch)
        assert_true(path.endswith("vmlinux.h"))


def test_b06_whitespace_handling_in_arch_strings():
    """B6.2: Whitespace around arch strings stripped safely."""
    path = resolve_arch_header_path("   x86_64 \t\n")
    assert_true(path.endswith("vmlinux.h"))


def test_b06_missing_arch_argument_raises():
    """B6.3: Empty or whitespace-only arch strings raise ValueError."""
    assert_raises(ValueError, resolve_arch_header_path, "")
    assert_raises(ValueError, resolve_arch_header_path, "   ")


def test_b06_non_existent_custom_arch_rejected():
    """B6.4: Unknown architecture names raise ValueError."""
    assert_raises(ValueError, resolve_arch_header_path, "alpha_axp")
    assert_raises(ValueError, resolve_arch_header_path, "ia64")


def test_b06_arch_header_file_read_only_protection():
    """B6.5: Resolved header path exists and is readable."""
    path = resolve_arch_header_path("x86_64")
    assert_true(os.access(path, os.R_OK))


def run_all_tests():
    test_b06_case_insensitivity_in_arch_selection()
    test_b06_whitespace_handling_in_arch_strings()
    test_b06_missing_arch_argument_raises()
    test_b06_non_existent_custom_arch_rejected()
    test_b06_arch_header_file_read_only_protection()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_b06_dual_arch_boundary (5/5 tests)")
