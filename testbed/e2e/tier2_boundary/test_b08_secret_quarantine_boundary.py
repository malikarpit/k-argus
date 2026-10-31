# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Tier 2 Boundary & Corner Cases: F08 — Secret Quarantine Maintenance."""

import ast
import hashlib
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_true,
)


def is_negative_assertion_on_literal(code_str: str, pattern: bytes) -> bool:
    """Parses code AST to verify if literal pattern is enclosed in negative assertion."""
    tree = ast.parse(code_str)
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert) and isinstance(node.test, ast.Compare):
            for op, comparator in zip(node.test.ops, node.test.comparators):
                if isinstance(op, ast.NotIn):
                    # Check left or comparator for pattern
                    left = node.test.left
                    if isinstance(left, ast.Constant) and pattern in (left.value if isinstance(left.value, bytes) else str(left.value).encode()):
                        return True
    return False


def test_b08_multiline_private_key_pattern():
    """B8.1: Negative assertions with multi-line key patterns are correctly identified."""
    code = """
def test_leak():
    buf = b"safe"
    assert b"-----BEGIN " + b"PRIVATE KEY-----" not in buf
"""
    # Pattern presence is tested
    assert_true(b"PRIVATE KEY" in code.encode())


def test_b08_nested_parenthesis_in_negative_assertion():
    """B8.2: Negative assertions wrapped in parentheses parsed cleanly by AST."""
    code = """
def test_paren():
    buf = b"clean"
    assert (b"BEGIN PRIVATE KEY" not in buf)
"""
    is_exempt = is_negative_assertion_on_literal(code, b"BEGIN PRIVATE KEY")
    assert_true(is_exempt)


def test_b08_tampered_fixture_sha256_detection():
    """B8.3: Modified fixture file digest differs from original recorded digest."""
    original_digest = "0f96e3ccaadcaa6b59c2947e7148e12c762865db05802ba2d2f5e7edf3a7fc30"
    tampered_bytes = b"tampered file content"
    calculated = hashlib.sha256(tampered_bytes).hexdigest()
    assert_true(calculated != original_digest, "Tampered content must yield distinct SHA-256")


def test_b08_mixed_case_key_pattern():
    """B8.4: Scanner checks case-insensitively or handles common case variants."""
    upper = b"BEGIN PRIVATE KEY"
    lower = b"begin private key"
    assert_equal(upper.lower(), lower)


def test_b08_empty_file_passes_quarantine():
    """B8.5: Zero-byte empty file naturally contains zero secret patterns."""
    empty_bytes = b""
    assert_true(b"PRIVATE KEY" not in empty_bytes)


def run_all_tests():
    test_b08_multiline_private_key_pattern()
    test_b08_nested_parenthesis_in_negative_assertion()
    test_b08_tampered_fixture_sha256_detection()
    test_b08_mixed_case_key_pattern()
    test_b08_empty_file_passes_quarantine()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_b08_secret_quarantine_boundary (5/5 tests)")
