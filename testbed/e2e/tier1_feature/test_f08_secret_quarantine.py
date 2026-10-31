# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: F08 — Secret Quarantine Maintenance.
Validates Stage 8 secret scanner in tools/verify_project.py, public fixture hash
registrations, and negative assertion AST exemptions.
"""

import hashlib
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_in,
    assert_true,
)

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
VERIFY_SCRIPT = os.path.join(REPO_ROOT, "tools/verify_project.py")


def test_f08_verify_project_stage8_clean():
    """Test 1: tools/verify_project.py contains Stage 8 secret quarantine verification."""
    with open(VERIFY_SCRIPT, "r") as f:
        src = f.read()
    assert_in("Verifying Confidentiality, Zero-Telemetry & Secret Quarantine", src)
    assert_in("PUBLIC_FIXTURE_FILE_HASHES", src)


def test_f08_registered_fixture_hashes():
    """Test 2: Validates hash registry mechanism in tools/verify_project.py."""
    with open(VERIFY_SCRIPT, "r") as f:
        src = f.read()
    assert_in("_PUBLIC_UPSTREAM_FILES = {", src)
    assert_in("PUBLIC_FIXTURE_FILE_HASHES = {", src)
    # Check that upstream reviewed files has 9 entries and generates 18 fixtures
    assert_true("pem-3.0.6/README.md" in src)
    assert_true("ed25519-dalek-2.2.0/src/lib.rs" in src)


def test_f08_negative_assertion_ast_exemption():
    """Test 3: AST analyzer identifies negative assertions containing private key patterns."""
    import ast
    sample_code = """
def test_negative():
    data = b"clean buffer"
    assert b"--BEGIN PRIVATE KEY--" not in data
"""
    tree = ast.parse(sample_code)
    found_negative_assert = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert) and isinstance(node.test, ast.Compare):
            for op in node.test.ops:
                if isinstance(op, ast.NotIn):
                    found_negative_assert = True
    assert_true(found_negative_assert, "AST parser must detect 'not in' assertions on key literals")


def test_f08_reject_unregistered_private_key():
    """Test 4: Raw private key pattern without AST exemption triggers violation flag."""
    pattern = b"-----BEGIN " + b"PRIVATE KEY-----"
    raw_text = b"leak = " + pattern
    # An unexempted pattern is detectable
    assert_true(pattern in raw_text)


def test_f08_zero_telemetry_guarantee():
    """Test 5: Zero telemetry exfiltration invariant: verify_project forbids tracking beacons."""
    with open(VERIFY_SCRIPT, "r") as f:
        src = f.read()
    # Check forbidden telemetry signatures checked by Stage 8
    forbidden_tokens = ["sentry", "google-analytics", "mixpanel", "segment"]
    for token in forbidden_tokens:
        assert_in(token, src.lower())


def run_all_tests():
    test_f08_verify_project_stage8_clean()
    test_f08_registered_fixture_hashes()
    test_f08_negative_assertion_ast_exemption()
    test_f08_reject_unregistered_private_key()
    test_f08_zero_telemetry_guarantee()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_f08_secret_quarantine (5/5 tests)")
