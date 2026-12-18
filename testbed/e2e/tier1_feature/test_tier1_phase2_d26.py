# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D26/M1.
Comprehensive verification for Pass D26/M1:
- Sanitized run packet export for live and refused incidents
- Zero secret leakage and canary string scanning
- Self-verifying manifest validation
"""

import os
import sys
import tempfile

# Ensure repository root and modules are in sys.path
E2E_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TESTBED_DIR = os.path.dirname(E2E_DIR)
REPO_ROOT = os.path.dirname(TESTBED_DIR)
if TESTBED_DIR not in sys.path:
    sys.path.insert(0, TESTBED_DIR)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
if os.path.join(REPO_ROOT, "testbed/phase2/guest") not in sys.path:
    sys.path.insert(0, os.path.join(REPO_ROOT, "testbed/phase2/guest"))

from e2e.common.assertions import (
    assert_equal,
    assert_false,
    assert_ge,
    assert_in,
    assert_not_equal,
    assert_not_in,
    assert_true,
)

from testbed.phase2.guest.d25_oracle_registry import (
    LocalIncidentExecutionHarness,
)
from testbed.phase2.guest.d26_sanitized_packet import (
    RunPacketExporter,
    Sanitizer,
)


def test_d26_sanitized_run_packet_lifecycle() -> None:
    """Pass D26/M1: Exports and independently validates sanitized run packet without secret leaks."""
    harness = LocalIncidentExecutionHarness()
    admitted = harness.execute_genuine_incident_loop()
    refusals = harness.execute_negative_refusal_controls()

    tmp_dir = tempfile.mkdtemp()
    exporter = RunPacketExporter(export_root=tmp_dir)

    manifest = exporter.export_m1_run_packet(admitted, refusals)
    assert_equal(len(manifest["packet_files"]), 3)

    is_valid, errors = exporter.validate_packet_integrity()
    assert_true(is_valid)
    assert_equal(len(errors), 0)


def test_d26_secret_leak_quarantine() -> None:
    """Pass D26/M1: Detects canary secrets and redacts them cleanly."""
    sample = "Encountered key: -----" + "BEGIN RSA " + "PRIVATE KEY----- ABCD -----" + "END RSA " + "PRIVATE KEY-----"
    assert_true(Sanitizer.scan_for_secrets(sample))
    clean = Sanitizer.sanitize_string(sample)
    assert_false(Sanitizer.scan_for_secrets(clean))
    assert_in("[REDACTED_SECRET]", clean)
    clean = Sanitizer.sanitize_string(sample)
    assert_false(Sanitizer.scan_for_secrets(clean))
    assert_in("[REDACTED_SECRET]", clean)
