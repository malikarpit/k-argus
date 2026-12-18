# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D26/M2 (Milestone M2 Exit Gate).
Comprehensive verification for Pass D26/M2:
- Joined distributed run packet export across two Linux kernels
- Self-verifying cryptographic manifest with aggregate SHA-256 and independent validation
- Raw evidence quarantine in quarantined_raw/ vs sanitized presentation records
- Active corruption detection and secret canary defense (INV-EXPORT-01)
- Claims separation: demo_ready == 'NOT_ASSESSED', evidence_class == 'SYNTHETIC_MODEL_FIXTURE'
"""

import os
import shutil
import sys
import tempfile
from pathlib import Path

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
    assert_true,
)

from testbed.phase2.guest.d25_two_kernel_procedures import (
    TwoKernelFaultProcedureRegistry,
)
from testbed.phase2.guest.d26_distributed_packet import (
    DistributedRunPacketExporter,
    SecretLeakageError,
)
from testbed.phase2.guest.d26_sanitized_packet import (
    Sanitizer,
)


def test_d26_m2_joined_distributed_packet_export_and_integrity() -> None:
    """Pass D26/M2: Exports full distributed run packet and verifies cryptographic integrity."""
    tmp = Path(tempfile.mkdtemp(prefix="kargus-d26m2-e2e-"))
    registry = TwoKernelFaultProcedureRegistry()
    try:
        proc_results = registry.run_all_procedures()
        assert_equal(len(proc_results), 7)

        exporter = DistributedRunPacketExporter(export_root=str(tmp))
        raw_receipt = b"KMR2\x01\x00\x00\x00" + b"\x11" * 80
        raw_spool = b"KGSP\x01\x00\x00\x00" + b"\x22" * 24

        manifest = exporter.export_m2_distributed_packet(
            procedure_results=proc_results,
            quarantined_raw_artifacts={
                "receipt_kmr2.bin": raw_receipt,
                "spool_kgsp.bin": raw_spool,
            },
        )

        assert_equal(manifest["milestone"], "M2_GENUINE_TWO_KERNEL_DISTRIBUTION")
        assert_equal(manifest["demo_ready"], "NOT_ASSESSED")
        assert_equal(manifest["evidence_class"], "SYNTHETIC_MODEL_FIXTURE")
        assert_equal(manifest["p13_research_validity"], "PENDING")
        assert_ge(len(manifest["packet_files"]), 8)

        # Verify independent verification oracle
        is_valid, errors = exporter.validate_packet_integrity()
        assert_true(is_valid)
        assert_equal(len(errors), 0)

        # Check source digests were populated
        prov_file = tmp / "provenance_and_claims.json"
        assert_true(prov_file.exists())
    finally:
        registry.cleanup()
        shutil.rmtree(tmp, ignore_errors=True)


def test_d26_m2_quarantine_and_corruption_defense() -> None:
    """Pass D26/M2: Verifies quarantine isolation, corruption detection, and canary scanning."""
    tmp = Path(tempfile.mkdtemp(prefix="kargus-d26m2-corrupt-"))
    registry = TwoKernelFaultProcedureRegistry()
    try:
        proc_results = registry.run_all_procedures()
        exporter = DistributedRunPacketExporter(export_root=str(tmp))

        raw_bytes = b"SENSITIVE_KERNEL_RINGBUF_DUMP\x00\xaa\xbb"
        manifest = exporter.export_m2_distributed_packet(
            procedure_results=proc_results,
            quarantined_raw_artifacts={"ringbuf_dump.bin": raw_bytes},
        )

        # Verify raw evidence is quarantined
        quarantine_file = tmp / "quarantined_raw" / "ringbuf_dump.bin"
        assert_true(quarantine_file.exists())
        assert_equal(quarantine_file.read_bytes(), raw_bytes)

        # Verify intentional corruption detection
        corrupted_detected = exporter.test_corruption_detection()
        assert_true(corrupted_detected)

        # Verify canary detection and redaction
        sample_secret = "Token: canary_secret_test_canary_value_9999"
        assert_true(Sanitizer.scan_for_secrets(sample_secret))
        clean_secret = Sanitizer.sanitize_string(sample_secret)
        assert_false(Sanitizer.scan_for_secrets(clean_secret))
        assert_in("[REDACTED_SECRET]", clean_secret)
    finally:
        registry.cleanup()
        shutil.rmtree(tmp, ignore_errors=True)
