# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D25/M2.
Comprehensive verification for Pass D25/M2:
- Executable catalogue of 7 two-kernel fault and receipt procedures (PROC_2K_01 through 07)
- Independent external oracles verifying disk spool, KMR2 receipt, and KGMFRC01 checkpoints
- Dry validation detecting broken bindings and false-green tests
- Post-fault positive controls verifying healthy datapath operation
"""

import os
import sys
import tempfile
import shutil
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
    IndependentTwoKernelOracle,
    ProcedureExecutionResult,
)


def test_d25_m2_two_kernel_fault_and_receipt_procedures_suite() -> None:
    """Pass D25/M2: Executes all seven two-kernel fault and receipt procedures."""
    tmp = Path(tempfile.mkdtemp(prefix="kargus-d25m2-e2e-"))
    try:
        registry = TwoKernelFaultProcedureRegistry(work_dir=tmp)
        results = registry.run_all_procedures()

        assert_equal(len(results), 7)
        for res in results:
            assert_equal(res.status, "PASS")
            assert_ge(res.duration_ms, 0.0)
            assert_true(len(res.oracle_verdict) > 0)

        # Specific check: PROC_2K_01 produced valid request digest
        assert_in("request_digest", results[0].evidence_digests)
        # Specific check: PROC_2K_07 positive control succeeded
        assert_equal(results[6].status, "PASS")

        registry.cleanup()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_d25_m2_dry_validation_and_oracle_integrity() -> None:
    """Pass D25/M2: Validates dry validation binding checks and independent oracle tamper detection."""
    tmp = Path(tempfile.mkdtemp(prefix="kargus-d25m2-oracle-"))
    try:
        registry = TwoKernelFaultProcedureRegistry(work_dir=tmp)
        oracle = IndependentTwoKernelOracle()

        # 1. Dry validation check
        valid, issues = registry.dry_validate_bindings()
        assert_true(valid)
        assert_equal(len(issues), 0)

        # 2. Tampered Spool Detection
        bad_spool = tmp / "corrupt.kgsp"
        bad_spool.write_bytes(b"INVALID_HEADER_DATA_12345678901234567890")
        ok_spool, err_spool = oracle.verify_disk_spool_format(bad_spool)
        assert_false(ok_spool)
        assert_in("Invalid spool magic header", err_spool)

        # 3. Tampered Receipt Detection
        ok_rec, err_rec = oracle.verify_kmr2_receipt_bytes(b"BAD_RECEIPT_BYTES")
        assert_false(ok_rec)
        assert_in("!= 88", err_rec)

        # 4. Tampered Checkpoint Detection
        bad_checkpoint = b"KGMFRC01" + b"\x00" * 152
        ok_cp, err_cp = oracle.verify_checkpoint_integrity(bad_checkpoint)
        assert_false(ok_cp)
        assert_in("integrity hash mismatch", err_cp)

        registry.cleanup()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
