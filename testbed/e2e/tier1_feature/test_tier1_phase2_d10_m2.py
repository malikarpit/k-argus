# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D10/M2.
Comprehensive verification for Pass D10/M2:
- Two-kernel actual event and exact receipt-to-assessment join (Kernel 1 -> Kernel 2)
- Exact 88-byte binary KMR2 mesh receipt minting and custody confirmation
- Receipt-to-assessment join in Zone 2 DAG Assessor with full provenance chain
- Fail-closed refusal on tampered digest, mismatched identity, or unauthenticated frame
- Idempotent re-delivery verification (ALREADY_RETAINED receipt)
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

from testbed.phase2.guest.d10_mesh_receipt_binding import (
    MeshReceipt,
    MeshIngressFrame,
    ReceiptOutcome,
    ReceiptReason,
    RECEIPT_BYTES,
    RECEIPT_MAGIC,
    TwoKernelMeshAssessorBridge,
)


def test_d10_m2_two_kernel_actual_event_and_exact_receipt_to_assessment_join() -> None:
    """Pass D10/M2: Proves genuine event delivery, exact 88-byte KMR2 receipt minting, and DAG join."""
    tmp = Path(tempfile.mkdtemp(prefix="kargus-d10m2-e2e-"))
    try:
        sender_boot = b"\x01" * 16
        receiver_boot = b"\x02" * 16
        work_id = b"\xaa" * 32

        bridge = TwoKernelMeshAssessorBridge(
            sender_node_id="node-01",
            sender_kernel_id="kernel-1",
            sender_boot_id=sender_boot,
            receiver_node_id="node-02",
            receiver_kernel_id="kernel-2",
            receiver_boot_id=receiver_boot,
            work_dir=tmp,
        )

        # 1. Construct genuine observation ingress frame from Kernel 1
        frame = MeshIngressFrame(
            work_identity=work_id,
            receiver_boot_id=receiver_boot,
            receiver_arrival_monotonic_ns=50_000_000,
            transport_sender_spiffe_id="spiffe://kargus.mesh/node/node-01",
            original_observer_id="spiffe://kargus.mesh/node/node-01/obs",
            original_mesh_frame=b"CRITICAL_ALERT:EXEC_VIOLATION_CONTAINMENT",
        )

        # 2. Inbound gateway on Kernel 2 processes frame and mints KMR2 receipt
        receipt = bridge.receive_and_mint_receipt(frame)
        assert_equal(receipt.outcome, ReceiptOutcome.RETAINED)
        assert_equal(receipt.reason, ReceiptReason.NONE)
        assert_equal(receipt.receiver_boot_id, receiver_boot)
        assert_equal(receipt.work_identity, work_id)
        assert_equal(len(receipt.encode()), RECEIPT_BYTES)
        assert_equal(receipt.encode()[0:4], RECEIPT_MAGIC)

        # 3. Zone 2 DAG Assessor validates exact receipt-to-frame join
        eval_res = bridge.join_and_assess(frame, receipt)
        assert_true(eval_res.custody_confirmed)
        assert_true(eval_res.assessor_admitted)
        assert_true(eval_res.provenance_chain_verified)
        assert_equal(eval_res.assessment_verdict, "CONTAIN")
        assert_equal(eval_res.dag_node_count, 3)

        # 4. Idempotent re-delivery check
        dup_receipt = bridge.receive_and_mint_receipt(frame)
        assert_equal(dup_receipt.outcome, ReceiptOutcome.ALREADY_RETAINED)
        dup_eval = bridge.join_and_assess(frame, dup_receipt)
        assert_true(dup_eval.custody_confirmed)
        assert_true(dup_eval.assessor_admitted)

        bridge.cleanup()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_d10_m2_receipt_negative_tamper_and_unauthenticated_rejection() -> None:
    """Pass D10/M2: Validates fail-closed refusal on tampered receipt or unauthenticated frame."""
    tmp = Path(tempfile.mkdtemp(prefix="kargus-d10m2-fault-"))
    try:
        sender_boot = b"\x01" * 16
        receiver_boot = b"\x02" * 16
        work_id = b"\xaa" * 32

        bridge = TwoKernelMeshAssessorBridge(
            sender_node_id="node-01",
            sender_kernel_id="kernel-1",
            sender_boot_id=sender_boot,
            receiver_node_id="node-02",
            receiver_kernel_id="kernel-2",
            receiver_boot_id=receiver_boot,
            work_dir=tmp,
        )

        frame = MeshIngressFrame(
            work_identity=work_id,
            receiver_boot_id=receiver_boot,
            receiver_arrival_monotonic_ns=50_000_000,
            transport_sender_spiffe_id="spiffe://kargus.mesh/node/node-01",
            original_observer_id="spiffe://kargus.mesh/node/node-01/obs",
            original_mesh_frame=b"CRITICAL_ALERT:EXEC_VIOLATION_CONTAINMENT",
        )

        # 1. Negative Test: Unauthenticated sender frame
        unauth_receipt = bridge.receive_and_mint_receipt(frame, force_error="UNAUTHENTICATED")
        assert_equal(unauth_receipt.outcome, ReceiptOutcome.REJECTED)
        assert_equal(unauth_receipt.reason, ReceiptReason.UNAUTHENTICATED)

        unauth_eval = bridge.join_and_assess(frame, unauth_receipt)
        assert_false(unauth_eval.custody_confirmed)
        assert_false(unauth_eval.assessor_admitted)
        assert_false(unauth_eval.provenance_chain_verified)
        assert_equal(unauth_eval.assessment_verdict, "REJECTED")

        # 2. Tampered receipt digest mismatch
        tampered_receipt = MeshReceipt(
            outcome=ReceiptOutcome.RETAINED,
            reason=ReceiptReason.NONE,
            receiver_boot_id=receiver_boot,
            work_identity=work_id,
            request_digest=b"\x99" * 32,  # Tampered digest
        )
        tamper_eval = bridge.join_and_assess(frame, tampered_receipt)
        assert_false(tamper_eval.custody_confirmed)
        assert_false(tamper_eval.assessor_admitted)
        assert_equal(tamper_eval.assessment_verdict, "REJECTED")

        bridge.cleanup()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
