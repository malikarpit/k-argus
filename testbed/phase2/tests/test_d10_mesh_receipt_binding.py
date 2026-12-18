# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit Tests for D10/M2 Two-Kernel Mesh Receipt Binding and Assessment Join.
"""

import os
import sys
import unittest
import tempfile
from pathlib import Path

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from testbed.phase2.guest.d10_mesh_receipt_binding import (
    MeshReceipt,
    MeshIngressFrame,
    ReceiptOutcome,
    ReceiptReason,
    RECEIPT_BYTES,
    RECEIPT_MAGIC,
    MeshReceiptError,
    TwoKernelMeshAssessorBridge,
)


class TestMeshReceiptBinding(unittest.TestCase):
    def setUp(self):
        self.receiver_boot = b"\x02" * 16
        self.work_id = b"\xaa" * 32
        self.digest = b"\xbb" * 32

    def test_receipt_codec_and_invariants(self):
        """Test encoding, decoding, and byte layout of canonical 88-byte KMR2 receipt."""
        receipt = MeshReceipt(
            outcome=ReceiptOutcome.RETAINED,
            reason=ReceiptReason.NONE,
            receiver_boot_id=self.receiver_boot,
            work_identity=self.work_id,
            request_digest=self.digest,
        )
        encoded = receipt.encode()
        self.assertEqual(len(encoded), RECEIPT_BYTES)
        self.assertEqual(encoded[0:4], RECEIPT_MAGIC)

        decoded = MeshReceipt.decode(encoded)
        self.assertEqual(decoded.outcome, ReceiptOutcome.RETAINED)
        self.assertEqual(decoded.reason, ReceiptReason.NONE)
        self.assertEqual(decoded.receiver_boot_id, self.receiver_boot)
        self.assertEqual(decoded.work_identity, self.work_id)
        self.assertEqual(decoded.request_digest, self.digest)

    def test_receipt_malformed_rejections(self):
        """Test rejection of malformed or inconsistent receipts."""
        # Invalid length
        with self.assertRaises(MeshReceiptError):
            MeshReceipt.decode(b"SHORT")

        # Inconsistent outcome / reason: Retained with reason Invalid
        buf = bytearray(RECEIPT_BYTES)
        buf[0:4] = RECEIPT_MAGIC
        buf[4] = int(ReceiptOutcome.RETAINED)
        buf[5] = int(ReceiptReason.INVALID)  # Inconsistent! Retained must have NONE
        buf[8:24] = self.receiver_boot
        buf[24:56] = self.work_id
        buf[56:88] = self.digest
        with self.assertRaises(MeshReceiptError):
            MeshReceipt.decode(bytes(buf))

        # Rejected with reason NONE
        buf[4] = int(ReceiptOutcome.REJECTED)
        buf[5] = int(ReceiptReason.NONE)  # Inconsistent! Rejected must have non-NONE
        with self.assertRaises(MeshReceiptError):
            MeshReceipt.decode(bytes(buf))

    def test_confirms_custody_logic(self):
        """Test custody confirmation matching rules."""
        receipt = MeshReceipt(
            outcome=ReceiptOutcome.RETAINED,
            reason=ReceiptReason.NONE,
            receiver_boot_id=self.receiver_boot,
            work_identity=self.work_id,
            request_digest=self.digest,
        )
        # Positive case
        self.assertTrue(receipt.confirms_custody(self.work_id, self.receiver_boot, self.digest))

        # Mismatched digest
        self.assertFalse(receipt.confirms_custody(self.work_id, self.receiver_boot, b"\xcc" * 32))

        # Mismatched work identity
        self.assertFalse(receipt.confirms_custody(b"\xdd" * 32, self.receiver_boot, self.digest))

        # Mismatched boot ID
        self.assertFalse(receipt.confirms_custody(self.work_id, b"\xee" * 16, self.digest))

        # Rejected receipt outcome cannot confirm custody
        rejected_receipt = MeshReceipt(
            outcome=ReceiptOutcome.REJECTED,
            reason=ReceiptReason.UNAUTHENTICATED,
            receiver_boot_id=self.receiver_boot,
            work_identity=self.work_id,
            request_digest=self.digest,
        )
        self.assertFalse(rejected_receipt.confirms_custody(self.work_id, self.receiver_boot, self.digest))

    def test_two_kernel_mesh_assessor_join_positive(self):
        """Test full cross-kernel flow: frame -> receipt minting -> exact join -> DAG assessment."""
        with tempfile.TemporaryDirectory() as tmp:
            bridge = TwoKernelMeshAssessorBridge(
                sender_node_id="node-01",
                sender_kernel_id="kernel-1",
                sender_boot_id=b"\x01" * 16,
                receiver_node_id="node-02",
                receiver_kernel_id="kernel-2",
                receiver_boot_id=self.receiver_boot,
                work_dir=Path(tmp),
            )

            frame = MeshIngressFrame(
                work_identity=self.work_id,
                receiver_boot_id=self.receiver_boot,
                receiver_arrival_monotonic_ns=50_000_000,
                transport_sender_spiffe_id="spiffe://kargus.mesh/node/node-01",
                original_observer_id="spiffe://kargus.mesh/node/node-01/obs",
                original_mesh_frame=b"CRITICAL_ALERT:EXEC_VIOLATION_CONTAINMENT",
            )

            # Receiver mints receipt
            receipt = bridge.receive_and_mint_receipt(frame)
            self.assertEqual(receipt.outcome, ReceiptOutcome.RETAINED)

            # Assessor joins receipt and evaluates DAG
            eval_res = bridge.join_and_assess(frame, receipt)
            self.assertTrue(eval_res.custody_confirmed)
            self.assertTrue(eval_res.assessor_admitted)
            self.assertTrue(eval_res.provenance_chain_verified)
            self.assertEqual(eval_res.assessment_verdict, "CONTAIN")
            self.assertEqual(eval_res.dag_node_count, 3)

            bridge.cleanup()

    def test_two_kernel_mesh_assessor_join_tamper_rejection(self):
        """Test that tampered receipt or digest mismatch rejects assessor admission."""
        with tempfile.TemporaryDirectory() as tmp:
            bridge = TwoKernelMeshAssessorBridge(
                sender_node_id="node-01",
                sender_kernel_id="kernel-1",
                sender_boot_id=b"\x01" * 16,
                receiver_node_id="node-02",
                receiver_kernel_id="kernel-2",
                receiver_boot_id=self.receiver_boot,
                work_dir=Path(tmp),
            )

            frame = MeshIngressFrame(
                work_identity=self.work_id,
                receiver_boot_id=self.receiver_boot,
                receiver_arrival_monotonic_ns=50_000_000,
                transport_sender_spiffe_id="spiffe://kargus.mesh/node/node-01",
                original_observer_id="spiffe://kargus.mesh/node/node-01/obs",
                original_mesh_frame=b"CRITICAL_ALERT:EXEC_VIOLATION_CONTAINMENT",
            )

            # Mint receipt for different work identity (tampered)
            tampered_receipt = MeshReceipt(
                outcome=ReceiptOutcome.RETAINED,
                reason=ReceiptReason.NONE,
                receiver_boot_id=self.receiver_boot,
                work_identity=b"\x99" * 32,  # Tampered!
                request_digest=frame.compute_request_digest(),
            )

            eval_res = bridge.join_and_assess(frame, tampered_receipt)
            self.assertFalse(eval_res.custody_confirmed)
            self.assertFalse(eval_res.assessor_admitted)
            self.assertFalse(eval_res.provenance_chain_verified)
            self.assertEqual(eval_res.assessment_verdict, "REJECTED")

            bridge.cleanup()


if __name__ == "__main__":
    unittest.main()
